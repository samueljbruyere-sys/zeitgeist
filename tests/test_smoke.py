import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from zeitgeist.store import Store  # noqa: E402
from zeitgeist import collectors, polkit  # noqa: E402


class TestStore(unittest.TestCase):
    def test_add_and_query(self):
        with tempfile.TemporaryDirectory() as td:
            s = Store(Path(td) / "t.db")
            s.add_event(source="test", category="auth", event_type="auth.sudo",
                        severity="warning", details={"message": "sudo cmd"})
            rows = s.query_events(category="auth")
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]["event_type"], "auth.sudo")

    def test_alert_dedup(self):
        with tempfile.TemporaryDirectory() as td:
            s = Store(Path(td) / "t.db")
            a1 = s.add_alert(rule="x", severity="warning", title="t", fingerprint="fp1")
            a2 = s.add_alert(rule="x", severity="warning", title="t", fingerprint="fp1")
            self.assertEqual(a1, a2)


class TestCollectors(unittest.TestCase):
    def test_pacman_parse(self):
        lines = [
            "[2026-12-08T23:36:06-0500] [ALPM] installed helix (25.07.1-2)",
            "[2026-12-08T23:22:30-0500] [ALPM] removed bats (1.14.0-1)",
            "garbage",
        ]
        evs = collectors.parse_pacman_log(lines)
        self.assertEqual(len(evs), 2)
        self.assertEqual(evs[0]["event_type"], "pkg.install")

    def test_audit_parse(self):
        lines = [
            'type=SYSCALL msg=audit(1796794000.123:42): arch=c000003e syscall=59 success=yes comm="bash" exe="/usr/bin/bash" uid=1000 auid=1000 pid=123 key="zeitgeist_exec"',
            'type=EXECVE msg=audit(1796794000.123:42): argc=2 a0=62617368 a1=2D63',
            'type=SYSCALL msg=audit(1796794001.5:43): arch=c000003e syscall=42 success=yes comm="curl" exe="/usr/bin/curl" uid=1000 key="zeitgeist_connect" saddr=0200BB5101010101',
        ]
        evs = collectors.parse_audit_groups(lines)
        self.assertEqual(len(evs), 2)
        self.assertEqual(evs[0]["syscall"], "execve")
        self.assertEqual(evs[0]["argv"][0], "bash")  # a0=62617368 -> "bash"
        self.assertEqual(evs[1]["syscall"], "connect")
        self.assertEqual(evs[1]["dest_ip"], "1.1.1.1")
        self.assertEqual(evs[1]["dest_port"], 0xBB51)

    def test_categorize_polkit(self):
        self.assertEqual(polkit.categorize("org.freedesktop.udisks2.format")[0], "Disks & drives")
        self.assertEqual(polkit.categorize("org.zeitgeist.capture.start")[0], "Zeitgeist (this tool)")


class TestCaptureParse(unittest.TestCase):
    def test_dns_and_flow(self):
        import struct as st
        from zeitgeist.capture_parse import parse_dns_qname, summarize_packets
        # DNS payload: id, flags, qd=1, question www.example.com A
        qname = b"\x03www\x07example\x03com\x00"
        dns = st.pack(">HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0) + qname + st.pack(">HH", 1, 1)
        self.assertEqual(parse_dns_qname(dns), ("www.example.com", 1))
        # Ethernet + IPv4 + UDP packet carrying the DNS query
        udp = st.pack(">HHHH", 54321, 53, 8 + len(dns), 0) + dns
        ip = bytes([0x45, 0]) + st.pack(">H", 20 + len(udp)) + b"\x00\x00\x00\x00\x40\x11\x00\x00" \
            + bytes([192, 168, 50, 50]) + bytes([192, 168, 50, 1])
        frame = b"\x00" * 12 + b"\x08\x00" + ip + udp
        flows, dns_events = summarize_packets([(1700000000.0, frame)])
        self.assertEqual(len(dns_events), 1)
        self.assertEqual(dns_events[0]["qname"], "www.example.com")
        self.assertEqual(flows[0]["proto"], "udp")
        self.assertEqual(flows[0]["packets"], 1)


class TestFileSearchJournal(unittest.TestCase):
    def test_journal_records_query(self):
        with tempfile.TemporaryDirectory() as td:
            s = Store(Path(td) / "t.db")
            collectors.journal_file_search(s, "SUMMARY.md", ["/home/x/SUMMARY.md"], "plocate")
            rows = s.query_events(category="file")
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]["event_type"], "file.search")
            self.assertEqual(rows[0]["details"]["count"], 1)
            self.assertEqual(rows[0]["target"]["query"], "SUMMARY.md")


class TestStats(unittest.TestCase):
    def test_stats_shape(self):
        with tempfile.TemporaryDirectory() as td:
            s = Store(Path(td) / "t.db")
            s.add_event(source="pcap", category="network", event_type="net.flow",
                        target={"proto": "tcp", "a": "192.168.50.50:1", "b": "1.1.1.1:443"},
                        details={"bytes": 2048, "packets": 3})
            s.add_event(source="auditd", category="auth", event_type="auth.login_failed",
                        severity="warning", details={"message": "failed"})
            st = s.stats()
            self.assertEqual(st["top_destinations"][0]["name"], "1.1.1.1:443")
            self.assertEqual(st["top_destinations"][0]["bytes"], 2048)
            self.assertTrue(any(a["name"] == "auth.login_failed" for a in st["auth"]))
            self.assertEqual(len(st["hourly_24h"]), 24)


class TestIntrusionFindings(unittest.TestCase):
    def test_writable_exec_and_burst(self):
        import time
        from zeitgeist.rules import intrusion_findings
        with tempfile.TemporaryDirectory() as td:
            s = Store(Path(td) / "t.db")
            s.add_event(source="auditd", category="process", event_type="audit.execve",
                        actor={"exe": "/tmp/evil"}, target={"exe": "/tmp/evil"}, ts=time.time())
            for _ in range(6):
                s.add_event(source="journald", category="auth", event_type="auth.login_failed",
                            severity="warning", ts=time.time())
            rules = {f["rule"] for f in intrusion_findings(s)}
            self.assertIn("proc.exec_writable", rules)
            self.assertIn("auth.login_burst", rules)

    def test_first_seen_external_skips_browser_and_private(self):
        import time
        from zeitgeist.rules import intrusion_findings
        with tempfile.TemporaryDirectory() as td:
            s = Store(Path(td) / "t.db")
            s.add_event(source="auditd", category="network", event_type="audit.connect",
                        actor={"exe": "/usr/bin/curl"}, target={"ip": "93.184.216.34", "port": 443}, ts=time.time())
            s.add_event(source="auditd", category="network", event_type="audit.connect",
                        actor={"exe": "/opt/google/chrome/chrome"}, target={"ip": "142.251.0.1", "port": 443}, ts=time.time())
            s.add_event(source="auditd", category="network", event_type="audit.connect",
                        actor={"exe": "/usr/bin/curl"}, target={"ip": "192.168.50.1", "port": 53}, ts=time.time())
            s.add_event(source="auditd", category="network", event_type="audit.connect",
                        actor={"exe": "/usr/bin/NetworkManager"}, target={"ip": "104.26.8.83", "port": 0}, ts=time.time())
            dests = [f for f in intrusion_findings(s) if f["rule"] == "net.first_seen_external"]
            self.assertEqual(len(dests), 1)
            self.assertIn("93.184.216.34", dests[0]["title"])


class TestWatchlist(unittest.TestCase):
    def test_baseline_then_reappearance(self):
        with tempfile.TemporaryDirectory() as td:
            s = Store(Path(td) / "t.db")
            target = Path(td) / "missing.conf"
            sentinel = Path(td) / "pam.conf"
            sentinel.write_text("auth required pam_unix.so\n")
            r1 = collectors.collect_watchlist(s, paths=[str(target), str(sentinel)])
            self.assertTrue(r1["baseline"])
            self.assertEqual(r1["missing"], 1)
            r2 = collectors.collect_watchlist(s, paths=[str(target), str(sentinel)])
            self.assertEqual(r2["changes"], 0)
            target.write_text("restored!\n")
            r3 = collectors.collect_watchlist(s, paths=[str(target), str(sentinel)])
            self.assertEqual(r3["changes"], 1)
            rows = [e for e in s.query_events(category="file") if e["event_type"] == "file.reappeared"]
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]["target"]["path"], str(target))


class TestPolkitSim(unittest.TestCase):
    def test_simulate_exec(self):
        subject = {"user": "saulson", "pid": 123, "groups": ["saulson", "wheel"],
                   "seat": "seat0", "session": "1", "local": True, "active": True,
                   "system_unit": "", "no_new_privileges": False}
        res = polkit.simulate("org.freedesktop.policykit.exec", subject)
        # gjs present on this host; if not, we still get a structured error
        self.assertIn("simulated", res)
        if "decided" in res:
            self.assertIn(res["decided"], (None, "yes", "no", "auth_admin", "auth_admin_keep",
                                           "auth_self", "auth_self_keep"))


if __name__ == "__main__":
    unittest.main()
