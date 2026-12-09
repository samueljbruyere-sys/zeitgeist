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
