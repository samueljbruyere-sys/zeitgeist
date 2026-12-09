"""Detection rules v1. Each rule: (events/sockets) -> alerts.

Hidden == anomalous is a first-class rule family here.
"""
from __future__ import annotations

import re
from pathlib import Path

from . import collectors

WRITABLE_EXEC_PREFIXES = ("/tmp/", "/var/tmp/", "/dev/shm/", "/home/saulson/Downloads/",
                          "/home/saulson/.cache/")
BROWSER_EXES = ("chrome", "chromium", "firefox", "brave", "microsoft-edge", "safari")


def _is_private_ip(ip: str) -> bool:
    return (ip.startswith(("127.", "10.", "192.168.", "::1", "fe80:"))
            or ip.startswith("172.16.") or ip.startswith("172.17.") or ip.startswith("172.18.")
            or ip.startswith("172.19.") or ip.startswith("172.2") or ip.startswith("172.30.")
            or ip.startswith("172.31."))


def intrusion_findings(store):
    """High-signal intrusion detections over recent events. Pure store queries
    (unit-testable), returns finding dicts consumed by run_rules()."""
    findings = []

    # Login-failure burst (last hour)
    fails = store.count_where("event_type='auth.login_failed' AND ts>=?", (now_minus(3600),))
    if fails >= 5:
        findings.append({"rule": "auth.login_burst", "severity": "warning",
                         "title": f"{fails} failed logins in the last hour",
                         "detail": "Burst of authentication failures — check Timeline/auth events.",
                         "fingerprint": f"loginburst:{fails // 5}"})

    # Sudo by anyone other than the single desktop user (recent)
    for e in store.events_since("auth.sudo", seconds=86400, limit=100):
        msg = str((e.get("details") or {}).get("message", ""))
        m = re.search(r"user=([A-Za-z0-9_-]+)", msg)
        who = m.group(1) if m else None
        uid = str((e.get("actor") or {}).get("uid", ""))
        if (who and who != "saulson") or (uid and uid not in ("1000", "0")):
            findings.append({"rule": "auth.sudo_other_user", "severity": "warning",
                             "title": f"sudo activity attributed to {who or uid}",
                             "detail": msg[:300],
                             "fingerprint": f"sudoother:{who or uid}"})

    # Execution from writable areas (recent audit execve)
    seen_exe = set()
    for e in store.events_since("audit.execve", seconds=3600, limit=500):
        exe = str((e.get("target") or {}).get("exe") or (e.get("actor") or {}).get("exe") or "")
        if exe.startswith(WRITABLE_EXEC_PREFIXES) and exe not in seen_exe:
            seen_exe.add(exe)
            findings.append({"rule": "proc.exec_writable", "severity": "warning",
                             "title": f"Executed from writable area: {exe}",
                             "detail": str((e.get("actor") or {}).get("argv", ""))[:300],
                             "fingerprint": f"writableexec:{exe}"})

    # First-seen external destination contacted by a non-browser process (recent connects)
    seen_dest = set()
    for e in store.events_since("audit.connect", seconds=3600, limit=500):
        tgt = e.get("target") or {}
        ip, port = tgt.get("ip"), tgt.get("port")
        exe = str((e.get("actor") or {}).get("exe") or "")
        if not ip or not port or _is_private_ip(str(ip)):
            continue
        exe_low = exe.lower()
        if any(b in exe_low for b in BROWSER_EXES):
            continue
        if any(s in exe_low for s in ("networkmanager", "systemd-resolve", "avahi", "dbus")):
            continue
        dest = f"{ip}:{port}"
        if dest in seen_dest:
            continue
        seen_dest.add(dest)
        total = store.count_where("event_type='audit.connect' AND json_extract(target_json,'$.ip')=?", (ip,))
        if total <= 3:
            findings.append({"rule": "net.first_seen_external", "severity": "info",
                             "title": f"First-seen external destination {dest} via {exe or 'unknown'}",
                             "detail": f"Only {total} connection(s) ever recorded to this IP.",
                             "fingerprint": f"firstdest:{dest}"})
    return findings


def now_minus(seconds):
    import time
    return time.time() - seconds


def run_rules(store, sockets=None):
    alerts = []
    sockets = sockets if sockets is not None else collectors.parse_ss()

    def emit(rule, severity, title, detail, fingerprint):
        aid = store.add_alert(rule=rule, severity=severity, title=title,
                              detail=detail, fingerprint=fingerprint)
        alerts.append({"id": aid, "rule": rule, "severity": severity, "title": title})

    # 1. Unattributed listeners (process unknown at our privilege level).
    #    On a single-user box with no sshd these should all be explainable;
    #    the dashboard links each to its explanation when we know one.
    for s in sockets:
        if s["state"] != "LISTEN":
            continue
        if not s["attributed"]:
            emit("net.unattributed_listener", "warning",
                 f"Unattributed listener {s['netid']} {s['local']}",
                 f"Process not visible without root. peer={s['peer']}",
                 f"listener:{s['netid']}:{s['local']}")

    # 2. DNS listener on non-loopback, non-LAN address
    for s in sockets:
        host = s["host"].split("%")[0]
        if s["port"] == 53 and host not in ("127.0.0.1", "::1", "::", "127.0.0.53", "127.0.0.54", "0.0.0.0") and not host.startswith("127."):
            explained = ""
            p = Path("/etc/systemd/resolved.conf.d/20-docker-dns.conf")
            if p.exists() and s["host"] in p.read_text(errors="replace"):
                explained = " Explained: omarchy-settings-dev DNSStubListenerExtra drop-in."
            sev = "info" if explained else "warning"
            emit("net.dns_listener", sev,
                 f"DNS listener on {s['local']}",
                 f"Dropping to resolved stub normally binds loopback only.{explained}",
                 f"dns:{s['local']}")

    # 3. Failed units
    for u in collectors.failed_units():
        toks = [t for t in u.split() if t != "●"]
        unit = toks[0] if toks else u
        emit("svc.failed_unit", "warning", f"Failed unit: {unit}", u[:500], f"failed:{unit}")

    # 4. Package files missing on disk (sampled known packages + cups/docker)
    for pkg in ("cups", "docker", "iptables", "ufw"):
        try:
            res = collectors.check_package_files(pkg, max_check=600)
        except Exception:
            continue
        if res.get("missing"):
            emit("pkg.files_missing", "warning",
                 f"{pkg}: {len(res['missing'])} package files missing",
                 "; ".join(res["missing"][:12]), f"missing:{pkg}")

    # 5. Foreign / AUR packages present (supply-chain visibility)
    inv = collectors.package_inventory()
    if inv["foreign_count"]:
        emit("pkg.foreign_aur", "info",
             f"{inv['foreign_count']} foreign/AUR packages",
             ", ".join(inv["foreign_aur"][:20]), "foreign:aur")

    # 6. auditd off -> process-level attribution blind spot
    rc, out, _ = collectors.run(["systemctl", "is-active", "auditd"])
    if out.strip() != "active":
        emit("sys.auditd_off", "warning", "auditd is not active",
             "No execve/connect attribution. Enable via bootstrap --enable-auditd.",
             "auditd:off")

    # 7. Kernel mismatch
    import subprocess
    try:
        running = subprocess.run(["uname", "-r"], capture_output=True, text=True, timeout=5).stdout.strip()
        installed = subprocess.run(["pacman", "-Q", "linux-omarchy"], capture_output=True, text=True, timeout=5).stdout.strip()
        iver = installed.split()[-1] if installed else ""
        iver_core = iver.split(":")[-1]  # strip epoch, e.g. 1:7.3.6-16 -> 7.3.6-16
        if running and iver_core and running != iver_core:
            emit("sys.kernel_mismatch", "warning",
                 f"Running kernel {running} != installed {iver}",
                 "Reboot pending / mkinitcpio may have failed. Boot chain needs checking.",
                 f"kernel:{running}:{iver}")
    except Exception:
        pass

    # 8. Intrusion detections over recent events (burst / writable exec / first-seen dest)
    try:
        for f in intrusion_findings(store):
            emit(f["rule"], f["severity"], f["title"], f["detail"], f["fingerprint"])
    except Exception:
        pass

    # 9. New listener vs learned baseline (kv; first run learns silently)
    try:
        current = {f"{s['netid']}:{s['local']}:{s.get('process') or ''}"
                   for s in sockets if s["state"] == "LISTEN"}
        known = set(filter(None, (store.kv_get("known_listeners") or "").split(",")))
        # kv values are comma-joined; listener keys contain no commas in practice ('[::1]:631' has none)
        if not known:
            store.kv_set("known_listeners", ",".join(sorted(current)))
        else:
            for key in sorted(current - known):
                emit("net.new_listener", "warning", f"New listener: {key}",
                     "Not present in the learned listener baseline.", f"newlistener:{key}")
            if current - known:
                store.kv_set("known_listeners", ",".join(sorted(known | current)))
    except Exception:
        pass

    return alerts
