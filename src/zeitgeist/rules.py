"""Detection rules v1. Each rule: (events/sockets) -> alerts.

Hidden == anomalous is a first-class rule family here.
"""
from __future__ import annotations

import re
from pathlib import Path

from . import collectors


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

    return alerts
