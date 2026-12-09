"""Collectors. Unprivileged-first: everything here works as your user.

Root-only sources return permission markers instead of failing, so the
dashboard can show *why* something is invisible (hidden == anomalous).
"""
from __future__ import annotations

import json
import re
import subprocess
from pathlib import Path


def run(cmd, timeout=20):
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return p.returncode, p.stdout, p.stderr
    except Exception as e:  # noqa: BLE001
        return -1, "", str(e)


# ---------------------------------------------------------------- journald
def journal_entries(lines=200, since=None, after_cursor=None):
    cmd = ["journalctl", "-o", "json", "--no-pager", "-n", str(lines)]
    if since:
        cmd += ["--since", since]
    if after_cursor:
        cmd += ["--after-cursor", after_cursor]
    rc, out, _ = run(cmd)
    if rc != 0:
        return []
    entries = []
    for line in out.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            entries.append(json.loads(line))
        except Exception:
            continue
    return entries


def classify_journal(e: dict):
    msg = str(e.get("MESSAGE", ""))
    unit = str(e.get("_SYSTEMD_UNIT") or e.get("UNIT") or "")
    ident = str(e.get("SYSLOG_IDENTIFIER") or e.get("_COMM") or "")
    blob = f"{unit} {ident} {msg}".lower()

    def pick(cat, typ, sev="info", tags=None):
        return cat, typ, sev, tags or []

    if "sudo" in blob or "pam_sudo" in blob:
        sev = "warning" if re.search(r"command=|tty=|user=", msg) else "info"
        return pick("auth", "auth.sudo", sev)
    if re.search(r"failed password|invalid user|authentication failure|too many failures", blob):
        return pick("auth", "auth.login_failed", "warning")
    if re.search(r"accepted (password|publickey)|session opened|session closed", blob):
        return pick("auth", "auth.login", "info")
    if "polkit" in blob or "policykit" in blob:
        sev = "warning" if re.search(r"successfully authenticated|granting|allowing", blob) else "info"
        return pick("polkit", "polkit.decision", sev)
    if "audit" in blob:
        return pick("process", "audit.event", "info")
    if re.search(r"failed|error|panic|oops", blob) and ("service" in blob or unit.endswith(".service")):
        return pick("service", "svc.failed", "warning")
    if "kernel" == ident or e.get("_TRANSPORT") == "kernel":
        return pick("system", "kernel.message", "info")
    if "networkmanager" in blob or "resolved" in blob:
        return pick("network", "net.link", "info")
    return pick("system", "journal.message", "info")


def collect_journal(store, lines=200):
    cursor = None
    try:
        cursor = store.kv_get("journal_cursor")
    except Exception:
        cursor = None
    entries = journal_entries(lines, after_cursor=cursor)
    n = 0
    for e in entries:
        cat, typ, sev, tags = classify_journal(e)
        ts = None
        try:
            ts = int(e.get("__REALTIME_TIMESTAMP", 0)) / 1_000_000
        except Exception:
            pass
        store.add_event(
            source="journald", category=cat, event_type=typ, severity=sev,
            actor={"uid": e.get("_UID"), "pid": e.get("_PID"),
                   "exe": e.get("_EXE"), "comm": e.get("_COMM"),
                   "cgroup": e.get("_SYSTEMD_CGROUP"), "unit": e.get("_SYSTEMD_UNIT") or e.get("UNIT")},
            target={"unit": e.get("_SYSTEMD_UNIT") or e.get("UNIT")},
            details={"message": str(e.get("MESSAGE", ""))[:2000],
                     "ident": e.get("SYSLOG_IDENTIFIER"), "transport": e.get("_TRANSPORT")},
            raw=json.dumps(e)[:4000], tags=tags, ts=ts or None)
        n += 1
        if e.get("__CURSOR"):
            try:
                store.kv_set("journal_cursor", e["__CURSOR"])
            except Exception:
                pass
    return n


# ---------------------------------------------------------------- sockets
def parse_ss():
    rc, out, _ = run(["ss", "-tunapH"])
    sockets = []
    if rc != 0:
        return sockets
    for line in out.splitlines():
        # Netid State Recv-Q Send-Q Local Peer Process
        parts = line.split(None, 6)
        if len(parts) < 5:
            continue
        local = parts[4]
        proc = parts[6] if len(parts) > 6 else ""
        m = re.search(r'\("([^"]+)",pid=(\d+)', proc)
        host, _, port = local.rpartition(":")
        try:
            port_i = int(port)
        except ValueError:
            port_i = None
        sockets.append({
            "netid": parts[0], "state": parts[1], "local": local,
            "host": host.strip("[]"), "port": port_i,
            "peer": parts[5] if len(parts) > 5 else "",
            "process": m.group(1) if m else None,
            "pid": int(m.group(2)) if m else None,
            "raw_process": proc,
            "attributed": bool(m),
        })
    return sockets


def collect_sockets(store):
    socks = parse_ss()
    for s in socks:
        if s["state"] != "LISTEN":
            continue
        sev = "info" if s["attributed"] else "warning"
        tags = [] if s["attributed"] else ["unattributed"]
        store.add_event(
            source="ss", category="network", event_type="net.listener",
            severity=sev, actor={"process": s["process"], "pid": s["pid"]},
            target={"host": s["host"], "port": s["port"], "proto": s["netid"]},
            details={"state": s["state"], "peer": s["peer"], "attributed": s["attributed"]},
            tags=tags)
    return socks


# ---------------------------------------------------------------- packages
PACMAN_RE = re.compile(r"^\[(?P<ts>[^\]]+)\] \[ALPM\] (?P<verb>installed|removed|upgraded|reinstalled) (?P<rest>.+)$")
PACMAN_RUN_RE = re.compile(r"\[PACMAN\] Running '(?P<cmd>.+)'")


def parse_pacman_log(lines):
    events = []
    for line in lines:
        m = PACMAN_RUN_RE.search(line)
        if m:
            events.append({"event_type": "pkg.transaction", "severity": "info",
                           "details": {"cmd": m.group(1)}, "target": {}, "ts": None})
            continue
        m = PACMAN_RE.match(line)
        if not m:
            continue
        verb, rest = m.group("verb"), m.group("rest").strip()
        typ = {"installed": "pkg.install", "removed": "pkg.remove",
               "upgraded": "pkg.upgrade", "reinstalled": "pkg.reinstall"}[verb]
        pkg = rest.split()[0] if rest else ""
        sev = "warning" if verb in ("installed", "removed") else "info"
        events.append({"event_type": typ, "severity": sev,
                       "target": {"package": pkg}, "details": {"rest": rest}, "ts": None})
    return events


def collect_packages(store, tail_lines=500):
    p = Path("/var/log/pacman.log")
    if not p.exists():
        return 0
    try:
        offset = 0
        try:
            offset = int(store.kv_get("pacman_offset") or 0)
        except Exception:
            offset = 0
        size = p.stat().st_size
        if offset > size:  # rotated
            offset = 0
        with p.open("rb") as fh:
            fh.seek(offset)
            chunk = fh.read().decode(errors="replace")
        lines = chunk.splitlines()
        if not offset and len(lines) > tail_lines:
            lines = lines[-tail_lines:]
        store.kv_set("pacman_offset", str(size))
    except Exception:
        return 0
    n = 0
    for ev in parse_pacman_log(lines):
        store.add_event(source="pacman.log", category="package",
                        event_type=ev["event_type"], severity=ev["severity"],
                        target=ev.get("target", {}), details=ev.get("details", {}), raw="")
        n += 1
    return n


def package_inventory(limit_foreign=True):
    rc, out, _ = run(["pacman", "-Qm"])  # foreign / AUR
    foreign = [l.split()[0] for l in out.splitlines() if l.strip()] if rc == 0 else []
    rc2, out2, _ = run(["pacman", "-Qqe"])
    explicit = [l.strip() for l in out2.splitlines() if l.strip()] if rc2 == 0 else []
    rc3, out3, _ = run(["pacman", "-Q"])
    total = len([l for l in out3.splitlines() if l.strip()]) if rc3 == 0 else 0
    return {"total": total, "explicit": len(explicit), "foreign_aur": foreign,
            "foreign_count": len(foreign)}


def check_package_files(pkg, max_check=400):
    """Missing-file check for one package (subset of pacman -Qkk, unprivileged)."""
    rc, out, _ = run(["pacman", "-Ql", pkg])
    missing, checked = [], 0
    if rc != 0:
        return {"package": pkg, "error": out.strip()[:200], "missing": [], "checked": 0}
    for line in out.splitlines():
        f = line.split(None, 1)[1] if None not in line.split(None, 1) and len(line.split(None, 1)) == 2 else None
        if not f:
            continue
        path = f if f.startswith("/") else "/" + f
        checked += 1
        if checked > max_check:
            break
        if not Path(path).exists() and not Path(path).is_symlink():
            missing.append(path)
    return {"package": pkg, "checked": checked, "missing": missing}


# ---------------------------------------------------------------- identity / system
def sessions():
    rc, out, _ = run(["loginctl", "list-sessions", "--no-pager"])
    return {"rc": rc, "raw": out[:4000]}


def failed_units():
    rc, out, _ = run(["systemctl", "list-units", "--failed", "--no-pager", "--no-legend"])
    return [l.strip() for l in out.splitlines() if l.strip()]


def collect_system(store):
    n = 0
    for u in failed_units():
        store.add_event(source="systemctl", category="service", event_type="svc.failed",
                        severity="warning", target={"unit": u.split()[0] if u.split() else u},
                        details={"line": u})
        n += 1
    return n


def doctor():
    checks = {}
    for name, cmd in {
        "journalctl": ["journalctl", "--version"],
        "ss": ["ss", "-V"],
        "nft": ["nft", "--version"],
        "pkaction": ["pkaction", "--version"],
        "gjs": ["gjs", "--version"],
        "tcpdump": ["tcpdump", "--version"],
        "auditctl": ["auditctl", "-v"],
    }.items():
        rc, out, err = run(cmd, timeout=8)
        checks[name] = {"present": rc in (0, 1) and bool((out + err).strip()),
                        "first_line": ((out + err).strip().splitlines() or [""])[0][:160]}
    rc, out, _ = run(["systemctl", "is-active", "auditd"])
    checks["auditd_active"] = {"value": out.strip(), "note": "disabled = no execve/connect attribution"}
    rc, out, _ = run(["systemctl", "is-enabled", "ufw"])
    checks["ufw_enabled"] = {"value": out.strip()}
    checks["sockets"] = parse_ss()
    checks["packages"] = package_inventory()
    checks["failed_units"] = failed_units()
    checks["sessions"] = sessions()
    return checks
