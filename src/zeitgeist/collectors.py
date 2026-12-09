"""Collectors. Unprivileged-first: everything here works as your user.

Root-only sources return permission markers instead of failing, so the
dashboard can show *why* something is invisible (hidden == anomalous).
"""
from __future__ import annotations

import json
import os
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
    if re.search(r"Failed with result|status=[1-9]\d*/|main process exited.*FAILURE", msg) and (
            "service" in blob or unit.endswith(".service")):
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


# ---------------------------------------------------------------- auditd
AUDIT_LINE_RE = re.compile(r"^type=(\S+) msg=audit\((?P<ts>[\d.]+):(?P<serial>\d+)\):\s?(?P<rest>.*)$")
AUDIT_KV_RE = re.compile(r'(\w+)=("[^"]*"|\S*)')
AUDIT_PATH = Path("/var/log/audit/audit.log")
SYSCALL_NAMES = {"59": "execve", "42": "connect", "49": "bind", "50": "listen",
                 "257": "openat", "2": "open", "41": "socket", "57": "fork", "58": "vfork"}


def _audit_fields(rest: str) -> dict:
    out = {}
    for k, v in AUDIT_KV_RE.findall(rest):
        out[k] = v.strip('"')
    return out


def _decode_saddr(hexs: str):
    """Decode audit saddr hex (sockaddr_in) -> (ip, port) or None."""
    try:
        b = bytes.fromhex(hexs)
        if len(b) >= 8 and b[0] == 2:  # AF_INET (little-endian family, big-endian port/ip)
            port = int.from_bytes(b[2:4], "big")
            ip = ".".join(str(x) for x in b[4:8])
            return ip, port
        if len(b) >= 4 and b[0] == 10:  # AF_INET6
            import ipaddress
            port = int.from_bytes(b[2:4], "big")
            ip = str(ipaddress.IPv6Address(b[8:24]))
            return ip, port
    except Exception:
        return None
    return None


def _decode_hex_arg(h: str):
    try:
        return bytes.fromhex(h).decode(errors="replace").replace("\x00", " ")
    except Exception:
        return h


def parse_audit_groups(lines):
    """Group audit.log lines by (ts, serial) -> list of event dicts."""
    groups: dict[tuple, dict] = {}
    order = []
    for line in lines:
        m = AUDIT_LINE_RE.match(line.strip())
        if not m:
            continue
        typ, ts, serial = m.group(1), float(m.group("ts")), m.group("serial")
        key = (ts, serial)
        if key not in groups:
            groups[key] = {"ts": ts, "serial": serial, "types": [], "fields": {}, "paths": [], "argv": []}
            order.append(key)
        g = groups[key]
        g["types"].append(typ)
        f = _audit_fields(m.group("rest"))
        if typ == "PATH" and f.get("name"):
            g["paths"].append(f["name"])
        elif typ == "EXECVE":
            argv = []
            try:
                argc = int(f.get("argc", 0))
            except ValueError:
                argc = 0
            for i in range(argc):
                a = f.get(f"a{i}")
                if a is not None:
                    argv.append(_decode_hex_arg(a) if re.fullmatch(r"[0-9a-fA-F]+", a or "") else a)
            g["argv"] = argv
        else:
            g["fields"].update(f)
    events = []
    for key in order:
        g = groups[key]
        f = g["fields"]
        syscall = SYSCALL_NAMES.get(str(f.get("syscall", "")), f.get("syscall", ""))
        akey = f.get("key", "")
        dest = _decode_saddr(f["saddr"]) if f.get("saddr") else None
        ev = {
            "ts": g["ts"], "serial": g["serial"], "syscall": syscall, "key": akey,
            "exe": f.get("exe"), "comm": f.get("comm"),
            "uid": f.get("uid"), "auid": f.get("auid"), "pid": f.get("pid"),
            "success": f.get("success"), "argv": g["argv"], "paths": g["paths"],
            "dest_ip": dest[0] if dest else None, "dest_port": dest[1] if dest else None,
            "types": g["types"],
        }
        events.append(ev)
    return events


def collect_audit(store, max_lines=None):
    """Tail /var/log/audit/audit.log from a saved byte offset (root collector)."""
    if not AUDIT_PATH.exists():
        return 0
    try:
        offset = int(store.kv_get("audit_offset") or 0)
    except Exception:
        offset = 0
    try:
        size = AUDIT_PATH.stat().st_size
        if offset > size:  # rotated/truncated
            offset = 0
        with AUDIT_PATH.open("rb") as fh:
            fh.seek(offset)
            raw = fh.read()
    except PermissionError:
        return 0
    except Exception:
        return 0
    if not raw:
        return 0
    text = raw.decode(errors="replace")
    lines_with_off = []
    pos = offset
    for ln in text.splitlines(keepends=True):
        lines_with_off.append((pos, ln.rstrip("\n")))
        pos += len(ln.encode(errors="replace"))
    if not lines_with_off:
        return 0
    # Hold back the final serial group (may be incomplete mid-record).
    last_serial_start = lines_with_off[0][0]
    last_key = None
    for off, ln in lines_with_off:
        m = AUDIT_LINE_RE.match(ln.strip())
        if m:
            k = (m.group("ts"), m.group("serial"))
            if k != last_key:
                last_serial_start = off
                last_key = k
    process = [(o, l) for o, l in lines_with_off if o < last_serial_start]
    n = 0
    if process:
        for ev in parse_audit_groups([l for _, l in process]):
            sysname, akey = ev["syscall"], ev["key"]
            if akey == "zeitgeist_config" or (ev["paths"] and akey == "zeitgeist_config"):
                cat, typ = "file", "file.audit_watch"
                target = {"path": ev["paths"][0] if ev["paths"] else None}
                sev = "warning"
            elif sysname == "execve":
                cat, typ, sev = "process", "audit.execve", "info"
                target = {"exe": ev["exe"]}
            elif sysname in ("connect", "bind", "listen"):
                cat, typ, sev = "network", f"audit.{sysname}", "info"
                target = {"ip": ev["dest_ip"], "port": ev["dest_port"]}
            elif akey:
                cat, typ, sev = "process", "audit.event", "info"
                target = {"exe": ev["exe"]}
            else:
                continue
            store.add_event(
                source="auditd", category=cat, event_type=typ, severity=sev,
                actor={"exe": ev["exe"], "comm": ev["comm"], "uid": ev["uid"],
                       "auid": ev["auid"], "pid": ev["pid"], "argv": " ".join(ev["argv"])[:500]},
                target=target,
                details={"syscall": sysname, "key": akey, "success": ev["success"],
                         "argv": ev["argv"][:20], "paths": ev["paths"][:5],
                         "serial": ev["serial"]},
                ts=ev["ts"])
            n += 1
    try:
        store.kv_set("audit_offset", str(last_serial_start if process else offset))
    except Exception:
        pass
    return n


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


# ---------------------------------------------------------------- file search (journalled)
def file_search(query: str, limit: int = 50):
    """Search by name via plocate's index; fall back to a bounded home walk.

    Returns (results, source) where source is 'plocate' or 'walk'.
    """
    q = (query or "").strip()
    if not q:
        return [], "plocate"
    rc, out, _ = run(["locate", "--limit", str(limit), q], timeout=15)
    results = [l.strip() for l in out.splitlines() if l.strip()] if rc == 0 else []
    if results:
        return results[:limit], "plocate"
    # Fallback: walk the desktop user's home (not the service's $HOME=/root).
    import os as _os
    home = Path.home()
    for cand in (_os.environ.get("SUDO_USER", ""), "saulson"):
        p = Path(f"/home/{cand}") if cand else None
        if p is not None and p.exists():
            home = p
            break
    prune = {".cache", ".npm", ".gradle", "node_modules", "__pycache__"}
    found = []
    needle = q.lower()
    for root, dirs, files in _os.walk(home):
        dirs[:] = [d for d in dirs if d not in prune]
        for name in files + dirs:
            if needle in name.lower():
                found.append(str(Path(root) / name))
                if len(found) >= limit:
                    return found, "walk"
    return found, "walk"


def journal_file_search(store, query, results, source):
    """Record a search in the event journal. Returns the event id."""
    return store.add_event(
        source="filesearch", category="file", event_type="file.search",
        severity="info", actor={"user": os.environ.get("USER", "saulson")},
        target={"query": query},
        details={"source": source, "count": len(results), "results": results[:20]})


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
        toks = [t for t in u.split() if t != "●"]
        store.add_event(source="systemctl", category="service", event_type="svc.failed",
                        severity="warning", target={"unit": toks[0] if toks else u},
                        details={"line": u})
        n += 1
    return n


def gateway_mac():
    rc, out, _ = run(["ip", "neigh", "show", "192.168.50.1"])
    m = re.search(r"lladdr\s+([0-9a-f:]{17})", out or "")
    return m.group(1).lower() if m else None


def neighbours():
    rc, out, _ = run(["ip", "neigh", "show"])
    found = []
    for line in (out or "").splitlines():
        parts = line.split()
        if parts:
            found.append(parts[0])
    return found


def collect_network_baseline(store):
    """Gateway MAC drift + new ARP neighbours. First run learns the baseline."""
    n = 0
    mac = gateway_mac()
    if mac:
        known = store.kv_get("gateway_mac")
        if not known:
            store.kv_set("gateway_mac", mac)
            store.add_event(source="ip-neigh", category="network", event_type="net.gateway_baseline",
                            severity="info", target={"ip": "192.168.50.1", "mac": mac},
                            details={"note": "baseline learned on first observation"})
            n += 1
        elif known.lower() != mac.lower():
            store.add_event(source="ip-neigh", category="network", event_type="net.gateway_mac_changed",
                            severity="warning", target={"ip": "192.168.50.1", "mac": mac},
                            details={"previous_mac": known, "note": "possible ARP spoof / gateway replaced"})
            store.kv_set("gateway_mac", mac)
            n += 1
    known_nb = set(filter(None, (store.kv_get("known_neighbours") or "").split(",")))
    current = set(neighbours())
    if not known_nb and current:
        store.kv_set("known_neighbours", ",".join(sorted(current)))
    else:
        for ip in sorted(current - known_nb):
            store.add_event(source="ip-neigh", category="network", event_type="net.neighbour_new",
                            severity="info", target={"ip": ip},
                            details={"note": "new ARP neighbour seen (baseline update)"})
            n += 1
        if current - known_nb:
            store.kv_set("known_neighbours", ",".join(sorted(known_nb | current)))
    return n


# ---------------------------------------------------------------- watchlist (hunt artifacts)
# Package files found missing on 2026-12-08 (see baseline integrity report).
# We deliberately do NOT reinstall them yet: if anything replaces them,
# Zeitgeist sees it. Sentinels at the end exist today and must not change silently.
WATCHLIST = [
    "/usr/bin/ip6tables", "/usr/bin/ip6tables-apply", "/usr/bin/ip6tables-legacy",
    "/usr/bin/ip6tables-legacy-restore", "/usr/bin/ip6tables-legacy-save", "/usr/bin/ip6tables-nft",
    "/usr/bin/ip6tables-nft-restore", "/usr/bin/ip6tables-nft-save", "/usr/bin/ip6tables-restore",
    "/usr/bin/ip6tables-restore-translate", "/usr/bin/ip6tables-save", "/usr/bin/ip6tables-translate",
    "/usr/bin/ip6tables-xml", "/usr/bin/iptables", "/usr/bin/iptables-apply", "/usr/bin/iptables-legacy",
    "/usr/bin/iptables-legacy-restore", "/usr/bin/iptables-legacy-save", "/usr/bin/iptables-nft",
    "/usr/bin/iptables-nft-restore", "/usr/bin/iptables-nft-save", "/usr/bin/iptables-restore",
    "/usr/bin/iptables-restore-translate", "/usr/bin/iptables-save", "/usr/bin/iptables-translate",
    "/usr/bin/iptables-xml", "/usr/bin/xtables-legacy-multi", "/usr/bin/xtables-monitor",
    "/usr/bin/xtables-nft-multi",
    "/etc/ufw/after.init", "/etc/ufw/after.rules", "/etc/ufw/after6.rules", "/etc/ufw/before.init",
    "/etc/ufw/before.rules", "/etc/ufw/before6.rules", "/etc/ufw/sysctl.conf", "/etc/ufw/ufw.conf",
    "/etc/ufw/user.rules", "/etc/ufw/user6.rules",
    "/etc/fonts/fonts.conf", "/etc/fonts/conf.d/README", "/etc/gdb/gdbinit",
    "/etc/logrotate.d/cups", "/etc/logrotate.d/bootlog", "/etc/logrotate.d/snapper",
    "/etc/man_db.conf", "/etc/mdadm.conf", "/etc/nftables.conf",
    "/etc/security/namespace.conf", "/etc/security/namespace.init",
    "/usr/bin/ippeveprinter", "/usr/bin/ippfind", "/usr/bin/ipptool", "/var/log/old",
    # sentinels (exist today; pam.d/cups currently has all lines commented out)
    "/etc/pam.d/cups", "/etc/cups/cups-files.conf",
    # OpenTunnel identity + opencode service config (remote-access enablement tripwire)
    "/home/saulson/.local/share/opentunnel/default/tunnel.json",
    "/home/saulson/.local/share/opentunnel/default/token",
    "/home/saulson/.local/share/opentunnel/default/certificate.pem",
    "/home/saulson/.config/opencode/service.json",
]


def _watch_state(path: str) -> dict:
    import hashlib as _hl
    p = Path(path)
    try:
        st = p.stat()
    except Exception:
        return {"exists": False}
    sha = None
    if st.st_size <= 2_000_000:
        try:
            sha = _hl.sha256(p.read_bytes()).hexdigest()[:16]
        except Exception:
            sha = None
    return {"exists": True, "mtime": int(st.st_mtime), "size": st.st_size, "sha256_16": sha}


def collect_watchlist(store, paths=None):
    """Baseline on first run; afterwards alert on appear/disappear/change."""
    paths = paths or WATCHLIST
    raw = store.kv_get("watchlist_state")
    current = {p: _watch_state(p) for p in paths}
    if not raw:
        store.kv_set("watchlist_state", json.dumps(current))
        missing = [p for p, s in current.items() if not s["exists"]]
        store.add_event(source="watchlist", category="file", event_type="file.watch_baseline",
                        severity="info", target={"count_missing": len(missing), "count_watched": len(paths)},
                        details={"missing": missing[:50]})
        return {"baseline": True, "missing": len(missing), "watched": len(paths), "changes": 0}
    try:
        previous = json.loads(raw)
    except Exception:
        previous = {}
    changes = 0
    for p in paths:
        if p not in previous:
            continue  # newly added to watchlist: learn silently, no false change
        was, now = previous.get(p, {}), current[p]
        if not was.get("exists") and now["exists"]:
            store.add_event(source="watchlist", category="file", event_type="file.reappeared",
                            severity="warning", target={"path": p},
                            details={"state": now, "previous": was})
            changes += 1
        elif was.get("exists") and not now["exists"]:
            store.add_event(source="watchlist", category="file", event_type="file.disappeared",
                            severity="warning", target={"path": p},
                            details={"previous": was})
            changes += 1
        elif was.get("exists") and now["exists"] and (
                was.get("mtime") != now.get("mtime") or was.get("sha256_16") != now.get("sha256_16")):
            store.add_event(source="watchlist", category="file", event_type="file.watch_changed",
                            severity="warning" if p.startswith("/etc/pam") else "info",
                            target={"path": p}, details={"state": now, "previous": was})
            changes += 1
    store.kv_set("watchlist_state", json.dumps(current))
    return {"baseline": False, "missing": sum(1 for s in current.values() if not s["exists"]),
            "watched": len(paths), "changes": changes}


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
    rc, out, _ = run(["nft", "list", "table", "inet", "zeitgeist"])
    checks["nft_zeitgeist"] = {"present": rc == 0, "udp443_blocked": "dport 443" in out and "drop" in out,
                               "ipv6_global_blocked": "block global ipv6" in out,
                               "ruleset_excerpt": out[:1600]}
    checks["sockets"] = parse_ss()
    checks["packages"] = package_inventory()
    checks["failed_units"] = failed_units()
    checks["sessions"] = sessions()
    return checks
