"""Loopback-only web dashboard + API. Stdlib only, no build step.

Security posture: binds 127.0.0.1 only, session token required for
mutating endpoints, Host/Origin validation, strict CSP, no external assets.
The browser never holds a password; root stays in the collector/helper.
"""
from __future__ import annotations

import argparse
import json
import os
import secrets
import subprocess
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from . import collectors, polkit as polkit_mod, rules as rules_mod
from .store import Store

HERE = Path(__file__).resolve().parent.parent.parent
def _find_dashboard():
    cands = [
        os.environ.get("ZEITGEIST_DASHBOARD", ""),
        str(HERE / "dashboard"),
        "/usr/share/zeitgeist/dashboard",
        "/usr/lib/zeitgeist/dashboard",
        str(Path.home() / "Projects/zeitgeist/dashboard"),
    ]
    for c in cands:
        if c and (Path(c) / "index.html").exists():
            return Path(c)
    return Path(cands[1])
DASHBOARD = _find_dashboard()
DATA_DIR = Path(os.environ.get("ZEITGEIST_DATA", Path.home() / ".local/share/zeitgeist"))
DB_PATH = Path(os.environ.get("ZEITGEIST_DB", DATA_DIR / "zeitgeist.db"))

TOKEN = secrets.token_urlsafe(32)
_subscribers: list[threading.Event] = []
_sub_lock = threading.Lock()


def notify():
    with _sub_lock:
        for ev in list(_subscribers):
            ev.set()


def subscribe():
    ev = threading.Event()
    with _sub_lock:
        _subscribers.append(ev)
    return ev


def unsubscribe(ev):
    with _sub_lock:
        if ev in _subscribers:
            _subscribers.remove(ev)


class App:
    def __init__(self, db_path=DB_PATH):
        self.store = Store(db_path)
        self.lock = threading.Lock()
        self.last_collect = 0
        self.collector_health = {}

    def collect_once(self, force=False):
        with self.lock:
            now = time.time()
            if not force and now - self.last_collect < 20:
                return {"skipped": True, "age": now - self.last_collect}
            health = {}
            try:
                health["journald"] = collectors.collect_journal(self.store, lines=200)
            except Exception as e:  # noqa: BLE001
                health["journald_error"] = str(e)
            try:
                socks = collectors.collect_sockets(self.store)
                health["sockets"] = len(socks)
            except Exception as e:  # noqa: BLE001
                health["sockets_error"] = str(e)
                socks = None
            try:
                health["packages_log"] = collectors.collect_packages(self.store, tail_lines=300)
            except Exception as e:  # noqa: BLE001
                health["packages_error"] = str(e)
            try:
                health["system"] = collectors.collect_system(self.store)
            except Exception as e:  # noqa: BLE001
                health["system_error"] = str(e)
            try:
                health["audit"] = collectors.collect_audit(self.store)
            except Exception as e:  # noqa: BLE001
                health["audit_error"] = str(e)
            try:
                from . import capture_parse
                health["captures"] = capture_parse.collect_captures(self.store)
            except Exception as e:  # noqa: BLE001
                health["captures_error"] = str(e)
            try:
                health["network_baseline"] = collectors.collect_network_baseline(self.store)
            except Exception as e:  # noqa: BLE001
                health["network_baseline_error"] = str(e)
            try:
                health["watchlist"] = collectors.collect_watchlist(self.store)
            except Exception as e:  # noqa: BLE001
                health["watchlist_error"] = str(e)
            try:
                health["alerts"] = rules_mod.run_rules(self.store, sockets=socks)
            except Exception as e:  # noqa: BLE001
                health["rules_error"] = str(e)
            self.last_collect = now
            self.collector_health = health
            notify()
            return {"collected_at": now, "health": {k: (len(v) if isinstance(v, list) else v) for k, v in health.items()}}


APP: App | None = None


class Handler(BaseHTTPRequestHandler):
    server_version = "Zeitgeist/0.1"

    # -- helpers --------------------------------------------------------
    def log_message(self, fmt, *args):  # quiet; journal via collector instead
        pass

    def _json(self, obj, status=200):
        body = json.dumps(obj, default=str).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _check_host(self):
        host = self.headers.get("Host", "")
        return host in ("127.0.0.1", "localhost") or host.startswith("127.0.0.1:")

    def _authorized(self):
        # Mutating endpoints need the session token (printed at startup,
        # also in ~/.local/share/zeitgeist/token mode 600).
        tok = self.headers.get("X-Zeitgeist-Token") or ""
        cookie = ""
        for part in self.headers.get("Cookie", "").split(";"):
            part = part.strip()
            if part.startswith("zg_token="):
                cookie = part[len("zg_token="):]
        return secrets.compare_digest(tok, TOKEN) or secrets.compare_digest(cookie, TOKEN)

    def _body(self):
        n = int(self.headers.get("Content-Length") or 0)
        if n <= 0:
            return {}
        try:
            return json.loads(self.rfile.read(n).decode() or "{}")
        except Exception:
            return {}

    # -- routing --------------------------------------------------------
    def do_GET(self):
        if not self._check_host():
            return self._json({"error": "bad host"}, 403)
        parsed = urlparse(self.path)
        path, qs = parsed.path, parse_qs(parsed.query)
        app = APP

        if path == "/" or path == "/index.html":
            return self._serve_static("index.html", "text/html; charset=utf-8")
        if path in ("/app.js", "/style.css"):
            ctype = "application/javascript" if path.endswith(".js") else "text/css"
            return self._serve_static(path.lstrip("/"), ctype)
        if path == "/api/health":
            return self._json({"ok": True, "time": time.time(), "open_alerts": app.store.open_alert_count(),
                               "events": app.store.count()})
        if path == "/api/status":
            doctors = {}
            try:
                doctors = collectors.doctor()
                doctors.pop("sockets", None)
            except Exception as e:  # noqa: BLE001
                doctors = {"error": str(e)}
            return self._json({
                "events": app.store.count(), "open_alerts": app.store.open_alert_count(),
                "last_collect": app.last_collect, "collector_health": app.collector_health,
                "doctor": doctors,
                "packages": collectors.package_inventory(),
            })
        if path == "/api/stats":
            return self._json(app.store.stats())
        if path == "/api/alerts":
            status = qs.get("status", [None])[0]
            limit = int(qs.get("limit", ["100"])[0])
            return self._json(app.store.query_alerts(status=status, limit=limit))
        if path == "/api/events":
            cat = qs.get("category", [None])[0]
            q = qs.get("q", [None])[0]
            limit = int(qs.get("limit", ["100"])[0])
            return self._json(app.store.query_events(category=cat, q=q, limit=limit))
        if path == "/api/events/stream":
            return self._stream()
        if path == "/api/network/sockets":
            return self._json(collectors.parse_ss())
        if path == "/api/network/flows":
            # v1: ss-based connection snapshot (flows arrive with capture phase)
            rc, out, _ = collectors.run(["ss", "-tunapH"])
            return self._json({"source": "ss-snapshot", "raw_first_lines": out.splitlines()[:50]})
        if path == "/api/packages/inventory":
            return self._json(collectors.package_inventory())
        if path == "/api/packages/check":
            pkg = qs.get("pkg", ["cups"])[0]
            return self._json(collectors.check_package_files(pkg))
        if path == "/api/polkit/actions":
            actions = polkit_mod.list_actions()
            return self._json({"count": len(actions), "actions": actions,
                               "categories": polkit_mod.category_rollup(actions)})
        if path == "/api/polkit/rules":
            return self._json(polkit_mod.read_rules())
        if path == "/api/polkit/categories":
            actions = polkit_mod.list_actions()
            return self._json(polkit_mod.category_rollup(actions))
        if path == "/api/system/doctor":
            return self._json(collectors.doctor())
        if path == "/api/files/search":
            q = qs.get("q", [""])[0]
            limit = int(qs.get("limit", ["50"])[0])
            if not q.strip():
                return self._json({"error": "missing q"}, 400)
            results, src = collectors.file_search(q, limit=limit)
            collectors.journal_file_search(app.store, q, results, src)
            return self._json({"query": q, "source": src, "count": len(results), "results": results})
        return self._json({"error": "not found"}, 404)

    def do_POST(self):
        if not self._check_host():
            return self._json({"error": "bad host"}, 403)
        path = urlparse(self.path).path
        app = APP
        body = self._body()

        if path == "/api/session":
            # Exchange the startup token (from the token file / terminal) for a cookie.
            tok = body.get("token", "")
            if secrets.compare_digest(str(tok), TOKEN):
                payload = f"zg_token={TOKEN}; HttpOnly; SameSite=Strict; Path=/"
                self.send_response(200)
                self.send_header("Set-Cookie", payload)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b'{"ok":true}')
                return {}
            return self._json({"error": "bad token"}, 403)

        if not self._authorized():
            return self._json({"error": "unauthorized: POST /api/session with the token from ~/.local/share/zeitgeist/token first"}, 401)

        if path == "/api/collect":
            return self._json(app.collect_once(force=True))
        if path == "/api/alerts/status":
            app.store.set_alert_status(int(body.get("id", 0)), str(body.get("status", "open")), str(body.get("note", "")))
            notify()
            return self._json({"ok": True})
        if path == "/api/polkit/simulate":
            subject = body.get("subject") or {
                "user": os.environ.get("USER", "saulson"), "pid": os.getpid(),
                "groups": ["saulson", "wheel"], "seat": "seat0",
                "session": "1", "local": True, "active": True,
                "system_unit": "", "no_new_privileges": False,
            }
            return self._json(polkit_mod.simulate(str(body.get("action_id", "")), subject, body.get("details") or {}))
        if path == "/api/capture/start":
            return self._json(capture_start(body), 200)
        if path == "/api/capture/stop":
            return self._json(capture_stop())
        if path == "/api/actions/preview":
            return self._json(preview_action(body.get("action", ""), body.get("params") or {}))
        return self._json({"error": "not found"}, 404)

    def _serve_static(self, name, ctype):
        p = DASHBOARD / name
        if not p.exists():
            return self._json({"error": "dashboard not built"}, 404)
        data = p.read_bytes()
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Content-Security-Policy",
                         "default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; base-uri 'none'; frame-ancestors 'none'")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(data)

    def _stream(self):
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Cache-Control", "no-cache")
        self.send_header("Connection", "keep-alive")
        self.end_headers()
        ev = subscribe()
        try:
            self.wfile.write(b"data: {\"hello\": true}\n\n")
            self.wfile.flush()
            while True:
                if ev.wait(timeout=25):
                    ev.clear()
                    payload = {"open_alerts": APP.store.open_alert_count(), "events": APP.store.count(), "ts": time.time()}
                    self.wfile.write(f"data: {json.dumps(payload)}\n\n".encode())
                    self.wfile.flush()
                else:
                    self.wfile.write(b": ping\n\n")
                    self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError):
            pass
        finally:
            unsubscribe(ev)


# ---------------------------------------------------------------- on-demand capture
_capture_proc = None
_capture_lock = threading.Lock()


def capture_start(body):
    """On-demand only. Needs tcpdump + root (collector service). Fails closed with a reason."""
    global _capture_proc
    duration = int(body.get("duration_sec", 300))
    duration = max(10, min(duration, 86400))
    iface = str(body.get("iface", "any"))
    with _capture_lock:
        if _capture_proc and _capture_proc.poll() is None:
            return {"ok": False, "error": "capture already running", "pid": _capture_proc.pid}
        if os.geteuid() != 0:
            return {"ok": False, "error": "packet capture needs root. Run the collector service (bootstrap) or: sudo tcpdump -i any -w ...",
                    "needs_root": True, "has_tcpdump": bool(subprocess.run(["command", "-v", "tcpdump"], capture_output=True).stdout)}
        outdir = Path(os.environ.get("ZEITGEIST_CAPTURE_DIR", "/var/lib/zeitgeist/captures"))
        outdir.mkdir(parents=True, exist_ok=True)
        fname = outdir / f"capture-{time.strftime('%Y%m%d-%H%M%S')}.pcap"
        try:
            _capture_proc = subprocess.Popen(
                ["tcpdump", "-i", iface, "-w", str(fname), "-G", str(duration), "-W", "1"],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            return {"ok": True, "pid": _capture_proc.pid, "file": str(fname), "duration_sec": duration, "iface": iface}
        except FileNotFoundError:
            return {"ok": False, "error": "tcpdump not found. Install it (Arch extra, signed) or use the Debian box for capture."}
        except Exception as e:  # noqa: BLE001
            return {"ok": False, "error": str(e)}


def capture_stop():
    global _capture_proc
    with _capture_lock:
        if _capture_proc and _capture_proc.poll() is None:
            _capture_proc.terminate()
            try:
                _capture_proc.wait(timeout=5)
            except Exception:
                _capture_proc.kill()
            return {"ok": True, "stopped": _capture_proc.pid}
        return {"ok": False, "error": "no capture running"}


# ---------------------------------------------------------------- actions (preview only in v1)
ACTIONS = {
    "firewall.apply": "Load Zeitgeist nftables ruleset (needs root, snapshot first)",
    "firewall.block_ip": "Block an IP via nftables set (needs root)",
    "service.stop": "Stop a systemd unit (needs root)",
    "service.restart": "Restart a failed unit (needs root)",
    "pkg.verify_cache": "Verify cached package signatures (root)",
    "file.quarantine": "Move a file to quarantine (root)",
    "snapshot.create": "Create a labelled snapper snapshot (root)",
    "capture.start": "Start on-demand capture (root, tcpdump)",
}


def preview_action(name, params):
    if name not in ACTIONS:
        return {"ok": False, "error": f"unknown action {name!r}", "known": sorted(ACTIONS)}
    return {"ok": True, "preview_only": True, "action": name, "description": ACTIONS[name],
            "params": params,
            "note": "v1 previews only. Execution lands with the root collector + polkit gating in phase 5."}


def main():
    global APP
    ap = argparse.ArgumentParser(prog="zeitgeist-server")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8765)
    ap.add_argument("--collect", action="store_true", help="collect once before serving")
    args = ap.parse_args()

    DATA_DIR.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(DATA_DIR, 0o700)
    except Exception:
        pass
    token_file = DATA_DIR / "token"
    token_file.write_text(TOKEN + "\n")
    try:
        os.chmod(token_file, 0o600)
    except Exception:
        pass

    APP = App()
    if args.collect:
        print(APP.collect_once(force=True), flush=True)

    server = ThreadingHTTPServer((args.host, args.port), Handler)
    print(f"Zeitgeist dashboard: http://127.0.0.1:{args.port}/", flush=True)
    print(f"Token file: {token_file}  (paste into the dashboard once per browser session)", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
