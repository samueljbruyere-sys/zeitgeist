"""zeitgeist CLI: status / alerts / search / tail / polkit / doctor / collect."""
from __future__ import annotations

import argparse
import json
import os
import sys
import time
from pathlib import Path

from . import collectors, polkit as polkit_mod
from .store import Store

DATA_DIR = Path(os.environ.get("ZEITGEIST_DATA", Path.home() / ".local/share/zeitgeist"))
DB = Path(os.environ.get("ZEITGEIST_DB", DATA_DIR / "zeitgeist.db"))


def fmt_event(e):
    ts = time.strftime("%H:%M:%S", time.localtime(e["ts"])) if e.get("ts") else "--:--:--"
    sev = e.get("severity", "info")[:4].upper()
    return f"{ts} [{sev}] {e.get('category','?'):<8} {e.get('event_type','?'):<24} {json.dumps(e.get('target',{}), default=str)[:110]}"


def main(argv=None):
    ap = argparse.ArgumentParser(prog="zeitgeist")
    sub = ap.add_subparsers(dest="cmd", required=True)

    sub.add_parser("status")
    sub.add_parser("doctor")
    sub.add_parser("collect")
    p = sub.add_parser("alerts"); p.add_argument("--all", action="store_true"); p.add_argument("--limit", type=int, default=50)
    p = sub.add_parser("search"); p.add_argument("q"); p.add_argument("--limit", type=int, default=50)
    p = sub.add_parser("tail"); p.add_argument("--category"); p.add_argument("-n", type=int, default=30)
    p = sub.add_parser("find"); p.add_argument("q"); p.add_argument("--limit", type=int, default=50)
    p = sub.add_parser("polkit"); p.add_argument("what", nargs="?", default="list",
                                                 choices=["list", "categories", "rules", "simulate", "explain"])
    p.add_argument("--action"); p.add_argument("--user", default=os.environ.get("USER", "saulson"))

    args = ap.parse_args(argv)
    store = Store(DB)

    if args.cmd == "status":
        print(f"DB: {DB}")
        print(f"Events: {store.count()}  Open alerts: {store.open_alert_count()}")
        inv = collectors.package_inventory()
        print(f"Packages: {inv['total']} total, {inv['explicit']} explicit, {inv['foreign_count']} foreign/AUR")
        for u in collectors.failed_units():
            print(f"  FAILED: {u}")
        socks = collectors.parse_ss()
        print(f"Sockets: {len(socks)}  Listeners unattributed: {sum(1 for s in socks if s['state']=='LISTEN' and not s['attributed'])}")
        return 0

    if args.cmd == "doctor":
        print(json.dumps(collectors.doctor(), indent=2, default=str)[:12000])
        return 0

    if args.cmd == "collect":
        from . import rules as rules_mod
        n1 = collectors.collect_journal(store, lines=200)
        socks = collectors.collect_sockets(store)
        n2 = collectors.collect_packages(store, tail_lines=300)
        n3 = collectors.collect_system(store)
        try:
            n4 = collectors.collect_audit(store)
        except Exception:
            n4 = 0
        alerts = rules_mod.run_rules(store, sockets=socks)
        try:
            from . import capture_parse
            cap = capture_parse.collect_captures(store)
        except Exception:
            cap = {}
        try:
            collectors.collect_network_baseline(store)
        except Exception:
            pass
        try:
            cap["watchlist"] = collectors.collect_watchlist(store)
        except Exception:
            pass
        print(f"journald={n1} sockets={len(socks)} pacman={n2} system={n3} audit={n4} captures={cap} new-alert-events={len(alerts)}")
        return 0

    if args.cmd == "alerts":
        for a in store.query_alerts(status=None if args.all else "open", limit=args.limit):
            print(f"#{a['id']} [{a['severity']}] {a['rule']} :: {a['title']}")
            if a.get("detail"):
                print(f"    {a['detail'][:300]}")
        return 0

    if args.cmd == "search":
        for e in store.query_events(q=args.q, limit=args.limit):
            print(fmt_event(e))
        return 0

    if args.cmd == "tail":
        for e in reversed(store.query_events(category=args.category, limit=args.n)):
            print(fmt_event(e))
        return 0

    if args.cmd == "find":
        results, src = collectors.file_search(args.q, limit=args.limit)
        collectors.journal_file_search(store, args.q, results, src)
        print(f"# {len(results)} results via {src} (journalled)")
        for r in results:
            print(r)
        return 0

    if args.cmd == "polkit":
        if args.what in ("list", "explain"):
            actions = polkit_mod.list_actions()
            if args.what == "explain" and args.action:
                for a in actions:
                    if a["id"] == args.action:
                        print(json.dumps(a, indent=2))
                        return 0
                print(f"action not found: {args.action}", file=sys.stderr)
                return 1
            for a in actions:
                print(f"{a['id']:<55} {a.get('category',''):<28} active={a.get('implicit_active','?')}")
            print(f"\n{len(actions)} actions")
            return 0
        if args.what == "categories":
            for c in polkit_mod.category_rollup(polkit_mod.list_actions()):
                print(f"{c['category']:<32} n={c['count']:<4} no-password(active)={c['no_password_active']:<4} admin-auth={c['admin_auth_active']}")
                print(f"    {c['blurb']}")
            return 0
        if args.what == "rules":
            data = polkit_mod.read_rules()
            for f in data["files"]:
                print(f"{f['path']}  readable={f['readable']}")
                if f.get("content"):
                    print(f["content"][:1500])
                    print("---")
                elif f.get("error"):
                    print(f"    ({f['error']})")
            return 0
        if args.what == "simulate":
            action = args.action or "org.freedesktop.policykit.exec"
            subject = {"user": args.user, "pid": os.getpid(), "groups": [args.user, "wheel"],
                       "seat": "seat0", "session": "1", "local": True, "active": True,
                       "system_unit": "", "no_new_privileges": False}
            print(json.dumps(polkit_mod.simulate(action, subject), indent=2))
            return 0
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
