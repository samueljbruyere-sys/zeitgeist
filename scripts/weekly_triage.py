#!/usr/bin/env python3
"""Weekly alert triage: kill false positives, keep real findings.

Adapted from Claude-BugHunter's triage-validation discipline (validate
before you keep a finding) to host-SIEM alerts:
  1. Artifact patterns (known collector false positives) -> resolved
  2. Live re-verification (is the condition still true?) -> stale resolved
  3. No recurrence in 7 days for time-bound rules -> stale resolved
  4. Everything else KEEP (noted, untouched)
For network alerts it also runs `cbh triage` (Claude-BugHunter) on a
generated finding and records the verdict as advisory evidence only --
its web-bug-bounty frame must never auto-close host findings.

Run:  python3 weekly_triage.py [--db PATH] [--dry-run]
Deployed as zeitgeist-triage.timer (Sun 03:00, Persistent).
"""
import argparse
import json
import os
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, "/usr/lib/zeitgeist")
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from zeitgeist.store import Store  # noqa: E402
from zeitgeist import collectors  # noqa: E402

CBH_CLI = Path(os.environ.get(
    "ZEITGEIST_CBH",
    "/home/saulson/Projects/reference/Claude-BugHunter/cbh/cli.py"))

# Loopback services whose listeners are explained inventory (attributed by
# the root collector; user-mode snapshots flag them 'unattributed').
KNOWN_LOOPBACK_PORTS = {53, 631, 5353, 8765, 8767, 19988, 39739, 44653, 49374}
KNOWN_GOOD_EXE_HINTS = ("networkmanager", "omarchy-agent-usage", "git-remote-https")


def classify(alert: dict):
    """Artifact check. Returns (verdict, reason) or (None, '') if not artifact."""
    rule = alert.get("rule", "")
    title = alert.get("title", "")
    detail = alert.get("detail", "") or ""

    # Classifier artifacts from bugs already fixed (historical alerts).
    if "pam.subprocess" in detail and "Password" in detail:
        return "ARTIFACT", "PAM password-relay misclassified as svc.failed (classifier fixed)"
    if rule == "svc.failed_unit" and title.strip().endswith("●"):
        return "ARTIFACT", "unit name was the literal bullet char (parser bug, fixed)"

    # NM port-0 / known-good service destinations.
    if rule == "net.first_seen_external":
        m = re.search(r":(\d+) via (\S+)", title)
        if m:
            port, exe = int(m.group(1)), m.group(2).lower()
            if port == 0:
                return "ARTIFACT", "port-0 NetworkManager connect (rule now filters port 0 + NM)"
            if any(h in exe for h in KNOWN_GOOD_EXE_HINTS):
                return "ARTIFACT", f"known-good service destination via {exe} (hunt-verified)"
            if "pacman" in exe:
                return "ARTIFACT", "pacman mirror destination (hunt-verified)"

    if rule == "net.dns_listener" and "Explained:" in detail:
        return "ARTIFACT", "explained DNSStubListenerExtra drop-in (omarchy-settings-dev)"

    # Explained loopback listeners.
    if rule in ("net.unattributed_listener", "net.new_listener"):
        port = None
        mm = re.search(r"127\.0\.0\.1:(\d+)", title)
        if mm:
            port = int(mm.group(1))
        if port in KNOWN_LOOPBACK_PORTS:
            return "ARTIFACT", f"explained loopback service on :{port} (inventory)"
    return None, ""


def live_stale(store, alert):
    """Re-verify the underlying condition. Returns reason string if stale, else None."""
    rule = alert.get("rule", "")
    title = alert.get("title", "")
    try:
        if rule == "pkg.files_missing":
            pkg = title.split(":")[0].strip()
            res = collectors.check_package_files(pkg, max_check=600)
            if res.get("package") and not res.get("missing"):
                return f"{pkg} files all present on re-check"
        elif rule == "svc.failed_unit":
            unit = title.split(":", 1)[-1].strip()
            failed = []
            for u in collectors.failed_units():
                toks = [t for t in u.split() if t != "●"]
                if toks:
                    failed.append(toks[0])
            if unit not in failed and unit != "●":
                return f"unit {unit} no longer failed"
        elif rule == "sys.auditd_off":
            rc, out, _ = collectors.run(["systemctl", "is-active", "auditd"])
            if out.strip() == "active":
                return "auditd is now active"
        elif rule == "sys.kernel_mismatch":
            import subprocess as sp
            running = sp.run(["uname", "-r"], capture_output=True, text=True, timeout=5).stdout.strip()
            installed = sp.run(["pacman", "-Q", "linux-omarchy"], capture_output=True, text=True, timeout=5).stdout.strip()
            iver = installed.split()[-1].split(":")[-1] if installed else ""
            if running and iver and running == iver:
                return "running kernel now matches installed package"
        elif rule in ("auth.login_burst", "proc.exec_writable", "auth.sudo_other_user"):
            # Time-bound: no corroborating source event in the last 7 days -> stale.
            src_type = {"auth.login_burst": "auth.login_failed",
                        "proc.exec_writable": "audit.execve",
                        "auth.sudo_other_user": "auth.sudo"}[rule]
            n = store.count_where("event_type=? AND ts>=?", (src_type, time.time() - 7 * 86400))
            if n == 0:
                return f"no {src_type} events in last 7 days (no recurrence)"
    except Exception:
        return None
    return None


def cbh_advisory(alert):
    """Run Claude-BugHunter `cbh triage` on a generated finding. Advisory only."""
    if alert.get("category") not in (None, "network") and not str(alert.get("rule", "")).startswith("net."):
        return ""
    if not CBH_CLI.exists():
        return "cbh unavailable"
    finding = (
        f"# {alert.get('title','')}\n\n"
        f"Severity: {alert.get('severity','')}\n"
        f"Rule: {alert.get('rule','')}\n"
        f"Target: {alert.get('target','')}\n"
        f"Scope: in-scope own host PC537 (internal audit, loopback services)\n"
        f"Detail: {alert.get('detail','')}\n"
        f"Evidence: Zeitgeist event store, auditd/journald collectors.\n"
    )
    try:
        with tempfile.NamedTemporaryFile("w", suffix=".md", delete=False) as tf:
            tf.write(finding)
            path = tf.name
        p = subprocess.run([sys.executable, str(CBH_CLI), "triage", path],
                           capture_output=True, text=True, timeout=60)
        os.unlink(path)
        m = re.search(r"VERDICT:\s*(\w+)", p.stdout or "")
        return f"cbh={m.group(1) if m else '?'}" \
            + (f" ({'; '.join(re.findall(r'failed (Q\\d(?:,Q\\d)*)', p.stdout or ''))})" if "failed" in (p.stdout or "") else "")
    except Exception as e:  # noqa: BLE001
        return f"cbh error: {e}"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--db", default=os.environ.get("ZEITGEIST_DB", "/var/lib/zeitgeist/zeitgeist.db"))
    ap.add_argument("--dry-run", action="store_true", help="report only, change nothing")
    args = ap.parse_args()

    store = Store(args.db)
    open_alerts = store.query_alerts(status="open", limit=1000)  # newest first
    kept, killed = [], []
    seen_fp = set()
    for a in open_alerts:
        fp = a.get("fingerprint") or ""
        if fp and fp in seen_fp:
            killed.append((a, "STALE", "duplicate of a newer open alert (superseded)", ""))
            continue
        if fp:
            seen_fp.add(fp)
        verdict, reason = classify(a)
        if not verdict:
            stale = live_stale(store, a)
            if stale:
                verdict, reason = "STALE", stale
        advisory = cbh_advisory(a) if a.get("rule", "").startswith("net.") else ""
        if verdict:
            killed.append((a, verdict, reason, advisory))
        else:
            kept.append((a, advisory))

    summary = {"open": len(open_alerts), "kept": len(kept),
               "resolved": len(killed), "dry_run": bool(args.dry_run),
               "killed_rules": {}}
    for a, verdict, reason, advisory in killed:
        summary["killed_rules"][a["rule"]] = summary["killed_rules"].get(a["rule"], 0) + 1
        print(f"[{verdict}] #{a['id']} {a['rule']} :: {a['title'][:90]} — {reason}"
              + (f" | {advisory}" if advisory else ""))
        if not args.dry_run:
            store.set_alert_status(a["id"], "resolved",
                                   f"weekly-triage {verdict}: {reason}" + (f" | {advisory}" if advisory else ""))
            store.add_event(source="weekly-triage", category="system", event_type="triage.resolved",
                            severity="info", target={"alert_id": a["id"], "rule": a["rule"]},
                            details={"verdict": verdict, "reason": reason, "advisory": advisory})
    if not args.dry_run and open_alerts:
        store.add_event(source="weekly-triage", category="system", event_type="triage.weekly_summary",
                        severity="info", target={"open": len(open_alerts), "kept": len(kept), "resolved": len(killed)},
                        details=summary)
    print(json.dumps(summary))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
