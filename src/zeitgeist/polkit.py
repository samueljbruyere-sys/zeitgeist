"""Polkit explainer: every action, every rule file, categorized --
plus a faithful simulator (gjs, the same JS engine family polkitd uses).

The simulator labels its results as simulated; the authoritative answer
comes from polkitd via CheckAuthorization (pkcheck). spawn() is never
executed -- it is recorded.
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import tempfile
from pathlib import Path

RULE_DIRS = [Path("/etc/polkit-1/rules.d"), Path("/usr/share/polkit-1/rules.d")]
ACTION_DIRS = [Path("/usr/share/polkit-1/actions")]

# namespace prefix -> (category, blurb)
CATEGORIES = [
    ("org.freedesktop.systemd1", "systemd services & units", "Start/stop/enable units, timers, machines"),
    ("org.freedesktop.login1", "Sessions & power", "Login sessions, reboot/shutdown, inhibitors"),
    ("org.freedesktop.timedate1", "Time & locale", "Clock, timezone, locale"),
    ("org.freedesktop.hostname1", "Hostname", "Set hostname"),
    ("org.freedesktop.timesync1", "Time sync", "NTP configuration"),
    ("org.freedesktop.network1", "Network (systemd-networkd)", "Links, addresses, routes via networkd"),
    ("org.freedesktop.NetworkManager", "NetworkManager", "Connections, Wi-Fi, VPN, secrets"),
    ("org.freedesktop.udisks2", "Disks & drives", "Mount, format, partition, encrypt volumes"),
    ("org.freedesktop.upower", "Power devices", "Batteries, suspend devices"),
    ("org.freedesktop.policykit", "pkexec & the authority itself", "Running programs as root; managing the authority"),
    ("org.freedesktop.accounts", "User accounts", "Create/modify users and groups"),
    ("org.freedesktop.home1", "Home directories", "Homes via systemd-homed"),
    ("org.freedesktop.bolt", "Thunderbolt", "Device authorization"),
    ("org.freedesktop.import1", "Image import", "Import images into machines (systemd-import)"),
    ("io.systemd", "systemd (other)", "Credentials, cryptenroll, mount, sysext, sysinstall, imds"),
    ("org.omarchy", "Omarchy", "Omarchy's own privileged helpers"),
    ("org.gtk.vfs", "GVFS file operations", "Trash, move, mount via GVfs"),
    ("org.opensuse.cupspkhelper", "Printing", "CUPS printer administration"),
    ("power-profiles-daemon", "Power profiles", "performance/balanced/power-saver switching"),
    ("org.debian.pcsc", "Smartcards", "PC/SC daemon"),
    ("org.zeitgeist", "Zeitgeist (this tool)", "Our own vetted actions"),
    ("org.freedesktop.resolve1", "DNS resolver (resolved)", "DNS servers, LLMNR/mDNS, cache flushing"),
    ("org.freedesktop.machine1", "Machines & containers", "systemd-nspawn/machinectl containers and VMs"),
    ("org.freedesktop.sysupdate1", "System updates (sysupdate)", "Component updates via systemd-sysupdate"),
    ("org.freedesktop.portable1", "Portable services", "systemd portable services"),
    ("org.freedesktop.locale1", "Time & locale", "Locale configuration"),
    ("org.freedesktop.UPower", "Power devices", "Batteries, power profiles, charging limits"),
]


def categorize(action_id: str) -> tuple[str, str]:
    for prefix, label, blurb in CATEGORIES:
        if action_id.startswith(prefix):
            return label, blurb
    return "Other", "Uncategorized action"


def parse_pkaction_verbose() -> list[dict]:
    """Parse `pkaction --verbose` (284 actions). Falls back to plain list."""
    try:
        p = subprocess.run(["pkaction", "--verbose"], capture_output=True, text=True, timeout=30)
        text = p.stdout
    except Exception:
        return []
    actions, cur = [], None
    for line in text.splitlines():
        # action ids start at column 0 and contain a dot; indented fields don't count
        if line and not line[0].isspace() and re.match(r"^[A-Za-z0-9_.-]+\.[A-Za-z0-9_.-]+:$", line):
            if cur:
                actions.append(cur)
            cur = {"id": line.strip().rstrip(":")}
            continue
        if cur is None:
            continue
        m = re.match(r"\s+(description|message|vendor|vendor_url|icon|implicit any|implicit inactive|implicit active):\s*(.*)$", line)
        if m:
            key, val = m.group(1).replace(" ", "_"), m.group(2).strip()
            cur[key] = val
    if cur:
        actions.append(cur)
    for a in actions:
        cat, blurb = categorize(a["id"])
        a["category"], a["category_blurb"] = cat, blurb
    return actions


def list_actions():
    actions = parse_pkaction_verbose()
    if actions:
        return actions
    # fallback: action ids only
    try:
        p = subprocess.run(["pkaction"], capture_output=True, text=True, timeout=30)
        ids = [l.strip().rstrip(":") for l in p.stdout.splitlines() if l.strip()]
    except Exception:
        ids = []
    out = []
    for i in ids:
        cat, blurb = categorize(i)
        out.append({"id": i, "category": cat, "category_blurb": blurb})
    return out


def read_rules() -> dict:
    """Rules in polkitd order: lexical by basename, /etc before /usr on ties."""
    files = []
    for d in (RULE_DIRS[1], RULE_DIRS[0]):  # collect then sort like polkitd
        try:
            entries = sorted(d.glob("*.rules"))
        except Exception:
            entries = []
        for f in entries:
            item = {"path": str(f), "dir": str(d), "name": f.name}
            try:
                item["content"] = f.read_text(errors="replace")[:20000]
                item["readable"] = True
            except PermissionError:
                item["content"] = ""
                item["readable"] = False
                item["error"] = "permission denied (root-only; readable when the collector runs as root)"
            except Exception as e:  # noqa: BLE001
                item["content"] = ""
                item["readable"] = False
                item["error"] = str(e)
            files.append(item)
    # polkitd ordering: sort by basename; /etc wins ties
    files.sort(key=lambda x: (x["name"], 0 if x["dir"].startswith("/etc/") else 1))
    return {"files": files, "count": len(files)}


def category_rollup(actions: list[dict]) -> list[dict]:
    by = {}
    for a in actions:
        by.setdefault(a.get("category", "Other"), []).append(a)
    rollup = []
    for label, items in sorted(by.items()):
        nopass = [a for a in items if str(a.get("implicit_active", "")).strip() == "yes"]
        admins = [a for a in items if str(a.get("implicit_active", "")).strip().startswith("auth_admin")]
        rollup.append({
            "category": label,
            "blurb": items[0].get("category_blurb", ""),
            "count": len(items),
            "no_password_active": len(nopass),
            "admin_auth_active": len(admins),
            "examples": [a["id"] for a in items[:5]],
        })
    return rollup


SIMULATOR_JS = r"""
// Faithful polkit rules simulator. spawn() is recorded, never executed.
const rules = [];
const adminRules = [];
const logs = [];
const spawns = [];
var polkit = {
  Result: { NO: "no", YES: "yes", AUTH_SELF: "auth_self", AUTH_SELF_KEEP: "auth_self_keep",
            AUTH_ADMIN: "auth_admin", AUTH_ADMIN_KEEP: "auth_admin_keep", NOT_HANDLED: null },
  addRule: function(fn) { rules.push(fn); },
  addAdminRule: function(fn) { adminRules.push(fn); },
  log: function(msg) { logs.push(String(msg)); },
  spawn: function(argv) { spawns.push(argv); throw new Error("spawn recorded, not executed: " + argv.join(" ")); }
};
function loadRules() {
  const paths = __RULE_PATHS__;
  for (let p of paths) {
    try {
      const src = Gio.File.new_for_path(p).load_contents(null)[1].toString();
      // evaluate in this scope so polkit.addRule registers here
      Function(src)();
    } catch (e) { logs.push("ERROR loading " + p + ": " + e); }
  }
}
__BODY__
"""

# We build the simulator as a gjs script generated per request.
def simulate(action_id: str, subject: dict, details: dict | None = None) -> dict:
    details = details or {}
    rule_paths = [str(f["path"]) for f in read_rules()["files"] if f.get("readable")]
    body = f"""
const action = {{
  id: {json.dumps(action_id)},
  lookup: function(key) {{ return ({json.dumps(details)}).hasOwnProperty(key) ? ({json.dumps(details)})[key] : undefined; }}
}};
const subj = {json.dumps(subject)};
subj.isInGroup = function(g) {{ return (subj.groups||[]).indexOf(g) >= 0; }};
subj.isInNetGroup = function(g) {{ return false; }};

let decided = null, decidedBy = null, adminDecided = null;
function makeActionSubject() {{ return [action, subj]; }}

const files = {json.dumps(rule_paths)};
for (let p of files) {{
  try {{
    let bytes = Gio.File.new_for_path(p).load_contents(null)[1];
    let src = new TextDecoder().decode(bytes);
    (0, eval)(src);
    // collect newly added rules
    for (let fn of __newRules) __allRules.push({{fn: fn, file: p}});
    __newRules.length = 0;
  }} catch(e) {{ logs.push("ERROR " + p + ": " + e); }}
}}
for (let r of __allRules) {{
  let v;
  try {{ v = r.fn(action, subj); }} catch(e) {{ logs.push("ERROR in " + r.file + ": " + e); continue; }}
  if (v !== null && v !== undefined) {{ decided = v; decidedBy = r.file; break; }}
}}
for (let fn of __allAdminRules) {{
  let v;
  try {{ v = fn(action, subj); }} catch(e) {{ continue; }}
  if (v) {{ adminDecided = v; break; }}
}}
print(JSON.stringify({{decided: decided, decided_by: decidedBy, admin_identities: adminDecided, logs: logs, spawns: spawns, rule_files: files}}));
"""
    prelude = """
const Gio = imports.gi.Gio;
const __allRules = [], __allAdminRules = [], __newRules = [];
const logs = [], spawns = [];
globalThis.polkit = {
  Result: { NO: "no", YES: "yes", AUTH_SELF: "auth_self", AUTH_SELF_KEEP: "auth_self_keep",
            AUTH_ADMIN: "auth_admin", AUTH_ADMIN_KEEP: "auth_admin_keep", NOT_HANDLED: null },
  addRule: function(fn) { __newRules.push(fn); },
  addAdminRule: function(fn) { __allAdminRules.push(fn); },
  log: function(msg) { logs.push(String(msg)); },
  spawn: function(argv) { spawns.push(argv); throw new Error("spawn recorded, not executed: " + argv.join(" ")); }
};
"""
    script = prelude + body
    with tempfile.NamedTemporaryFile("w", suffix=".js", delete=False) as tf:
        tf.write(script)
        path = tf.name
    try:
        p = subprocess.run(["gjs", path], capture_output=True, text=True, timeout=15)
        out = (p.stdout or "").strip()
        # last JSON line
        for line in reversed(out.splitlines()):
            line = line.strip()
            if line.startswith("{"):
                try:
                    res = json.loads(line)
                    res["simulated"] = True
                    res["stderr"] = p.stderr[:2000]
                    res["subject"] = subject
                    res["action_id"] = action_id
                    return res
                except Exception:
                    continue
        return {"simulated": True, "error": "simulator produced no result",
                "stdout": out[:2000], "stderr": p.stderr[:2000], "rc": p.returncode}
    except Exception as e:  # noqa: BLE001
        return {"simulated": True, "error": str(e)}
    finally:
        try:
            os.unlink(path)
        except Exception:
            pass
