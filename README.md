# Zeitgeist

A single-host SIEM for one user, on one machine, behind one router you control.

**Hidden == anomalous. No traffic you cannot see.**

Everything is collected, normalized into one hash-chained event store,
correlated into alerts, and shown in a loopback-only web dashboard.
Privileged actions stay behind polkit. Nothing is blocked, changed, or
captured without you asking.

This tool takes over the name *and the job* of the GNOME `zeitgeist`
activity logger, if you choose (`--takeover-zeitgeist` in the bootstrap).
The GNOME packages stay installed; masking + shadowing is one command to undo.

## Quick start (no root needed)

```bash
cd ~/Projects/zeitgeist
PYTHONPATH=src python3 -m zeitgeist collect
PYTHONPATH=src python3 -m zeitgeist status
PYTHONPATH=src python3 -m zeitgeist alerts
PYTHONPATH=src python3 -m zeitgeist polkit categories
PYTHONPATH=src python3 -m zeitgeist polkit simulate --action org.freedesktop.policykit.exec

PYTHONPATH=src python3 -m zeitgeist.server --collect
# dashboard: http://127.0.0.1:8765/
# token:     ~/.local/share/zeitgeist/token  (paste once in the browser)
```

Zero third-party dependencies: Python 3.14 stdlib + `python-dbus` /
`python-gobject` (already installed), `gjs` for the polkit simulator
(SpiderMonkey, the same engine family polkitd itself uses).

## Sudo without the password fatigue

Don't paste your password into chat or into scripts. Store it **once, in
your GNOME keyring**, from your own terminal:

```bash
cd ~/Projects/zeitgeist
bash scripts/store-sudo-password.sh          # keyring (preferred)
# or: bash scripts/store-sudo-password.sh --file   # 0600 file fallback
scripts/zg-sudo --check                       # verify it works
scripts/zg-sudo id                            # use it
bash scripts/store-sudo-password.sh --remove  # revoke anytime
```

`zg-sudo` reads the keyring/file in memory, pipes it to `sudo -S`, and
never echoes it. A cached `sudo -v` timestamp also satisfies it.
Revoke = delete the keyring entry / file; nothing else changes.

## Install the root collector (when you're ready)

```bash
sudo bash scripts/bootstrap.sh                 # dry run — prints the plan
sudo bash scripts/bootstrap.sh --apply         # install collector + dashboard services
sudo bash scripts/bootstrap.sh --apply --enable-auditd --takeover-zeitgeist
```

The bootstrap installs root-owned code to `/usr/lib/zeitgeist`, a hardened
systemd collector (`zeitgeist-collector.service`, port 8765, loopback),
our polkit policy (`org.zeitgeist.*`, admin-auth by default), an example
rules file at `/etc/polkit-1/rules.d/10-zeitgeist.rules` (polkitd applies
edits instantly), and a pacman hook. It does **not** load firewall rules
or enable auditd unless you pass the flags.

## What's here (v1)

| Area | Status |
|---|---|
| Event store (SQLite, hash-chained) | ✅ |
| journald collector + classifier | ✅ |
| Sockets (`ss`) + unattributed-listener detection | ✅ |
| Packages (pacman.log, inventory, missing-file checks) | ✅ |
| System (failed units, doctor) | ✅ |
| Detection rules v1 | ✅ |
| Loopback dashboard + SSE + token-gated actions | ✅ |
| Polkit explainer: 284 actions, categories, rule files, gjs simulator | ✅ |
| On-demand packet capture (root + tcpdump) + pcap parser (`net.dns`/`net.flow` events) | ✅ |
| File search: plocate index + walk fallback, every search journalled; `fsearch` GUI (extra repo) | ✅ |
| Watchlist timer (systemd, 5 min): missing package files + gateway-MAC baseline, alerts on any change | ✅ |
| Weekly triage timer (Sun 03:00): artifact/stale false-positive cleanup, `cbh` advisory verdicts on network alerts | ✅ |
| auditd source, flow attribution, packet archive | ⏳ phase 2 (bootstrap flag ready) |
| Vetted actions behind polkit (firewall, service mgmt, snapshots) | ⏳ phase 5 (preview API ready) |
| Router (Debian box) syslog/observer mode | ⏳ phase 6 |
| GNOME Zeitgeist takeover | ✅ bootstrap flag + importer |

## Design rules

1. Collect from everything that can tell us something.
2. Normalize to one schema; enrich with inventory/baseline so "new" is computable.
3. Correlate: single-event, threshold, sequence, drift, absence.
4. Hidden == anomalous: unowned file, unattributed flow, deleted-binary
   process, unit with no package — each is a finding on its own.
5. Single user: any other uid, new account/group, or second session is a finding.
6. No traffic you cannot see: capture health (drops, uncovered interfaces)
   is itself monitored.
7. Respond only on approval, through vetted operations, snapshot first.

## Layout

```
src/zeitgeist/   store.py collectors.py polkit.py rules.py server.py cli.py
dashboard/       index.html app.js style.css   (vanilla, no build step)
scripts/         bootstrap.sh  store-sudo-password.sh  zg-sudo
systemd/         collector (root) + web (user) units
polkit/          org.zeitgeist.policy + example rules
config/          pacman hook, audit rules, reference nftables
tests/           smoke tests (store, collectors, simulator)
```

Data lives in `~/.local/share/zeitgeist/` (user mode) or
`/var/lib/zeitgeist/` (root collector mode). Captures go to
`/var/lib/zeitgeist/captures` (mode 0700, root-only — add it to snapper's
exclude list so snapshots never copy packets).

## Uninstall

```bash
sudo systemctl disable --now zeitgeist-collector zeitgeist-web
sudo rm /etc/systemd/system/zeitgeist-*.service \
        /usr/share/polkit-1/actions/org.zeitgeist.policy \
        /etc/polkit-1/rules.d/10-zeitgeist.rules \
        /etc/pacman.d/hooks/99-zeitgeist.hook
# user-mode data:
rm -rf ~/.local/share/zeitgeist
```
