#!/usr/bin/env bash
# Zeitgeist bootstrap — installs the root collector pieces.
# YOU run this (with sudo). It prints a dry-run plan first; pass --apply to do it.
#
#   sudo bash scripts/bootstrap.sh            # dry run, shows everything
#   sudo bash scripts/bootstrap.sh --apply    # installs
#   sudo bash scripts/bootstrap.sh --apply --enable-auditd
#   sudo bash scripts/bootstrap.sh --apply --takeover-zeitgeist   # mask GNOME zeitgeist + import its DB
#
# Nothing here touches your password. Authentication stays with sudo/polkit/the desktop agent.
set -uo pipefail

APPLY=0; ENABLE_AUDITD=0; TAKEOVER=0
for a in "$@"; do
  case "$a" in
    --apply) APPLY=1 ;;
    --enable-auditd) ENABLE_AUDITD=1 ;;
    --takeover-zeitgeist) TAKEOVER=1 ;;
    *) echo "unknown arg: $a" >&2; exit 2 ;;
  esac
done

SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DESKTOP_USER="${SUDO_USER:-saulson}"
echo "Zeitgeist bootstrap  (apply=$APPLY auditd=$ENABLE_AUDITD takeover=$TAKEOVER)"
echo "Source: $SRC   desktop user: $DESKTOP_USER"
echo

run() { echo "+ $*"; if [[ $APPLY -eq 1 ]]; then "$@"; fi; }

echo "== directories =="
run install -d -m 0755 /etc/zeitgeist /var/lib/zeitgeist /var/lib/zeitgeist/captures
run install -d -m 0755 /usr/lib/zeitgeist
# nested subvolume note: captures must NOT be snapshotted. If /var/lib/zeitgeist
# is on the root subvolume, snapper EXCLUDE handling is documented in README.
run chown root:root /var/lib/zeitgeist/captures
run chmod 0700 /var/lib/zeitgeist/captures

echo "== code (root-owned, never user-writable) =="
run cp -a "$SRC/src/zeitgeist" /usr/lib/zeitgeist/
run install -d -m 0755 /usr/share/zeitgeist/dashboard
run cp -a "$SRC/dashboard/." /usr/share/zeitgeist/dashboard/
run cp -a "$SRC/README.md" /usr/lib/zeitgeist/README.md
run chmod -R a-w /usr/lib/zeitgeist/zeitgeist

echo "== CLI shim =="
if [[ $APPLY -eq 1 ]]; then
  cat > /usr/local/bin/zeitgeist <<'EOS'
#!/usr/bin/env bash
export PYTHONPATH="/usr/lib/zeitgeist${PYTHONPATH:+:$PYTHONPATH}"
export ZEITGEIST_DB="${ZEITGEIST_DB:-/var/lib/zeitgeist/zeitgeist.db}"
exec python3 -m zeitgeist "$@"
EOS
  chmod 0755 /usr/local/bin/zeitgeist
else
  echo "+ write /usr/local/bin/zeitgeist"
fi

echo "== systemd units =="
run cp -a "$SRC/systemd/zeitgeist-collector.service" /etc/systemd/system/
run cp -a "$SRC/systemd/zeitgeist-web.service" /etc/systemd/system/
if [[ $APPLY -eq 1 ]]; then systemctl daemon-reload; fi
run systemctl enable --now zeitgeist-collector.service
echo "  (zeitgeist-web.service installed but NOT enabled in v1: the root collector serves the dashboard on :8765)"

echo "== polkit policy (our own actions; defaults require admin auth) =="
run cp -a "$SRC/polkit/org.zeitgeist.policy" /usr/share/polkit-1/actions/
run install -d -m 0750 -o root -g polkitd /etc/polkit-1/rules.d
if [[ $APPLY -eq 1 && ! -f /etc/polkit-1/rules.d/10-zeitgeist.rules ]]; then
  cp "$SRC/polkit/10-zeitgeist.rules.example" /etc/polkit-1/rules.d/10-zeitgeist.rules
  chown root:polkitd /etc/polkit-1/rules.d/10-zeitgeist.rules
  chmod 0640 /etc/polkit-1/rules.d/10-zeitgeist.rules
  echo "Installed example rules (all NO by default except comments). Edit, then they apply instantly."
fi

echo "== firewall (block UDP/443 QUIC at boot) =="
run install -d -m 0755 /etc/zeitgeist
run install -m 0644 "$SRC/config/block-udp443.nft" /etc/zeitgeist/block-udp443.nft
run cp -a "$SRC/systemd/zeitgeist-firewall.service" /etc/systemd/system/
run systemctl enable --now zeitgeist-firewall.service

echo "== watchlist timer (checks missing-file watchlist every 5 min) =="
run cp -a "$SRC/systemd/zeitgeist-watchlist.service" /etc/systemd/system/
run cp -a "$SRC/systemd/zeitgeist-watchlist.timer" /etc/systemd/system/
run systemctl enable --now zeitgeist-watchlist.timer

echo "== weekly triage timer (false-positive cleanup, Sun 03:00) =="
run cp -a "$SRC/scripts/weekly_triage.py" /usr/lib/zeitgeist/weekly_triage.py
run cp -a "$SRC/systemd/zeitgeist-triage.service" /etc/systemd/system/
run cp -a "$SRC/systemd/zeitgeist-triage.timer" /etc/systemd/system/
run systemctl enable --now zeitgeist-triage.timer

echo "== pacman hook (record transactions into the store) =="
run install -m 0644 "$SRC/config/pacman-hook.hook" /etc/pacman.d/hooks/99-zeitgeist.hook

if [[ $ENABLE_AUDITD -eq 1 ]]; then
  echo "== auditd (execve/connect attribution) =="
  run install -m 0640 "$SRC/config/audit-zeitgeist.rules" /etc/audit/rules.d/99-zeitgeist.rules
  run systemctl enable --now auditd.service
  run augenrules --load
else
  echo "== auditd: skipped (pass --enable-auditd). Without it, flows cannot be attributed to processes reliably."
fi

if [[ $TAKEOVER -eq 1 ]]; then
  echo "== Zeitgeist takeover (GNOME activity logger -> this tool) =="
  echo "  mask user units, shadow D-Bus activation, hide autostart, import DB. Packages stay installed."
  if [[ $APPLY -eq 1 ]]; then
    sudo -u "$DESKTOP_USER" env HOME="/home/$DESKTOP_USER" XDG_RUNTIME_DIR="/run/user/$(id -u "$DESKTOP_USER")" DBUS_SESSION_BUS_ADDRESS="unix:path=/run/user/$(id -u "$DESKTOP_USER")/bus" systemctl --user mask zeitgeist.service zeitgeist-fts.service || true
    sudo -u "$DESKTOP_USER" env HOME="/home/$DESKTOP_USER" XDG_RUNTIME_DIR="/run/user/$(id -u "$DESKTOP_USER")" DBUS_SESSION_BUS_ADDRESS="unix:path=/run/user/$(id -u "$DESKTOP_USER")/bus" systemctl --user stop zeitgeist.service zeitgeist-fts.service || true
    install -d -m 0755 "/home/$DESKTOP_USER/.local/share/dbus-1/services" "/home/$DESKTOP_USER/.config/autostart"
    cat > "/home/$DESKTOP_USER/.local/share/dbus-1/services/org.gnome.zeitgeist.Engine.service" <<'EOF'
[D-BUS Service]
Name=org.gnome.zeitgeist.Engine
SystemdService=zeitgeist.service
EOF
    cat > "/home/$DESKTOP_USER/.config/autostart/zeitgeist-datahub.desktop" <<'EOF'
[Desktop Entry]
Hidden=true
EOF
    chown -R "$DESKTOP_USER:$DESKTOP_USER" "/home/$DESKTOP_USER/.local/share/dbus-1" "/home/$DESKTOP_USER/.config/autostart"
    echo "  Import: python3 -m zeitgeist.import_zeitgeist  (run as $DESKTOP_USER)"
  fi
fi

echo
if [[ $APPLY -eq 1 ]]; then
  echo "Done. Dashboard: http://127.0.0.1:8765/   (token: run the web service once, see journalctl -u zeitgeist-web)"
  echo "Undo: systemctl disable --now zeitgeist-collector zeitgeist-web; rm /etc/systemd/system/zeitgeist-*.service /usr/share/polkit-1/actions/org.zeitgeist.policy"
else
  echo "Dry run only. Re-run with --apply when ready."
fi
