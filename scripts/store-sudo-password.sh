#!/usr/bin/env bash
# Store your sudo password ONCE, in the GNOME keyring (preferred) or a 0600 file.
# Run this yourself in a terminal. Never paste your password into chat.
#
#   bash scripts/store-sudo-password.sh          # keyring, falling back to 0600 file
#   bash scripts/store-sudo-password.sh --file   # ~/.local/share/zeitgeist/.sudo.pass (0600)
#   bash scripts/store-sudo-password.sh --remove # delete both
#
# Safe to run from a root shell too: it drops to your desktop user first
# (the keyring lives in that user's session, not root's).
set -uo pipefail

SVC="zeitgeist-sudo"

# --- who is the desktop user? (determines home, keyring, session bus) ---
DESKTOP_USER=""
if [[ "${SUDO_USER:-}" && "${SUDO_USER}" != "root" ]]; then
  DESKTOP_USER="$SUDO_USER"
elif [[ "${EUID:-$(id -u)}" -eq 0 ]]; then
  DESKTOP_USER="$(getent passwd 1000 | cut -d: -f1)"
  [[ -n "$DESKTOP_USER" ]] || DESKTOP_USER="saulson"
else
  DESKTOP_USER="${USER:-$(id -un)}"
fi
DESKTOP_UID="$(id -u "$DESKTOP_USER" 2>/dev/null || echo 1000)"
DESKTOP_HOME="$(getent passwd "$DESKTOP_USER" | cut -d: -f6)"
[[ -n "$DESKTOP_HOME" ]] || DESKTOP_HOME="/home/$DESKTOP_USER"

# Running as root breaks secret-tool ("Cannot autolaunch D-Bus...") and
# would write the fallback file under /root. Re-exec as the desktop user.
if [[ "${EUID:-$(id -u)}" -eq 0 && "${ZEITGEIST_REEXEC:-}" != "1" ]]; then
  SCRIPT="$(readlink -f "$0")"
  echo "Running as root — switching to $DESKTOP_USER for keyring access…"
  exec runuser -u "$DESKTOP_USER" -- env \
    ZEITGEIST_REEXEC=1 HOME="$DESKTOP_HOME" USER="$DESKTOP_USER" LOGNAME="$DESKTOP_USER" \
    XDG_RUNTIME_DIR="/run/user/$DESKTOP_UID" \
    DBUS_SESSION_BUS_ADDRESS="unix:path=/run/user/$DESKTOP_UID/bus" \
    DISPLAY="${DISPLAY:-:0}" WAYLAND_DISPLAY="${WAYLAND_DISPLAY:-wayland-1}" \
    bash "$SCRIPT" "$@"
fi

USER_NAME="$DESKTOP_USER"
FILE_DIR="${XDG_DATA_HOME:-$DESKTOP_HOME/.local/share}/zeitgeist"
FILE="$FILE_DIR/.sudo.pass"

# Fill session-bus vars if this terminal lacks them (e.g. launched oddly).
if [[ -z "${XDG_RUNTIME_DIR:-}" || ! -d "${XDG_RUNTIME_DIR:-/nonexistent}" ]]; then
  export XDG_RUNTIME_DIR="/run/user/$DESKTOP_UID"
fi
if [[ -z "${DBUS_SESSION_BUS_ADDRESS:-}" && -S "/run/user/$DESKTOP_UID/bus" ]]; then
  export DBUS_SESSION_BUS_ADDRESS="unix:path=/run/user/$DESKTOP_UID/bus"
fi

write_file() {
  install -d -m 700 "$FILE_DIR"
  printf '%s' "$PW" > "$FILE"
  chmod 600 "$FILE"
  echo "Stored at $FILE (0600). Delete anytime: rm $FILE"
}

if [[ "${1:-}" == "--remove" ]]; then
  secret-tool clear service "$SVC" 2>/dev/null || true
  rm -f "$FILE"
  echo "Removed stored sudo credential."
  exit 0
fi

read -r -s -p "sudo password for $USER_NAME (hidden, ends with Enter): " PW; echo
[[ -n "${PW:-}" ]] || { echo "empty password, aborting" >&2; exit 1; }

case "${1:-keyring}" in
  --file)
    write_file
    ;;
  *)
    # Verify the password actually works before storing it.
    if ! printf '%s' "$PW" | sudo -S -v >/dev/null 2>&1; then
      echo "sudo rejected that password; not storing." >&2; exit 1
    fi
    if printf '%s' "$PW" | secret-tool store --label="Zeitgeist sudo ($USER_NAME)" service "$SVC" user "$USER_NAME" 2>/dev/null; then
      echo "Stored in GNOME keyring (service=$SVC). Zeitgeist tooling reads it via secret-tool, never writes it to disk."
    else
      echo "Keyring unavailable in this terminal — falling back to the 0600 file (same effect):"
      write_file
    fi
    ;;
esac
unset PW
echo "Done. Zeitgeist will now run sudo without prompting (while the keyring/file exists)."
echo "To revoke: bash scripts/store-sudo-password.sh --remove"
