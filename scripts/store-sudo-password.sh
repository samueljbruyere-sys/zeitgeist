#!/usr/bin/env bash
# Store your sudo password ONCE, in the GNOME keyring (preferred) or a 0600 file.
# Run this yourself in a terminal. Never paste your password into chat.
#
#   bash scripts/store-sudo-password.sh          # keyring via secret-tool
#   bash scripts/store-sudo-password.sh --file   # ~/.local/share/zeitgeist/.sudo.pass (0600)
#   bash scripts/store-sudo-password.sh --remove # delete both
set -euo pipefail

SVC="zeitgeist-sudo"; USER_NAME="${USER:-saulson}"
FILE_DIR="${XDG_DATA_HOME:-$HOME/.local/share}/zeitgeist"
FILE="$FILE_DIR/.sudo.pass"

read -r -s -p "sudo password for $USER_NAME (hidden, ends with Enter): " PW; echo
[ -n "$PW" ] || { echo "empty password, aborting" >&2; exit 1; }

case "${1:-keyring}" in
  --file)
    install -d -m 700 "$FILE_DIR"
    printf '%s' "$PW" > "$FILE"
    chmod 600 "$FILE"
    echo "Stored at $FILE (0600). Delete anytime: rm $FILE"
    ;;
  --remove)
    secret-tool clear service "$SVC" 2>/dev/null || true
    rm -f "$FILE"
    echo "Removed stored sudo credential."
    exit 0
    ;;
  *)
    # Verify the password actually works before storing it.
    printf '%s' "$PW" | sudo -S -v >/dev/null 2>&1 || { echo "sudo rejected that password; not storing." >&2; exit 1; }
    printf '%s' "$PW" | secret-tool store --label="Zeitgeist sudo ($USER_NAME)" service "$SVC" user "$USER_NAME"
    echo "Stored in GNOME keyring (service=$SVC). Zeitgeist tooling reads it via secret-tool, never writes it to disk."
    ;;
esac
unset PW
echo "Done. Zeitgeist will now run sudo without prompting (while the keyring/file exists)."
echo "To revoke: bash scripts/store-sudo-password.sh --remove   (give it any password, it is not used for --remove)"
