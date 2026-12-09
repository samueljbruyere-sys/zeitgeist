#!/usr/bin/env bash
# Convenience launcher (user mode, no install needed).
set -euo pipefail
cd "$(dirname "$0")"
export PYTHONPATH="$PWD/src${PYTHONPATH:+:$PYTHONPATH}"
if [[ $# -eq 0 ]]; then
  exec python3 -m zeitgeist.server --collect
fi
exec python3 -m zeitgeist "$@"
