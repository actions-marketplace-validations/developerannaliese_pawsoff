#!/bin/bash
# PawsOff hook wrapper — finds the best Node and runs the hook.
# This script survives nvm version switches and PATH changes.
# If Node can't be found, exit 1 so the hook blocks (fail-closed).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PAWSOFF="$SCRIPT_DIR/pawsoff.js"

if [ ! -f "$PAWSOFF" ]; then
  echo "PawsOff: pawsoff.js not found at $PAWSOFF — blocking action" >&2
  exit 1
fi

# Try these in order: nvm Node 22+, homebrew node, system node
for N in "$HOME/.nvm/versions/node"/v{25,24,23,22}.*/bin/node /opt/homebrew/bin/node /usr/local/bin/node; do
  if [ -x "$N" ] 2>/dev/null; then
    exec "$N" "$PAWSOFF" hook
  fi
done

# Last resort: whatever node is in PATH
if command -v node >/dev/null 2>&1; then
  exec node "$PAWSOFF" hook
fi

# No Node found — fail closed
echo "PawsOff: Node.js not found — blocking action to prevent unredacted data leaking" >&2
exit 1
