#!/bin/bash
# PawsOff hook wrapper — finds the best Node and runs the hook.
# This script survives nvm version switches and PATH changes.
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PAWSOFF="$SCRIPT_DIR/pawsoff.js"

# Try these in order: nvm Node 22+, homebrew node, system node
for N in "$HOME/.nvm/versions/node"/v{25,24,23,22}.*/bin/node /opt/homebrew/bin/node /usr/local/bin/node; do
  if [ -x "$N" ] 2>/dev/null; then
    exec "$N" "$PAWSOFF" hook
  fi
done

# Last resort: whatever node is in PATH
exec node "$PAWSOFF" hook
