#!/usr/bin/env bash
# Install the Ripple pre-commit hook into a git repository.
# Usage: code/hooks/install-pre-commit.sh [path-to-repository]   (default: the current repository)
set -eu
HERE="$(cd "$(dirname "$0")" && pwd)"
TARGET="$(git -C "${1:-.}" rev-parse --show-toplevel)"
HOOK="$TARGET/.git/hooks/pre-commit"
if [ -e "$HOOK" ] && ! grep -q "Ripple pre-commit hook" "$HOOK"; then
  echo "ripple: $HOOK already exists and is not Ripple's; not overwriting it." >&2
  exit 1
fi
mkdir -p "$(dirname "$HOOK")"
cp "$HERE/pre-commit-hook.sh" "$HOOK"
chmod +x "$HOOK"
echo "ripple: installed $HOOK"
echo "ripple: it runs on every 'git commit' and scans the staged change before the commit is created."
