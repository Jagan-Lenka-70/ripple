#!/usr/bin/env bash
# Pre-commit hook: Ripple reviews the STAGED change before it leaves the laptop ("catch it before the PR").
# Same gate as the PR check: exit 1 (commit refused) only for change-related critical/high findings.
#
# Install, either way:
#   a) pre-commit framework, in .pre-commit-config.yaml:
#        - repo: local
#          hooks:
#            - id: ripple
#              name: Ripple security review (staged)
#              entry: scripts/pre-commit-ripple.sh
#              language: script
#              pass_filenames: false
#   b) plain git:   ln -s ../../scripts/pre-commit-ripple.sh .git/hooks/pre-commit
#
# Settings (environment): RIPPLE_SCAN_PATH (service root inside the repo, default: repo root), ORG_PACK,
# PYTHON, RIPPLE_BANDIT=1 (also run Bandit; slower). Skip once with `git commit --no-verify` (the PR check still runs).
set -euo pipefail
HERE=$(cd "$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")/.." && pwd)    # Ripple checkout
REPO=$(git rev-parse --show-toplevel)
SVC=${RIPPLE_SCAN_PATH:-.}
SVC=${SVC%/}
if [ -z "${PYTHON:-}" ]; then
  if [ -x "$HERE/.venv/bin/python" ]; then PYTHON=$HERE/.venv/bin/python; else PYTHON=python3; fi
fi
export PYTHONPATH="$HERE/code/src${PYTHONPATH:+:$PYTHONPATH}" LLM_PROVIDER=none
export RIPPLE_HOME=${RIPPLE_HOME:-$REPO/.ripple}
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

if [ "$SVC" = "." ]; then
  git -C "$REPO" diff --cached --no-color > "$WORK/staged.diff"
else
  git -C "$REPO" diff --cached --no-color --relative="$SVC/" -- "$SVC/" > "$WORK/staged.diff"
fi
[ -s "$WORK/staged.diff" ] || exit 0                       # nothing staged under the service

mkdir -p "$WORK/base/$SVC"
if git -C "$REPO" rev-parse -q --verify HEAD >/dev/null && git -C "$REPO" cat-file -e "HEAD:${SVC#.}" 2>/dev/null; then
  if [ "$SVC" = "." ]; then git -C "$REPO" archive HEAD | tar -x -C "$WORK/base"
  else git -C "$REPO" archive HEAD "$SVC" | tar -x -C "$WORK/base"; fi
else
  exit 0                                                     # first commit of this service: no baseline yet
fi

ARGS=(scan "$WORK/base/$SVC" --patch "$WORK/staged.diff" --format md -o "$WORK/review.md")
[ -n "${ORG_PACK:-}" ] && ARGS+=(--org-pack "$ORG_PACK")
[ "${RIPPLE_BANDIT:-0}" = 1 ] || ARGS+=(--no-bandit)
rc=0
"$PYTHON" -m ripple "${ARGS[@]}" 2> "$WORK/err.log" || rc=$?
if [ "$rc" -gt 1 ]; then
  echo "ripple: the scan failed (exit $rc); commit allowed, the PR check will run it again" >&2
  cat "$WORK/err.log" >&2
  exit 0
fi
# the gate lines only; the full review is in $RIPPLE_HOME/scans and `python -m ripple report`
sed -n '2,/^### /p' "$WORK/review.md" | sed '$d' >&2
grep '^ripple: gate' "$WORK/err.log" >&2 || true
if [ "$rc" = 1 ]; then
  echo "ripple: commit refused. Full review: PYTHONPATH=$HERE/code/src $PYTHON -m ripple report | less" >&2
fi
exit "$rc"
