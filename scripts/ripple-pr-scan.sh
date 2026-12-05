#!/usr/bin/env bash
# Ripple as ONE pipeline step: review what a change does under one service path.
#
#   scripts/ripple-pr-scan.sh <base-rev> <head-rev> [scan-path] [out-dir]
#
# Works the same in GitHub Actions (ripple-pr.yml), Jenkins/GitLab, and on a laptop (scripts/e2e.sh).
# It compares <head-rev> with the merge base of <base-rev> (what a pull request shows) and writes:
#   <out-dir>/change.diff   the change, with paths relative to <scan-path>
#   <out-dir>/comment.md    the PR comment (first line is a marker, so CI updates one comment instead of adding more)
#   <out-dir>/ripple.sarif  SARIF 2.1.0 for code scanning / IDE viewers
#   <out-dir>/ripple.json   the full scan result
#   <out-dir>/gate          PASS | WARN | BLOCK | ERROR
# Exit code: 0 = PASS or WARN, 1 = BLOCK, 2 = error (fail closed: a broken scan never passes silently).
#
# Environment: REPO (git repository, default: the one this script is in), ORG_PACK, PYTHON, RIPPLE_HOME,
# CHANGE_LABEL (title of the review, e.g. "PR #12"). Nothing here uses the network.
set -euo pipefail

if [ $# -lt 2 ]; then
  sed -n '2,16p' "$0" >&2
  exit 2
fi
BASE_REV=$1
HEAD_REV=$2
SCAN_PATH=${3:-code/samples/atlas-demo}
SCAN_PATH=${SCAN_PATH%/}
OUT=${4:-.ripple/pr}

HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)          # Ripple's own checkout (code/src lives here)
REPO=${REPO:-$HERE}
ORG_PACK=${ORG_PACK:-$HERE/code/samples/org-packs/atlas.yaml}
if [ -z "${PYTHON:-}" ]; then
  if [ -x "$HERE/.venv/bin/python" ]; then PYTHON=$HERE/.venv/bin/python; else PYTHON=python3; fi
fi
export PYTHONPATH="$HERE/code/src${PYTHONPATH:+:$PYTHONPATH}"
export RIPPLE_HOME=${RIPPLE_HOME:-$(mktemp -d)}
export LLM_PROVIDER=none
LABEL=${CHANGE_LABEL:-change}
MARKER='<!-- ripple-pr-review -->'

mkdir -p "$OUT"
OUT=$(cd "$OUT" && pwd)
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
ripple() { "$PYTHON" -m ripple "$@"; }

finish() {   # finish <gate> <exit-code> <message>
  echo "$1" > "$OUT/gate"
  if [ -n "${3:-}" ]; then printf '%s\n## Ripple security review — %s\n\n%s\n' "$MARKER" "$LABEL" "$3" > "$OUT/comment.md"; fi
  echo "ripple-pr-scan: gate $1 (exit $2)" >&2
  exit "$2"
}

if ! MB=$(git -C "$REPO" merge-base "$BASE_REV" "$HEAD_REV" 2>/dev/null); then
  finish ERROR 2 "⛔ **Ripple could not run**: no merge base between \`$BASE_REV\` and \`$HEAD_REV\` (fetch the full history: \`fetch-depth: 0\`)."
fi

# The change, limited to the service path, with paths relative to it (the trailing slash keeps
# code/samples/atlas from also matching code/samples/atlas-demo).
git -C "$REPO" diff --no-color --relative="$SCAN_PATH/" "$MB" "$HEAD_REV" -- "$SCAN_PATH/" > "$OUT/change.diff"
if [ ! -s "$OUT/change.diff" ]; then
  finish PASS 0 "✅ No change under \`$SCAN_PATH\`: nothing to review."
fi

if git -C "$REPO" cat-file -e "$MB:$SCAN_PATH" 2>/dev/null; then
  # Base tree = the merge base, exported (the checkout is never modified). Ripple applies the change to a temp copy.
  git -C "$REPO" archive --format=tar "$MB" "$SCAN_PATH" | tar -x -C "$WORK"
  PATCH_FILE="$WORK/$(printf '%s' "$LABEL" | tr -cs 'A-Za-z0-9._-' '-').diff"   # its name titles the review
  cp "$OUT/change.diff" "$PATCH_FILE"
  set +e
  ripple scan "$WORK/$SCAN_PATH" --patch "$PATCH_FILE" --org-pack "$ORG_PACK" --format md -o "$OUT/comment.body.md"
  RC=$?
  set -e
  BOOTSTRAP=0
else
  # The path is new in this change: there is no baseline to compare with. Report everything, enforce nothing.
  git -C "$REPO" archive --format=tar "$HEAD_REV" "$SCAN_PATH" | tar -x -C "$WORK"
  set +e
  ripple scan "$WORK/$SCAN_PATH" --org-pack "$ORG_PACK" --format md -o "$OUT/comment.body.md"
  RC=$?
  set -e
  [ "$RC" -le 1 ] && RC=0
  BOOTSTRAP=1
fi

if [ "$RC" -gt 1 ] || [ ! -s "$OUT/comment.body.md" ]; then
  finish ERROR 2 "⛔ **Ripple failed to scan this change** (exit $RC). The check fails closed; see the job log."
fi

ripple report --format sarif -o "$OUT/ripple.sarif"
ripple report --format json -o "$OUT/ripple.json"
GATE=$("$PYTHON" -c 'import json,sys; g=json.load(open(sys.argv[1])).get("gate") or {}; print(g.get("verdict","PASS"))' "$OUT/ripple.json")
[ "$BOOTSTRAP" = 1 ] && GATE=PASS

{
  echo "$MARKER"
  if [ "$BOOTSTRAP" = 1 ]; then
    echo "> ℹ️ \`$SCAN_PATH\` is new in this change, so there is no baseline: this is a full scan, reported but **not enforced**."
    echo
  fi
  cat "$OUT/comment.body.md"
  echo
  echo "---"
  if [ "$RC" = 1 ]; then
    echo "**How to clear this gate:** fix the ⛔ findings above, or get a verified fix from Ripple on your laptop:"
    echo
    echo '```bash'
    echo "scripts/ripple-pr-scan.sh origin/<base> HEAD $SCAN_PATH   # same review as this check"
    echo "python -m ripple fix <finding-id> --repo <base copy of $SCAN_PATH> --patch .ripple/pr/change.diff --org-pack <org pack> --verify"
    echo '```'
    echo "\`ripple fix --verify\` applies the fix to a temp copy, rescans, runs the service's tests and a generated regression test. A human commits it; Ripple never pushes."
    echo
  fi
  echo "<sub>Ripple · deterministic, offline · SARIF attached to this run as an artifact · the gate blocks only change-related critical/high findings.</sub>"
} > "$OUT/comment.md"
rm -f "$OUT/comment.body.md"
finish "$GATE" "$RC"
