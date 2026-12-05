#!/usr/bin/env bash
# End-to-end flow on a laptop, the same steps as the PR check (.github/workflows/ripple-pr.yml):
#
#   1. build     install check (or `--docker`: build the image and run every step inside it)
#   2. change    a throwaway git repo: base = the Atlas sample, head = base + candidate-b.patch (a real "PR")
#   3. scan      scripts/ripple-pr-scan.sh base head  ->  PR comment, SARIF, JSON, gate
#   4. gate      exit code 1 = BLOCK (the PR check goes red)
#   5. fix       `ripple fix <id> --verify` for each blocking finding: applied to a temp copy, rescanned,
#                tests + generated regression test. The verified patch is committed as the "fix commit".
#   6. rescan    the same step again  ->  PASS (the PR check goes green)
#
#   scripts/e2e.sh [--docker] [patch]        (default patch: code/samples/atlas/exercises/candidate-b.patch)
# Output: .ripple/e2e/ (comment-1-block.md, comment-2-pass.md, SARIF, fix patches). Offline. Never edits the checkout.
set -euo pipefail
ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
cd "$ROOT"

if [ "${1:-}" = "--docker" ]; then
  shift
  echo "== 1. build: docker image"
  docker build -q -t ripple . >/dev/null
  mkdir -p .ripple/e2e
  # the image has Ripple at /app; mount this checkout read-only for the scripts and the sample
  exec docker run --rm --network=none --user "$(id -u):$(id -g)" -e HOME=/tmp -e PYTHON=python -e E2E_IN_DOCKER=1 \
    -v "$ROOT:/src:ro" -v "$ROOT/.ripple/e2e:/out" -w /src ripple \
    bash -c 'cp -r /src /tmp/src && rm -rf /tmp/src/.venv && cd /tmp/src && E2E_OUT=/out bash scripts/e2e.sh "$@"' _ "$@"
fi

PATCH=${1:-code/samples/atlas/exercises/candidate-b.patch}
OUT=${E2E_OUT:-$ROOT/.ripple/e2e}
SVC=code/samples/atlas-demo                       # where the service lives inside the throwaway repo
ORG_PACK=$ROOT/code/samples/org-packs/atlas.yaml
if [ -z "${PYTHON:-}" ]; then
  if [ -x "$ROOT/.venv/bin/python" ]; then PYTHON=$ROOT/.venv/bin/python; else PYTHON=python3; fi
fi
export PYTHON PYTHONPATH="$ROOT/code/src" LLM_PROVIDER=none
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
export RIPPLE_HOME=$WORK/ripple-home
G=(git -C "$WORK/repo" -c user.name=ripple-e2e -c user.email=e2e@example.invalid -c commit.gpgsign=false)
step() { printf '\n== %s\n' "$*"; }
T0=$(date +%s)

if [ -z "${E2E_IN_DOCKER:-}" ]; then
  step "1. build: check the Python environment"
  "$PYTHON" -c 'import ripple, fastapi, bandit' || { echo "run: python3.14 -m venv .venv && .venv/bin/pip install -r code/requirements.txt" >&2; exit 2; }
fi

step "2. change: base = Atlas sample, head = base + $(basename "$PATCH")"
mkdir -p "$WORK/repo/$(dirname "$SVC")" "$OUT"
cp -r code/samples/atlas "$WORK/repo/$SVC"
"${G[@]}" init -q -b main
"${G[@]}" add -A && "${G[@]}" commit -qm "base: Atlas sample"
"${G[@]}" checkout -qb feature/customer-summary
"${G[@]}" apply --directory="$SVC" "$ROOT/$PATCH"
"${G[@]}" add -A && "${G[@]}" commit -qm "feat: customer summary endpoint"

scan() {   # scan <name> -> gate exit code; outputs copied to $OUT
  local rc=0
  REPO=$WORK/repo ORG_PACK=$ORG_PACK CHANGE_LABEL="feature/customer-summary" \
    bash "$ROOT/scripts/ripple-pr-scan.sh" main HEAD "$SVC" "$WORK/scan" 2> "$WORK/scan.log" || rc=$?
  cp "$WORK/scan/comment.md" "$OUT/comment-$1.md"
  cp "$WORK/scan/ripple.sarif" "$OUT/ripple-$1.sarif" 2>/dev/null || true
  echo "gate: $(cat "$WORK/scan/gate")  (exit $rc)  ->  $OUT/comment-$1.md"
  return $rc
}

step "3. scan the change (what the PR check runs)"
RC=0; scan 1-block || RC=$?
step "4. gate"
if [ "$RC" != 1 ]; then
  echo "expected BLOCK (exit 1), got exit $RC" >&2; tail -20 "$WORK/scan.log" >&2; exit 1
fi
"$PYTHON" - "$WORK/scan/ripple.json" <<'PY'
import json, sys
r = json.load(open(sys.argv[1]))
for line in r["gate"]["blocking"]:
    print("  ⛔", line)
PY

step "5. fix: one verified fix per blocking finding, committed like a developer would"
for round in 1 2 3; do
  ID=$("$PYTHON" -c 'import json,sys; b=json.load(open(sys.argv[1]))["gate"]["blocking"]; print(b[0].split()[0] if b else "")' "$WORK/scan/ripple.json")
  [ -z "$ID" ] && break
  rm -rf "$WORK/base" && mkdir -p "$WORK/base"
  "${G[@]}" archive main "$SVC" | tar -x -C "$WORK/base"
  echo "-- ripple fix $ID --verify"
  FRC=0
  "$PYTHON" -m ripple fix "$ID" --repo "$WORK/base/$SVC" --patch "$WORK/scan/change.diff" --org-pack "$ORG_PACK" --verify > "$WORK/fix.txt" 2>&1 || FRC=$?
  sed -n '/^VERIFICATION:/,$p' "$WORK/fix.txt"
  if [ "$FRC" != 0 ]; then echo "fix for $ID not verified" >&2; cat "$WORK/fix.txt" >&2; exit 1; fi
  # split the printed fix into the patch and the generated regression test
  "$PYTHON" - "$WORK/fix.txt" "$WORK/repo/$SVC" "$OUT/fix-$round-$ID.patch" <<'PY'
import pathlib, re, sys
text = pathlib.Path(sys.argv[1]).read_text()
body = text.split("\nVERIFICATION:", 1)[0]
patch, _, test = body.partition("\n# regression test → ")
patch = patch.split("\n", 1)[1].strip("\n") + "\n"           # drop the "# summary" line
pathlib.Path(sys.argv[3]).write_text(patch)
if test:
    rel, _, code = test.partition("\n")
    dest = pathlib.Path(sys.argv[2]) / rel.strip()
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(code.rstrip("\n") + "\n")
    print(f"   regression test written: {rel.strip()}")
PY
  "${G[@]}" apply --directory="$SVC" "$OUT/fix-$round-$ID.patch"
  "${G[@]}" add -A && "${G[@]}" commit -qm "fix($ID): $(head -1 "$WORK/fix.txt" | sed 's/^# //')"
  echo "   committed: $("${G[@]}" log -1 --format=%s)"
  RC=0; scan "2-after-fix-$round" >/dev/null || RC=$?
  [ "$RC" = 0 ] && break
done

step "6. rescan the fixed branch"
RC=0; scan 2-pass || RC=$?
if [ "$RC" != 0 ]; then echo "expected PASS after the fixes, got exit $RC" >&2; exit 1; fi
rm -f "$OUT"/comment-2-after-fix-*.md "$OUT"/ripple-2-after-fix-*.sarif
"${G[@]}" log --oneline main..HEAD | sed 's/^/   /'
echo
echo "E2E OK: BLOCK -> verified fix -> PASS in $(( $(date +%s) - T0 )) s. Artifacts: $OUT"
