#!/usr/bin/env bash
# End-to-end workflow on the organisers' Atlas sample, run locally (the fallback when Actions is slow):
#   code submission -> build-time scan -> gate BLOCK -> developer feedback (comment + SARIF)
#   -> Ripple's verified fixes applied -> gate passes -> start that build and check it answers.
# Usage: scripts/e2e.sh            (from the repository root; PYTHON=... to choose the interpreter)
set -u
cd "$(dirname "$0")/.."
PY="${PYTHON:-python}"
export PYTHONPATH="code/src" RIPPLE_HOME="${RIPPLE_HOME:-$(mktemp -d)/ripple}"
ATLAS=code/samples/atlas
ORG=code/samples/org-packs/atlas.yaml
OUT="${OUT:-$(mktemp -d)}"
fail() { echo "E2E FAILED: $1" >&2; exit 1; }
step() { printf '\n== %s\n' "$1"; }

step "1. Code submission: official candidate B (new customer summary endpoint)"
BAD="$ATLAS/exercises/candidate-b.patch"; GOOD="$ATLAS/exercises/candidate-a.patch"
[ -f "$BAD" ] && [ -f "$GOOD" ] || fail "Atlas exercise patches not found"

step "2. Build-time scan and policy gate"
"$PY" -m ripple scan "$ATLAS" --patch "$BAD" --org-pack "$ORG" --format json -o "$OUT/scan-b.json" >/dev/null
code=$?
[ "$code" -eq 1 ] || fail "expected the gate to BLOCK candidate B (exit 1), got exit $code"
"$PY" - "$OUT/scan-b.json" <<'PYEOF'
import json, sys
d = json.load(open(sys.argv[1]))
print(f"gate: {d['gate']['verdict']} ({len(d['gate']['blocking'])} blocking)")
for b in d["gate"]["blocking"]:
    print("  -", b)
PYEOF

step "3. Developer feedback: review comment and SARIF"
"$PY" -m ripple scan "$ATLAS" --patch "$BAD" --org-pack "$ORG" --format md -o "$OUT/comment.md" >/dev/null
"$PY" -m ripple scan "$ATLAS" --patch "$BAD" --org-pack "$ORG" --format sarif -o "$OUT/ripple.sarif" >/dev/null
[ -s "$OUT/comment.md" ] && [ -s "$OUT/ripple.sarif" ] || fail "feedback files were not written"
sed -n '1,8p' "$OUT/comment.md"

step "4. Remediation: apply Ripple's verified fix for every blocking finding"
FIXED="$(mktemp -d)/atlas"; mkdir -p "$FIXED"; cp -R "$ATLAS/." "$FIXED/"
(cd "$FIXED" && { git apply --unsafe-paths "$OLDPWD/$BAD" 2>/dev/null || patch -s -p1 < "$OLDPWD/$BAD"; }) || fail "could not apply candidate B to a copy of Atlas"
round=0
while :; do
  round=$((round + 1))
  "$PY" -m ripple scan "$ATLAS" --head-dir "$FIXED" --org-pack "$ORG" --format json -o "$OUT/scan-fix-$round.json" >/dev/null 2>&1
  code=$?
  [ "$code" -eq 0 ] && break
  [ "$code" -eq 1 ] && [ "$round" -le 5 ] || fail "re-scan of the working copy failed (exit $code, round $round)"
  read -r SID FID WHAT < <("$PY" -c "import json,sys; d=json.load(open(sys.argv[1])); b=d['gate']['blocking'][0].split(' @ ')[0].split(); print(d['scan_id'], b[0], '_'.join(b[2:]))" "$OUT/scan-fix-$round.json")
  echo "-- fix $round: $FID ${WHAT//_/ }"
  "$PY" -m ripple fix "$FID" --scan "$SID" --repo "$ATLAS" --head-dir "$FIXED" --org-pack "$ORG" --verify -o "$OUT/fix-$round.patch" 2>/dev/null \
    | sed -n '/^VERIFICATION/,$p'
  [ "${PIPESTATUS[0]}" -eq 0 ] || fail "the fix for $FID was not VERIFIED"
  (cd "$FIXED" && patch -s -p1 < "$OUT/fix-$round.patch") || fail "the verified fix for $FID did not apply"
done

step "5. Corrected change (candidate B plus Ripple's fixes): re-scan and PR gate"
"$PY" -m ripple scan "$ATLAS" --head-dir "$FIXED" --org-pack "$ORG" --format md -o "$OUT/comment-fixed.md" >/dev/null 2>&1
code=$?
[ "$code" -eq 0 ] || fail "expected the corrected change to pass the gate (exit 0), got exit $code"
sed -n '1,3p' "$OUT/comment-fixed.md"
"$PY" -m ripple scan "$ATLAS" --patch "$GOOD" --org-pack "$ORG" --format md -o "$OUT/comment-a.md" >/dev/null 2>&1 \
  || fail "the organisers' own corrected version (candidate A) should also pass"
echo "the organisers' own corrected version (candidate A) also passes"

step "5b. Release gate: the whole corrected build, legacy findings included"
# The PR gate blocks what a change caused. Promotion is stricter: no critical/high may ship without a fix or an approved exception.
"$PY" -m ripple scan "$FIXED" --release --org-pack "$ORG" --format json -o "$OUT/release-1.json" >/dev/null 2>&1
code=$?
[ "$code" -eq 1 ] || fail "expected the release gate to block the legacy SQL injection (exit 1), got exit $code"
read -r SID FID WHAT < <("$PY" -c "import json,sys; d=json.load(open(sys.argv[1])); b=d['gate']['blocking'][0].split(' @ ')[0].split(); print(d['scan_id'], b[0], '_'.join(b[2:]))" "$OUT/release-1.json")
echo "release BLOCKED by a legacy finding the PR gate rightly did not block: $FID ${WHAT//_/ }"
"$PY" -m ripple fix "$FID" --scan "$SID" --repo "$FIXED" --org-pack "$ORG" --verify -o "$OUT/release-fix.patch" 2>/dev/null | sed -n '/^VERIFICATION/,$p'
[ "${PIPESTATUS[0]}" -eq 0 ] || fail "the fix for $FID was not VERIFIED"
(cd "$FIXED" && patch -s -p1 < "$OUT/release-fix.patch") || fail "the verified fix for $FID did not apply"
"$PY" -m ripple scan "$FIXED" --release --org-pack "$ORG" --format md -o "$OUT/release-2.md" >/dev/null 2>&1 \
  || fail "expected the release gate to pass once the legacy finding is fixed"
echo "release gate passes: no critical/high finding left in the build"

step "6. Deploy check: start the corrected build and call its health route"
RUN="$FIXED"
PORT="${E2E_PORT:-18080}"
PYABS="$(command -v "$PY")"
case "$PYABS" in /*) ;; *) PYABS="$PWD/$PYABS" ;; esac
(cd "$RUN" && exec env PYTHONPATH=src ATLAS_DATABASE_URL="sqlite+pysqlite:///$RUN/e2e.db" ATLAS_DOCUMENT_ROOT="$RUN/documents" \
   "$PYABS" -m uvicorn atlas_order_services.main:app --port "$PORT" --log-level warning >/dev/null 2>&1) &
SERVER=$!
status=000
for _ in $(seq 1 20); do
  status="$(curl -s -o /dev/null -m 2 -w '%{http_code}' "http://127.0.0.1:$PORT/health" || true)"
  [ "$status" = "200" ] && break
  sleep 0.5
done
anon="$(curl -s -o /dev/null -m 2 -w '%{http_code}' "http://127.0.0.1:$PORT/api/v1/customers/1/summary" || true)"
kill "$SERVER" 2>/dev/null; wait "$SERVER" 2>/dev/null
[ "$status" = "200" ] || fail "the corrected build did not answer /health (status $status)"
echo "corrected build answered GET /health with 200"
[ "$anon" = "401" ] || [ "$anon" = "403" ] || fail "the new route answered an anonymous call with $anon; expected 401"
echo "anonymous GET /api/v1/customers/1/summary answered $anon (the fix holds in the running service)"

printf '\nE2E OK: blocked -> feedback -> verified fixes applied -> passed -> running. Outputs in %s\n' "$OUT"
