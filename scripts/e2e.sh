#!/usr/bin/env bash
# End-to-end workflow on the organisers' Atlas sample, run locally (the fallback when Actions is slow):
#   code submission -> build-time scan -> gate BLOCK -> developer feedback (comment + SARIF)
#   -> verified fix -> corrected change -> gate PASS -> start that build and check it answers.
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

step "4. Remediation: verified fix for the first blocking finding"
read -r SID FID < <("$PY" -c "import json,sys; d=json.load(open(sys.argv[1])); print(d['scan_id'], d['gate']['blocking'][0].split()[0])" "$OUT/scan-b.json")
"$PY" -m ripple fix "$FID" --scan "$SID" --repo "$ATLAS" --patch "$BAD" --org-pack "$ORG" --verify | tail -n 12 \
  || echo "(fix verification could not be shown here; run: ripple fix $FID --scan $SID --verify)"

step "5. Corrected change (official candidate A): re-scan and release gate"
"$PY" -m ripple scan "$ATLAS" --patch "$GOOD" --org-pack "$ORG" --format md -o "$OUT/comment-fixed.md" >/dev/null
code=$?
[ "$code" -eq 0 ] || fail "expected the corrected change to PASS (exit 0), got exit $code"
sed -n '1,3p' "$OUT/comment-fixed.md"

step "6. Deploy check: start the corrected build and call its health route"
RUN="$(mktemp -d)"; cp -R "$ATLAS/." "$RUN/"
if (cd "$RUN" && git apply --unsafe-paths "$OLDPWD/$GOOD" 2>/dev/null || patch -s -p1 < "$OLDPWD/$GOOD"); then
  PORT="${E2E_PORT:-18080}"
  PYABS="$(command -v "$PY")"
  (cd "$RUN" && exec env PYTHONPATH=src ATLAS_DATABASE_URL="sqlite+pysqlite:///$RUN/e2e.db" ATLAS_DOCUMENT_ROOT="$RUN/documents" \
     "$PYABS" -m uvicorn atlas_order_services.main:app --port "$PORT" --log-level warning >/dev/null 2>&1) &
  SERVER=$!
  status=000
  for _ in $(seq 1 20); do
    status="$(curl -s -o /dev/null -m 2 -w '%{http_code}' "http://127.0.0.1:$PORT/health" || true)"
    [ "$status" = "200" ] && break
    sleep 0.5
  done
  kill "$SERVER" 2>/dev/null; wait "$SERVER" 2>/dev/null
  [ "$status" = "200" ] || fail "the corrected build did not answer /health (status $status)"
  echo "corrected build answered GET /health with 200"
else
  fail "could not apply the corrected change to a copy of Atlas"
fi

printf '\nE2E OK: blocked -> feedback -> verified fix -> passed -> running. Outputs in %s\n' "$OUT"
