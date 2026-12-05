#!/usr/bin/env bash
# Ripple pre-commit hook: runs after `git add` and before the commit is created.
# It scans only the staged change, with the rest of the repository as context, and refuses the commit
# when that change introduces, modifies or exposes a critical/high finding.
#
# Settings (environment):
#   RIPPLE_PYTHON     interpreter that has Ripple installed (default: python)
#   RIPPLE_ORG_PACK   organisation pack; default .ripple/org.yaml in the repository (the file Ripple itself reads)
#   RIPPLE_HOOK_MODE  block (default) or warn (report, never refuse the commit)
# Skip once, deliberately: git commit --no-verify  (the pull-request check still applies)
set -u
ROOT="$(git rev-parse --show-toplevel 2>/dev/null)" || { echo "ripple: not a git repository" >&2; exit 2; }
PY="${RIPPLE_PYTHON:-python}"
ORG="${RIPPLE_ORG_PACK:-}"
for candidate in "$ROOT/.ripple/org.yaml" "$ROOT/.ripple/org-pack.yaml"; do
  [ -z "$ORG" ] && [ -f "$candidate" ] && ORG="$candidate"
done

if git -C "$ROOT" diff --cached --quiet; then
  exit 0                                     # nothing staged
fi

OUT="$(mktemp -t ripple-staged.XXXXXX)"
trap 'rm -f "$OUT"' EXIT
args=("$ROOT" --staged --format json --output "$OUT")
[ -n "$ORG" ] && args+=(--org-pack "$ORG")
"$PY" -m ripple scan "${args[@]}" 2>/dev/null
code=$?
if [ "$code" -ge 2 ] || [ ! -s "$OUT" ]; then
  echo "ripple: the scan could not run (exit $code); commit refused so a broken check is not mistaken for a pass." >&2
  echo "ripple: fix the set-up, or skip once with: git commit --no-verify" >&2
  exit 2
fi

"$PY" - "$OUT" <<'PYEOF'
import json, sys
d = json.load(open(sys.argv[1]))
gate = d.get("gate") or {}
surface = (d.get("attack_surface") or {}).get("verdict")
stats = d.get("context_stats") or {}
print(f"Ripple staged-change check: {gate.get('verdict', 'n/a')}  ({d.get('duration_ms', 0):.0f} ms, "
      f"{stats.get('files_in_scope', '?')}/{stats.get('files_total', '?')} files read)")
if surface:
    print(f"  attack surface: {surface}")
kinds = {}
for c in d.get("context_items", []):
    if c.get("kind") != "changed_hunk":
        kinds[c["kind"]] = kinds.get(c["kind"], 0) + 1
if kinds:
    print("  unchanged code read: " + ", ".join(f"{n} {k.replace('_', ' ')}" for k, n in sorted(kinds.items(), key=lambda kv: -kv[1]))
          + "  (reason for each: python -m ripple report --format md)")
for reason in gate.get("reasons", []):
    if "NOT analysed" in reason:
        print(f"  not analysed: {reason}")
by_id = {f["id"]: f for f in d.get("findings", [])}
for b in gate.get("blocking", []):
    print(f"  BLOCKING  {b}")
    f = by_id.get(b.split()[0], {})
    if f.get("change_rationale"):
        print(f"            why: {f['change_rationale']}")
    if f.get("impact"):
        print(f"            impact: {f['impact']}")
for w in gate.get("warnings", [])[:5]:
    print(f"  warning   {w}")
if gate.get("blocking"):
    first = gate["blocking"][0].split()[0]
    print(f"  fix:  python -m ripple fix {first} --scan {d.get('scan_id')} --verify")
    print("  skip once (the pull-request check still applies):  git commit --no-verify")
PYEOF

if [ "$code" -eq 1 ] && [ "${RIPPLE_HOOK_MODE:-block}" = "warn" ]; then
  echo "ripple: warn mode, commit allowed." >&2
  exit 0
fi
exit "$code"
