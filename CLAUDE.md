# CLAUDE.md — Ripple (Code"IT"On 2026 · UC10 · Team 49)

Working notes for anyone (human or agent) changing this repository. Read this before editing code.
Status: **prototype** (not the final build). The core works end to end; polish (CI workflow, long docs, deck) is not done.
Team version of this file in ASD-STE100 Simplified Technical English: `docs/TEAM_GUIDE_STE.md`.
Remaining work and the 5-person split: `docs/TEAM_PLAN.md`. Frozen scope, red team: `docs/STRATEGY.md`. Decisions: `docs/DECISIONS.md`. Business case: `docs/BUSINESS_IMPACT.md`. Pitch + Q&A: `docs/PITCH_AND_QA.md`.

## 1. What we are building and why
UC10 asks for *adaptive, context-aware vulnerability detection*: review a change with the right surrounding context,
say what the change caused versus what was already there, keep engineering decisions, and help fix. The judges
(Wells Fargo engineers) score real-world value. Their pain: vulnerabilities found after deployment, a 2-day SLA for
highs, scanners that produce noise without context, and decisions that are forgotten.

**Ripple** is a layer on top of scanners (it runs its own rules and imports Bandit/SARIF):
1. **Diff mode with a context planner**: changed hunks → enclosing functions → callers/callees → auth guards, sibling
   routes, API contracts, tests, requirement docs. A budget applies (40 items / 3000 LOC); every item has a reason, and pruned items are listed.
2. **The seven statuses**: `newly_introduced`, `modified`, `exposed_by_change`, `pre_existing_relevant`,
   `pre_existing_unrelated`, `resolved`, plus an orthogonal `likely_non_actionable` verdict. Each change-related finding
   has `caused_by`, which names the changed lines.
3. **Evidence-based scoring**: contextual CVSS 3.1 (real formula), confidence factors, P0–P3 priority and SLA due dates.
4. **Policy gate**: modes `observe | warn | block`. It blocks only on change-related critical/high findings with confidence ≥ medium.
   Legacy debt is reported but does not block.
5. **Decision memory**: an append-only, hash-chained JSONL file. Each decision has machine-checked assumptions (`only_called_via`,
   `value_from_allowlist`, `no_network_io`, `route_has_auth`, `manual`), a validity date (max 90 days) and four-eyes approval for high/critical
   exceptions. **Drift**: when a change breaks an assumption, Ripple suspends the decision. A decision never suppresses a
   finding on its own. CSV history is imported as *precedents*, which are shown and never applied.
6. **Fix verifier**: the fix is applied to a temp copy. Ripple rescans, runs the repo's tests with coverage, and generates a
   regression test that must fail before the fix and pass after it. The verdict is VERIFIED, PARTIAL or FAILED. Verified fixes become *fix memory*.

Deterministic and offline. An LLM is **not** used (`LLM_PROVIDER=none`). That layer is designed (plan/02 §3.13) but not built.

## 2. Repository layout
```
code/src/ripple/            the package (PYTHONPATH=code/src)
  models.py                 Pydantic contracts used everywhere (Finding, ScanResult, GateResult…)
  index.py                  RepoIndex: files, functions, call graph, FastAPI routes + auth level
  packs/                    fastapi.yaml, python.yaml (sinks, guards), advisories.json (offline SCA snapshot)
  scanners/                 python_rules, api_rules (missing auth vs siblings), iac_rules, sca, external (Bandit, SARIF)
  validate.py               reachability chains, taint stitching, lookup-guard mitigation
  scoring.py                CVSS 3.1, confidence, priority/SLA
  correlate.py              merge duplicate findings across tools
  context.py                diff-mode context planner
  classify.py               the seven statuses + caused_by + attack-surface summary
  diffmode.py               diff parsing/applying (path-escape checks), git export
  engine.py                 full_scan(), diff_scan(), cached baseline under $RIPPLE_HOME/cache
  memory.py, ledger.py      decision memory, drift, applicability, hash chain, audit log
  policy.py, policy_default.yaml   gate
  remediate.py              fix templates + regression-test templates (sqli, missing_auth, logging, path) + verify_fix()
  reports.py                PR-comment markdown, SARIF 2.1.0, JSON, assessment worksheet (organisers' template)
  store.py                  scans saved under $RIPPLE_HOME/scans
  cli.py / __main__.py      `python -m ripple …`
  api.py + web/             FastAPI app + vanilla JS UI (3 screens: Review, Decision memory, Audit)
  demo.py                   seeds Atlas decisions D1–D5 (used by UI button, eval, tests)
  evaluate.py               `ripple eval` → docs/EVALUATION.md
code/samples/atlas/         organisers' sample repo — NEVER EDIT
code/samples/org-packs/atlas.yaml   the ONLY place Atlas-specific names live (auth guards, sanitizers, destinations)
code/samples/patches/       our extra patches (candidate C, D, counter-case, memory cases 1 and 3)
code/eval/ground_truth.yaml our labels (with reasons) for Atlas
code/test/                  pytest suite: 73 tests, offline (~65 s locally)
plan/                       design docs from the earlier planning session (00–05, MASTER_PROMPT)
```

## 3. Commands
```bash
# local (Python 3.14 venv at .venv)
PYTHONPATH=code/src .venv/bin/python -m pytest -q -p no:cacheprovider
PYTHONPATH=code/src .venv/bin/python -m ripple scan code/samples/atlas --org-pack code/samples/org-packs/atlas.yaml
PYTHONPATH=code/src .venv/bin/python -m ripple scan code/samples/atlas --patch code/samples/atlas/exercises/candidate-b.patch --org-pack code/samples/org-packs/atlas.yaml   # exit 1 = BLOCK
PYTHONPATH=code/src .venv/bin/python -m ripple fix F-xxxx --repo code/samples/atlas --patch <same patch> --org-pack … --verify
PYTHONPATH=code/src .venv/bin/python -m ripple memory --org-pack code/samples/org-packs/atlas.yaml seed-demo code/samples/atlas
PYTHONPATH=code/src .venv/bin/python -m ripple eval -o docs/EVALUATION.md --verify-fixes
PYTHONPATH=code/src APP_PORT=8080 .venv/bin/python -m ripple.api      # UI at http://localhost:8080
# container (what the organisers' checker does)
docker build -t ripple . && docker run --rm --network=none -e HOME=/tmp ripple python -m pytest -q -p no:cacheprovider
docker run -p 8080:8080 --env-file .env.example ripple
```
Exit codes: 0 = PASS/WARN, 1 = BLOCK (or failed verification / rejected approval), 2 = usage or runtime error.
`RIPPLE_HOME` (default `.ripple`, `/tmp/ripple` in the image) holds scans, the baseline cache and memory. Delete
`$RIPPLE_HOME/cache` after you change rules, or a diff scan will use a stale baseline.

## 4. Verified results (2026-12-05, see docs/EVALUATION.md)
- Scenario A: 16/16 labelled conditions detected with the correct verdict; 3/3 false-positive traps (G2, G5, G12) explained as non-actionable. Full scan ≈ 1.2 s.
- Scenario B (7 patches, 14 expected statuses): adaptive 14/14, changed-files-only 13/14 (misses *exposed* in C), naive
  full-scan + fingerprint diff 11/14. Gate correct on 7/7 (A PASS, B BLOCK). Diff scan ≈ 1.5 s.
- Scenario C: drift suspends D2 (candidate C) and D3 (candidate D); the counter-case keeps D2; case 1 is likely_applicable;
  case 3 is a conflict; fix memory D5 is shown on candidate B's SQLi.
- Fix verifier: 5/5 fixes VERIFIED (G1 SQLi, G3 logging, candidate-B SQLi, candidate-B auth, candidate-C exposed path traversal).
  Each one: finding gone on rescan, repo tests pass (~93% coverage), generated regression test fails before and passes after.
- Unseen-repo test (`test_generality.py`): a new unauthenticated SQLi in a tiny FastAPI app gets BLOCK.
- **Caveat to state honestly:** we built the rules while studying Atlas, so the Atlas scores show fit, not accuracy on unseen code.

## 5. Rules for changing this repo
- Hackathon rules: the freeze is **6:00 AM, 6 Dec 2026**. Only `main` counts. Never edit `submission.yaml`, `docs/Use case/`,
  `docs/Data and FAQs/` or `docs/Presentation template/`. Never commit secrets, `.env` or real data. Tests must pass offline.
- Never edit `code/samples/atlas/`. Put Atlas-specific knowledge in `org-packs/atlas.yaml`, never in the analysis code.
- Keep the core deterministic. No network access in tests. Each new feature needs a named user, a scored criterion, a test
  and a demo line (team rule: no bloat).
- If you change a rule, run the full suite and `ripple eval`, then update the numbers in §4 and in docs/EVALUATION.md.
- All UI text from the API goes through `esc()` in `web/app.js`. The API only scans repos under `RIPPLE_REPOS` (default `code/samples`).

## 6. Known deviations from the plan / open items
- Python 3.14 is the only interpreter, for both Ripple and Atlas (plan said 3.12). The fix verifier runs Atlas tests in this interpreter.
- Vanilla JS UI served by FastAPI instead of React (no build step, smaller image).
- No Semgrep; Bandit and SARIF import cover the "existing scanners" story.
- Not built yet: LLM layer, GitHub Actions PR workflow (`ripple-pr.yml`), `scripts/e2e.sh`, README rewrite (the template README
  is still there), BUSINESS_IMPACT/TECHNICAL docs, deck, demo video, deleting the placeholder READMEs in `code/test`/`artifacts`.
- Exposed path traversal in candidate C scores medium 6.5 (authenticated, read-only). The plan expected high.
- `access.md` (team names) is at the repo root. Decide whether it belongs in the submission.
