# CLAUDE.md — Ripple (Code"IT"On 2026 · UC10 · Team 49)

Working notes for anyone (human or agent) changing this repository. Read this before editing code.
Status: **prototype**. The engine, the PR workflow, the pre-commit hook, `ripple learn` and the evaluations work end to end. The deck is in `docs/`. `docs/REQUIREMENTS.md` maps each line of the problem statement and the FAQ to where it is met. The demo video is the team's open item.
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
7. **Repository profile (`ripple learn`)**: writes a repository's own guards, wrappers and library sinks to `.ripple/org.yaml`.
   An entry learned from a finding somebody else made (`--from` SARIF or CSV) takes effect only if Ripple then reports that
   finding itself. A guard, or a label from the local model, is written as `proposed` and has no effect until a person
   approves it by name. See `docs/LEARN.md`.

The core is deterministic and offline. A local model is optional and off by default (`LLM_PROVIDER=none`): `model_review.py`
is asked only about findings the detectors could not settle (a disagreement, or no answer), and the CVSS score decides which go to a person; the model can only escalate, never release (`model_review.route`, measurements in `docs/MODEL_EVAL.md`); `learn --model` proposes sink labels. It cannot change a status, a score, a decision or the
gate. Tests use recorded replies; one live run (Qwen 3.5 9B in LM Studio, 6 Dec) is in `docs/LEARN.md`. Requests switch
the model's thinking off (`reasoning_effort: none`, `LLM_REASONING_EFFORT` overrides).

## 2. Repository layout
```
code/src/ripple/            the package (PYTHONPATH=code/src)
  models.py                 Pydantic contracts used everywhere (Finding, ScanResult, GateResult…)
  index.py                  RepoIndex: files, functions, call graph, routes + auth level (FastAPI, Starlette, Flask, Django, OpenAPI operationId)
  packs/                    fastapi.yaml, web.yaml (Flask/Django/request sources), python.yaml (sinks, cleaners), advisories.json (offline SCA snapshot)
  scanners/                 python_rules, api_rules (missing auth vs siblings/docs, missing authorisation vs neighbours), iac_rules,
                            sca (pip, Maven, Gradle, npm, system packages), external (Bandit, SARIF),
                            pattern_rules (JavaScript, TypeScript, Java: statements, routes, guards, callers one deep; Go, C#: statements)
  learn.py                  `ripple learn`: profile proposals, the ratchet from missed findings, approval, model labels
  structure.py              "does this code refuse a request?" (401/403/permission error/redirect to login), shared by learn and api_rules
  model_review.py           optional local-model reviewer notes (off by default)
  validate.py               reachability chains, taint stitching, lookup-guard mitigation
  scoring.py                CVSS 3.1, confidence, priority/SLA
  correlate.py              merge duplicate findings across tools
  context.py                diff-mode context planner
  classify.py               the seven statuses + caused_by + attack-surface summary
  diffmode.py               diff parsing/applying (path-escape checks), git export
  engine.py                 full_scan(), diff_scan(), cached baseline under $RIPPLE_HOME/cache
  memory.py, ledger.py      decision memory, drift, applicability, hash chain, audit log
  policy.py, policy_default.yaml   gate
  remediate.py              fix templates + regression-test templates (sqli, missing_auth, logging, path; one-line fixes for tls, debug, weak hash, yaml, token signature) + verify_fix()
  reports.py                PR-comment markdown, SARIF 2.1.0, JSON, assessment worksheet (organisers' template)
  store.py                  scans saved under $RIPPLE_HOME/scans
  trends.py                 the Trends screen: counts over the saved scans (`/api/trends`)
  cli.py / __main__.py      `python -m ripple …`
  api.py + web/             FastAPI app + vanilla JS UI (Analyse, Decision memory, Trends, Audit). Analyse takes a bundled sample or an uploaded zip, and a pasted diff; the result is laid out as the pipeline stages
  demo.py                   seeds Atlas decisions D1–D5 (used by UI button, eval, tests)
  evaluate.py               `ripple eval` → docs/EVALUATION.md
  walkthrough.py            `ripple walkthrough` (terminal only): each mandatory scenario, run live, with its checks
code/samples/atlas/         organisers' sample repo — NEVER EDIT
code/samples/org-packs/atlas.yaml   the ONLY place Atlas-specific names live (auth guards, sanitizers, destinations)
code/samples/patches/       our extra patches (candidate C, D, counter-case, memory cases 1 and 3)
code/samples/polyglot/      third sample (Node, Java, Go, C#) for the other-language rules; code/ide/vscode-extension is the VS Code extension (docs/IDE.md)
code/samples/flask-ledger/  second sample (Flask): in-house guard, SQL wrapper and library sink that no built-in list names
code/eval/ground_truth.yaml our labels (with reasons) for Atlas
code/test/                  pytest suite: 218 tests, offline (~45 s locally)
plan/                       design docs from the earlier planning session (00–05, MASTER_PROMPT)
```

## 3. Commands
```bash
# local (Python 3.14 venv at .venv)
PYTHONPATH=code/src .venv/bin/python -m pytest -q -p no:cacheprovider
PYTHONPATH=code/src .venv/bin/python -m ripple scan code/samples/atlas --org-pack code/samples/org-packs/atlas.yaml
PYTHONPATH=code/src .venv/bin/python -m ripple scan code/samples/atlas --org-pack code/samples/org-packs/atlas.yaml --release   # release gate, exit 1 = BLOCK
PYTHONPATH=code/src .venv/bin/python -m ripple scan code/samples/atlas --patch code/samples/atlas/exercises/candidate-b.patch --org-pack code/samples/org-packs/atlas.yaml   # exit 1 = BLOCK
PYTHONPATH=code/src .venv/bin/python -m ripple fix F-xxxx --repo code/samples/atlas --patch <same patch> --org-pack … --verify
PYTHONPATH=code/src .venv/bin/python -m ripple fix F-xxxx --repo code/samples/atlas --org-pack … --candidate their.patch   # prove a fix written by a person or an AI agent
PYTHONPATH=code/src .venv/bin/python -m ripple memory --org-pack code/samples/org-packs/atlas.yaml seed-demo code/samples/atlas
PYTHONPATH=code/src .venv/bin/python -m ripple eval -o docs/EVALUATION.md --verify-fixes
PYTHONPATH=code/src APP_PORT=8080 .venv/bin/python -m ripple.api      # UI at http://localhost:8080
# container (what the organisers' checker does)
docker build -t ripple . && docker run --rm --network=none -e HOME=/tmp ripple python -m pytest -q -p no:cacheprovider
docker run -p 8080:8080 --env-file .env.example ripple
```
Exit codes: 0 = PASS/WARN, 1 = BLOCK (or failed verification / rejected approval), 2 = usage or runtime error.
`RIPPLE_HOME` (default `.ripple`, `/tmp/ripple` in the image) holds scans, the baseline cache and memory. The
cache key includes a digest of the rules and packs, so a rule change gives a fresh baseline.

## 4. Verified results (2026-12-05, see docs/EVALUATION.md)
- Scenario A: 16/16 labelled conditions detected with the correct verdict; 3/3 false-positive traps (G2, G5, G12) explained as non-actionable. Full scan ≈ 1.2 s.
- Scenario B (7 patches, 14 expected statuses): adaptive 14/14, changed-files-only 13/14 (misses *exposed* in C), naive
  full-scan + fingerprint diff 11/14. Gate correct on 7/7 (A PASS, B BLOCK). Diff scan ≈ 1.5 s.
- Scenario C: drift suspends D2 (candidate C) and D3 (candidate D); the counter-case keeps D2; case 1 is likely_applicable;
  case 3 is a conflict; fix memory D5 is shown on candidate B's SQLi.
- Fix verifier: 5/5 fixes VERIFIED (G1 SQLi, G3 logging, candidate-B SQLi, candidate-B auth, candidate-C exposed path traversal).
  Each one: finding gone on rescan, repo tests pass (~93% coverage), generated regression test fails before and passes after.
  A suite that times out, runs no test, or a regression test that errors is never counted as proof.
- Fixes written outside Ripple (`fix --candidate`): on G1, a fix that strips `--` and `;` passes all 17 repo tests but FAILS
  (finding still reported, regression test still fails); a hand-written bound-parameter fix is VERIFIED.
  Samples: `code/samples/patches/fix-candidate-*.patch`. VERIFIED also needs pytest to exit 0 (a failed coverage threshold is not proof).
- Two gates: the PR gate blocks what a change caused; the release gate (`scan --release`) blocks promotion on any critical/high left
  in the build. On Atlas the corrected candidate B passes the PR gate, is held at release by the legacy G1 SQLi, and is released
  after Ripple's verified fix (`scripts/e2e.sh` step 5b).
- Unseen-repo test (`test_generality.py`): a new unauthenticated SQLi in a tiny FastAPI app gets BLOCK.
- Second sample (`flask-ledger`): before `learn` 1 of 3 seeded weaknesses found; after one imported finding and one approval 3 of 3,
  and the repeated mistake is blocked (`docs/LEARN.md`).
- Public repositories never seen before (`docs/EXTERNAL_EVAL.md`): first run 20 of 84 findings true (24%); after general fixes
  26 of 30 (87%); current code 46 of 50. Holdout scanned with the code frozen: 0 findings, 3 misses; after fixes 4 true, 3 false.
  Every error has a regression test in `test_unseen_code.py`. Atlas results did not change.
- **Caveat to state honestly:** we built the rules while studying Atlas, so the Atlas scores show fit, not accuracy on unseen code.
  The public-repository numbers after the fixes are measured on the repositories that prompted the fixes.

## 5. Rules for changing this repo
- Hackathon rules: the freeze is **6:00 AM, 6 Dec 2026**. Only `main` counts. Never edit `submission.yaml`, `docs/Use case/`,
  `docs/Data and FAQs/` or `docs/Presentation template/`. Never commit secrets, `.env` or real data. Tests must pass offline.
- Never edit `code/samples/atlas/`. Put Atlas-specific knowledge in `org-packs/atlas.yaml`, never in the analysis code.
- Keep the core deterministic. No network access in tests. Each new feature needs a named user, a scored criterion, a test
  and a demo line (team rule: no bloat).
- If you change a rule, run the full suite and `ripple eval`, then update the numbers in §4 and in docs/EVALUATION.md.
- All UI text from the API goes through `esc()` in `web/app.js`. The API reads only repos under `RIPPLE_REPOS` (default `code/samples`) and zips a user uploads (`RIPPLE_HOME/uploads`). It never executes uploaded code unless `RIPPLE_RUN_UPLOADED_CODE=1`.

## 6. Known deviations from the plan / open items
- Python 3.14 is the only interpreter, for both Ripple and Atlas (plan said 3.12). The fix verifier runs Atlas tests in this interpreter.
- Vanilla JS UI served by FastAPI instead of React (no build step, smaller image).
- No Semgrep; Bandit and SARIF import cover the "existing scanners" story.
- Not done yet: the demo video (link goes in `artifacts/demo/DEMO.md`).
  `main` must be moved to each new commit on `ripple-prototype`; only `main` is evaluated.
- XSS only for `mark_safe()`/`Markup()`. No rule for XXE, CSRF, mass assignment, rate limits or business logic. JavaScript, TypeScript, Java, Go and C# have statement rules with routes, guards and callers one call deep (`scanners/pattern_rules.py`); other languages come in through SARIF.
- Exposed path traversal in candidate C scores medium 6.5 (authenticated, read-only). The plan expected high.
- `access.md` (team names) is at the repo root. Decide whether it belongs in the submission.
