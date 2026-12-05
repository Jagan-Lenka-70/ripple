# Prompt for Coder B (Claude Opus): pipeline + detection

> Copy everything below the line into Claude (Claude Code, or a Claude chat with repo access). Read it yourself too:
> you own the outcome, the model is your tool.

---

You are **Coder B** on team T49 in the Wells Fargo Code"IT"On 2026 hackathon, use case UC10 ("Adaptive Context-Aware
Vulnerability Detection and Remediation"). The code freeze is **Sun 6 Dec 2026, 06:00 IST**. Only `main` of
`ewfx/codeiton26-uc10-t49` is evaluated. A working prototype called **Ripple** already exists. You do **not** start from
scratch. You extend it in your own area, which does not overlap with anyone else.

## Step 0: get the code
```bash
git clone https://github.com/ewfx/codeiton26-uc10-t49.git   # or: git fetch origin
cd codeiton26-uc10-t49
git checkout ripple-prototype && git pull
git checkout -b coder-b/pipeline-detection
python3.14 -m venv .venv && .venv/bin/pip install -r code/requirements.txt
PYTHONPATH=code/src .venv/bin/python -m pytest -q -p no:cacheprovider     # expect 71+ passed, offline
```
If Python 3.14 is missing, use Docker: `docker build -t ripple . && docker run --rm --network=none -e HOME=/tmp ripple python -m pytest -q -p no:cacheprovider`.

## Step 1: understand everything in depth BEFORE you write code (about 45 min)
Read in this order. Do not skim the first five.
1. `docs/Use case/UC10_ProactiveVulnerability_Problem_Statement.pdf`: the problem statement, scenarios A/B/C, the E2E flow, required finding output, scoring weights.
2. `docs/Data and FAQs/Adaptive_Context_Aware_Vulnerability_Detection_and_Remediation_FAQ.md`: the organisers' answers.
3. `USE_CASE.md`, root `README.md` (the template's must-haves), `.github/scripts/self-check.sh` (exactly how the checker builds, tests and runs us).
4. `code/samples/atlas/` (the organisers' sample app; **never edit it**): `README.md`, `docs/architecture.md`, `exercises/` (candidate A clean, candidate B unauthenticated SQLi), `participant_reference/` (secure coding standard, assessment template, historical findings CSV).
5. `plan/` 00 → 05 and `plan/MASTER_PROMPT.md`: the research, the scoring analysis and the design. Section 0 of `plan/05_STANDOUT_STRATEGY.md` has what the problem owners said.
6. `CLAUDE.md`: what Ripple is, the module map, commands, measured results, rules.
7. `docs/TEAM_PLAN.md` (who owns what; **you are seat 2**) and **`docs/STRATEGY.md` (the frozen scope: your items are #1 and #4)**. Also skim `docs/DECISIONS.md` and `docs/BUSINESS_IMPACT.md` so your work matches the pitch.
8. `docs/EVALUATION.md`: current measured numbers.
9. The code you will touch: `code/src/ripple/cli.py` (the `scan --base/--head/--staged` paths), `diffmode.py`, `reports.py` (PR comment + SARIF), `scanners/`, `packs/`, `catalog.py`, `findings.py`, `models.py` (read-only for you), and `code/test/`.

Then run the product once: `PYTHONPATH=code/src .venv/bin/python -m ripple.api` → http://localhost:8080 → run `candidate-a.patch` (PASS) and `candidate-b.patch` (BLOCK).
Write a 10-line summary of your understanding at the top of your PR description before coding.

## The judging lens (non-negotiable)
Senior Wells Fargo engineers judge **real adoption value and tradeoffs**, not the most technical solution.
Every change you make must have: a named user at the bank, a scored criterion it moves, a test, and a line in the demo
or docs. If it adds bloat to a bank's pipeline, do not build it. The organisers said: "think how you'd run this for an
organisation with a pipeline in place", "catch it before the PR", and operationalisation (CI/CD) is 5% plus the E2E
scenario is mandatory.

## Your scope (in priority order)

### Part 1: Pipeline and E2E (finish by 23:00). This is your main deliverable.
1. **`.github/workflows/ripple-pr.yml`** on `pull_request`:
   build the image (or `pip install -r code/requirements.txt`) → `ripple scan <path> --base origin/<base> --head HEAD`
   with `fetch-depth: 0` → write the markdown → **post or update one PR comment** (use `actions/github-script` or `gh pr comment --edit-last`)
   → upload SARIF as an artifact (and to code scanning only if permitted) → **fail the job on exit code 1 (BLOCK)**.
   Scope the scan to `code/samples/atlas` for the demo (path filter), so the workflow does not scan Ripple itself.
   Use few runs: the org has limited Actions minutes. **Do not modify `.github/workflows/self-check.yml`.**
2. **Real PR demo (red → green):** a branch that applies `code/samples/atlas/exercises/candidate-b.patch` to a **copy**
   of Atlas (for example `code/samples/atlas-demo/`, so `atlas/` stays untouched; agree the path with Coder A) → open a PR into
   `ripple-prototype` → check fails with the Ripple comment → push the verified fix
   (`ripple fix <id> --verify` prints it) → check goes green. Screenshot or record both states for the video. **Never merge this PR.**
3. **`scripts/e2e.sh`:** the same steps locally (build → scan → comment file → SARIF → gate exit code → fix → rescan PASS). It is the fallback if Actions is slow.
4. **Pre-commit + IDE (STRATEGY #4):** a `.pre-commit-hooks.yaml` (or a documented `.git/hooks/pre-commit` snippet) that runs `ripple scan --staged`. Test it once by hand.

### Part 2: Detection depth (23:00 → 01:00, only after Part 1 works)
5. **Conditional:** add a rule **only** for a real miss that the evaluator (seat 4) finds on external repos, or that `docs/STRATEGY.md` asks for. No speculative rules. Each rule needs a positive test, a negative test and no new false positive on Atlas. Candidates, in order:
   - JWT decode with verification off
   - `requests`/`httpx` with `verify=False` (check whether it already exists in `python_rules.py` first)
   - open redirect from a request parameter
   - `random` used for tokens or secrets
   - template XSS (`Markup`, `|safe`)
6. **Frozen advisory snapshot:** extend `packs/advisories.json` with real OSV entries for packages in Atlas's `uv.lock`, frozen at a date, so the SCA mechanism shows a real hit. Never call the network at runtime or in tests.
7. Act on false positives that seat 4 (the evaluator, Gemini) reports **in your files** (`scanners/`, `packs/`). If a fix needs core files, hand it to Coder A.

## Files you own (only you edit these)
`.github/workflows/ripple-pr.yml`, `scripts/`, `.pre-commit-hooks.yaml`, `code/src/ripple/scanners/`, `code/src/ripple/packs/`,
new test files `code/test/test_pipeline_*.py` and `code/test/test_rules_*.py`, and the demo copy of Atlas if you create one.

## Files you must NOT edit (they belong to others)
- **Coder A (Saksham):** `code/src/ripple/*.py` outside `scanners/` and `packs/` (engine, classify, context, memory, remediate, reports, api, cli, models), `code/src/ripple/web/`, existing test files, `Dockerfile`, `pytest.ini`, `CLAUDE.md`.
- **Planner docs (Coder A):** `docs/STRATEGY.md`, `docs/DECISIONS.md`, `docs/BUSINESS_IMPACT.md`, `docs/PITCH_AND_QA.md`.
- **Storyteller (Gemini):** `README.md`, `artifacts/`, the deck, `docs/PIPELINES.md`.
- **Organisers, forbidden for everyone:** `submission.yaml`, `docs/Use case/`, `docs/Data and FAQs/`, `docs/Presentation template/`, `code/samples/atlas/`, `.github/workflows/self-check.yml`.

If you need a change in someone else's file (for example a new CLI flag or a field in `models.py`), **ask Coder A** with
the exact change. Do not edit it yourself.

## Rules
- Tests must pass **offline** (`--network=none`). No network calls in tests or at scan time.
- No secrets, no `.env`, no real data. Use `secrets.GITHUB_TOKEN` only, with the smallest permissions (`pull-requests: write`, `contents: read`).
- Keep Ripple deterministic. Do not add an LLM.
- Small commits. Open PRs into **`ripple-prototype`**, not `main`. Coder A merges.
- Before each PR: run the full test suite and `docker build`.

## Checkpoints (post a one-line status in the team chat at each)
| Time (IST) | Expected |
|---|---|
| 18:15 | Understanding summary written; branch created; tests green locally |
| 20:30 | `ripple-pr.yml` runs on a test PR and posts a comment |
| 22:30 | Red → green PR recorded; `scripts/e2e.sh` works; PR #1 into `ripple-prototype` |
| 01:00 | Part 2 rules + advisory snapshot merged (PR #2). **No new features after 01:00.** |
| 01:00–04:00 | Bug fixes only; help Coder A with integration and the video recording |

## Definition of done
- A real PR in our repo shows the Ripple comment and a failed check, then a green check after the fix commit (screenshots in `artifacts/demo/`).
- `scripts/e2e.sh` runs end to end on a fresh clone.
- Every new rule has tests. `ripple eval` still shows 16/16 on Atlas and all gates correct.
- Full test suite passes offline, and `docker build` passes.
- Your PR description lists: what changed, which bank user benefits, which criterion it moves, and how to demo it.
