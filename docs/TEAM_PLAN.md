# Team plan: from prototype to submission (T49 · UC10)

Written Sat 5 Dec, 17:00 IST. **Scope for the night is frozen in `docs/STRATEGY.md`** (ranked improvements, do-not-build list, red team). Freeze: **Sun 6 Dec, 06:00 IST**. Only `main` is evaluated.
Starting point for everyone: branch `ripple-prototype`. Read `CLAUDE.md` first (or `docs/TEAM_GUIDE_STE.md`).

## 0. How we win (the lens for every task)

Wells Fargo judges ask: **"Would we put this in our pipeline next month?"** They weigh business value and tradeoffs,
not the most technical solution. So, for every task:
- **Name the user at the bank** (developer, AppSec reviewer, auditor, platform owner) and what it saves them.
- **No bloat.** If a feature does not move a scored criterion *and* the adoption story, cut it.
- **State tradeoffs openly** (what we chose, what we did not, why). The judges asked for pros and cons.
- Our pitch in one line: *Ripple stops high-severity issues before merge, explains why with evidence, and keeps
  engineering decisions honest when the code changes. Fewer 2-day SLA escalations, less false-positive triage,
  audit-ready exceptions. It runs as one pipeline step on top of the scanners the bank already has.*

## 1. What is done (in `ripple-prototype`)

- Full-repo and diff scans; context planner with reasons; the 7 statuses with `caused_by`; attack-surface summary.
- CVSS 3.1, confidence, P0–P3 + SLA dates; policy gate observe/warn/block.
- Decision memory: hash chain, machine-checked assumptions, drift, four-eyes, expiry, CSV precedents, fix memory.
- Fix verifier (rescan + repo tests + generated regression test) for SQLi, missing auth, logging, path.
- CLI, FastAPI + web UI (Review / Memory / Audit), reports: PR-comment markdown, SARIF, JSON, assessment worksheet.
- Eval harness + `docs/EVALUATION.md`; 71 offline tests; Dockerfile verified (tests offline + app on 8080).

## 2. What is NOT done (complete list)

Priority: **P1** = needed for a complete submission, **P2** = raises the score clearly, **P3** = only if time remains.

### A. Submission artifacts (automated checks + judges read these first)
| # | Item | Priority | Notes |
|---|---|---|---|
| A1 | **README.md** rewrite | P1 | Template headings: Problem, Solution, Architecture, How to run, Tech stack, Security, Team (roles). Dependency + licence table, synthetic-data note. Delete the template's "Must-have files" and "Submission checklist" sections. |
| A2 | **Architecture diagram** in `artifacts/arch/` (PNG/SVG + short md), delete its placeholder README | P1 | One picture: PR/commit → Ripple step (index → context planner → rules + Bandit/SARIF → validate → classify → memory → gate) → PR comment / SARIF / UI. |
| A3 | **Deck**: copy template to `docs/CodeItOn_LT_Demo_UC10_Team49_2026.pptx`, fill every placeholder, delete guidance slide, fill "AI Usage & Metrics" | P1 | Never edit `docs/Presentation template/`. Numbers from `docs/EVALUATION.md`. |
| A4 | **Demo video** 3–5 min, unlisted YouTube/Loom, link in `artifacts/demo/DEMO.md` | P1 | Script: plan/03 §5 + `TEAM_GUIDE_STE.md` §5. Record by ~03:30. |
| A5 | Delete remaining placeholders (`artifacts/*/README.md`), decide on `access.md` | P1 | |
| A6 | ✅ Done: `docs/DECISIONS.md` (questions asked, decisions with alternatives, the four concerns, limits) | — | "How we attack the problem and the questions we ask" is judged. |
| A7 | ✅ Done: `docs/BUSINESS_IMPACT.md` (measured vs estimated, adoption cost, 4-week pilot, risks). Pitch and Q&A: `docs/PITCH_AND_QA.md` | — | The page senior leads will read. Measured vs estimated must be labelled. |
| A8 | Run the GitHub **self-check** workflow on `main` after the merge and once before 05:30 | P1 | Actions → Submission self-check → Run workflow. |

### B. Operationalisation (E2E flow is a mandatory scenario; CI/CD = 5% + "fit with their pipeline")
| # | Item | Priority | Notes |
|---|---|---|---|
| B1 | `.github/workflows/ripple-pr.yml`: on PR → `ripple scan --base --head` → post PR comment → upload SARIF → fail on BLOCK | P1 | Keep runs few (org Actions minutes). Do not touch `self-check.yml`. |
| B2 | Real PR demo: branch applying candidate B to `code/samples/atlas` copy → red check → fix commit → green | P2 | Never merge it. Record it for the video. |
| B3 | `scripts/e2e.sh`: same steps locally (fallback if Actions is slow) | P2 | |
| B4 | Pre-commit hook config (`ripple scan --staged`) + 3-line doc | P2 | CLI already supports `--staged`; needs a `.pre-commit-hooks.yaml` or a doc snippet. |
| B5 | `docs/PIPELINES.md`: the same step for Jenkins / GitLab / Harness (doc only) | P3 | Answers "how does it run at scale in our pipeline". |

### C. Detection and generality (25% + the owners' "don't solve only the given problem")
| # | Item | Priority | Notes |
|---|---|---|---|
| C1 | **Run Ripple on 2–3 small public Python repos** we did not write; record time/findings/false positives in EVALUATION.md; fix the worst false positives | P1 | Biggest credibility gap: rules were built while studying Atlas. Do this offline-safe (clone before, never in tests). |
| C2 | **Conditional:** add a rule only for a real miss found by C1 (external repos). Candidates: XSS in templates, `requests` with `verify=False` already, open redirect, JWT `verify=False`, insecure random for tokens | P2 | Only rules a bank's Python services actually hit. Each needs a test. |
| C3 | Real SCA advisories for Atlas's `uv.lock` (OSV snapshot frozen at build time) | P2 | Today no advisory matches. Show the mechanism with a frozen snapshot; never call the network in tests. |
| C4 | Multi-language bonus pack | **Cut** | Bonus only; costs P1 time. Terraform/Docker/compose already count. | Bonus criterion; don't let it eat P1 time. |

### D. Remediation (15%)
| # | Item | Priority | Notes |
|---|---|---|---|
| D1 | ✅ Done: regression-test templates for logging (G3) and path traversal (candidate C); 5/5 fixes VERIFIED | — | Templates in `remediate.py`; tests in `code/test/test_remediation.py`. |
| D2 | "Apply fix" output as a downloadable patch + suggested commit message in the UI | P3 | |

### E. Explainability / UX (10%)
| # | Item | Priority | Notes |
|---|---|---|---|
| E1 | UI polish pass: finding drawer readability, context table grouping, empty states, a "copy PR comment" button | P2 | Judge must read a finding in 10 seconds. |
| E2 | Show the three-way context comparison (changed-only vs naive vs adaptive) in the UI or deck | P2 | It is our proof for criteria 2+3 (35%). |

### F. Optional AI layer (decide, don't drift)
| # | Item | Priority | Notes |
|---|---|---|---|
| F1 | **Decided: not tonight** (`docs/STRATEGY.md` §3; stretch gate 23:00). Was: decide whether to build the guarded LLM review of the bounded context pack (plan/02 §3.13, A7) | Decide by 19:00 | Owner's threat is "frontier models find it after prod". Value: catches what rules miss. Cost: model-risk review, non-determinism, data leaving the bank. If built: off by default, cites file:line or dropped, never changes status/severity/decisions, redacts secrets. |

### G. Integration (owner: integrator)
| # | Item | Priority |
|---|---|---|
| G1 | Merge feature branches into `ripple-prototype`, keep tests green, then **merge to `main` by 04:30** | P1 |
| G2 | Re-run `ripple eval -o docs/EVALUATION.md --verify-fixes` after the last rule change; update numbers in CLAUDE.md, README, deck | P1 |
| G3 | Final checks: Docker build, offline tests, app on 8080, no secrets, no edits to protected folders | P1 |

## 3. Who does what (3 Claude seats + 2 Gemini seats)

Rule: **nobody starts from scratch.** Everyone works from `ripple-prototype`. Only the two coding seats change code,
and they own separate files, so merges stay clean. Give your AI tool `CLAUDE.md` + this file + your row as context.

### Claude seats (code + deep planning)
| Seat | Tool | Owns (files) | Tasks | Done when |
|---|---|---|---|---|
| **1. Coder A: integrator + core** (Saksham) | Claude Code | `code/src/ripple/` (except `scanners/`, `packs/`), `code/test/`, `Dockerfile`, all merges to `main` | G1–G3, D1 (PARTIAL → VERIFIED), E1 UI polish, E2 comparison view, core fixes for false positives that seats 4/5 find, F1 build *if* approved | `main` green, eval re-run, self-check passes |
| **2. Coder B: pipeline + detection** | Claude Opus (Pro) | `.github/workflows/ripple-pr.yml`, `scripts/`, `.pre-commit-hooks.yaml`, `code/src/ripple/scanners/`, `code/src/ripple/packs/`, new tests for its rules | B1–B4 first (real PR red → green, recorded); then C2, C3 | A real PR shows the Ripple comment + failing check, then green after the fix; each new rule has a test and no new false positive on Atlas |
| **3. Planner / red team** | Done by Coder A (Claude Code) | `docs/STRATEGY.md`, `docs/DECISIONS.md`, `docs/BUSINESS_IMPACT.md`, `docs/PITCH_AND_QA.md` | ✅ Ranked improvements, do-not-build list (LLM layer: not tonight), red team, decisions, business case, pitch spine, 15 Q&A. Fable is now optional: use it to attack these four documents and send concrete corrections to Coder A. | Done 18:30 |

### Gemini seats (no code changes to `code/src/`; high-value human work)
| Seat | Tool | Owns (files) | Tasks | Done when |
|---|---|---|---|---|
| **4. Evaluator: real-world testing** | Gemini + terminal | `docs/EXTERNAL_EVAL.md` (results table), issue list for seats 1/2 | C1: pick 2–3 small public Python/FastAPI repos; run `ripple scan` on each (commands in `TEAM_GUIDE_STE.md` §6); **label every finding by hand** as real / false positive / unsure with one-line reason; note time and coverage. Also try the UI as a new user and list every confusing word. | Table for 2–3 repos with precision as judged by a human, plus the top 5 false positives sent to seats 1/2 by **22:00** |
| **5. Storyteller: artifacts** | Gemini + slides + diagram tool | `README.md`, `artifacts/arch/`, `artifacts/demo/DEMO.md`, deck in `docs/`, `docs/PIPELINES.md` | A1–A5: README (template headings), architecture diagram, deck (numbers from EVALUATION.md, story from seat 3), demo script + recording with seat 1 driving, B5 pipeline doc | README complete, diagram committed, deck filled, video link in DEMO.md by **04:00** |

Gemini seats: commit only the files you own (docs, artifacts). Never commit generated text you have not read.
Do not paste bank-style secrets or teammates' personal data into any AI tool.

### Prompt documents to send
- Coder B (Opus): `docs/prompts/OPUS_CODER_B.md`
- Planner: done by Coder A; outputs in `docs/STRATEGY.md`. (Optional Fable review: paste `docs/STRATEGY.md`, `DECISIONS.md`, `BUSINESS_IMPACT.md`, `PITCH_AND_QA.md` and ask it to find weak arguments.)
- Coder A is the Claude Code session that built the prototype; its task order is below.
- The Gemini seats use their rows above plus `docs/TEAM_GUIDE_STE.md`.

### Coder A (Saksham + Claude Code): task order
| Window (IST) | Task | Depends on |
|---|---|---|
| 17:30–19:00 | Support onboarding (answer questions, fix setup problems). D1: regression-test templates for logging and path traversal (PARTIAL → VERIFIED). | — |
| 18:30–19:00 | Planner work done (`docs/STRATEGY.md` etc.). Share with the team; confirm scope. | — |
| 19:00–20:30 | Improvement #3: decision-memory JSON Schema + `docs/DECISION_MEMORY.md` + `ripple memory export --md` (FAQ Q16 deliverable). | — |
| 20:30–23:00 | Improvement #5: comparison panel in the UI; E1 polish from seat 4's notes; README lines for VS Code SARIF (#4). Review and merge Coder B's PRs. | Coder B PRs, seat 4 notes |
| 22:00–01:00 | Fix core false positives that the evaluator (seat 4) reports; keep tests green. | Seat 4 results |
| 01:00–02:30 | Feature freeze. Re-run `ripple eval --verify-fixes`; update numbers in `CLAUDE.md` and `docs/EVALUATION.md`; give final numbers to seats 3 and 5. | All merges |
| 02:30–03:30 | Drive the demo for the video recording (seat 5 records). | — |
| 04:00–04:30 | Merge `ripple-prototype` → `main`; Docker build, offline tests, app on 8080; run the GitHub self-check. | — |
| 04:30–05:30 | Fix only what the self-check finds. Last push by 05:30. | — |

### Coordination protocol (how we avoid duplicate work)
1. **One owner per file** (tables above). To change someone else's file, send the owner the exact request in the team chat.
2. **Interfaces:** `models.py` and the CLI flags belong to Coder A. Coder B asks for any new field or flag; Coder A adds it within 30 min.
3. **Branches:** `coder-a/*`, `coder-b/*`, `planner/*`, `eval/*`, `story/*`. PRs go into `ripple-prototype`, and only Coder A merges. Only Coder A merges to `main`.
4. **Status:** a one-line update in the team chat at each checkpoint (what is done, what blocks you).
5. **Scope freeze at 19:00** on `docs/STRATEGY.md`. A new idea after 19:00 goes to Coder A for keep/cut first.

## 4. Timeline

| Time (IST) | Milestone |
|---|---|
| 17:00–17:30 | Everyone pulls `ripple-prototype` and runs the UI. Setup: `python3.14 -m venv .venv && .venv/bin/pip install -r code/requirements.txt`, or with Docker only: `docker build -t ripple . && docker run -p 8080:8080 --env-file .env.example ripple`. Commands: `TEAM_GUIDE_STE.md` §6. |
| 19:00 | Scope frozen on `docs/STRATEGY.md` (done early by Coder A). Ask the SPOC about the demo-video length (FAQ says 5–10 min, guide says 3–5). |
| 22:00 | Seat 4 sends external-repo results and false positives to seats 1/2. |
| 23:00 | Feature PRs into `ripple-prototype` (seats 1, 2); README + diagram drafts (seat 5); DECISIONS.md + BUSINESS_IMPACT.md (seat 3). |
| 01:00 | No new features after this. Bug fixes, eval re-run, numbers into deck/README. |
| 02:30–03:30 | Record the demo video (seat 5 with seat 1 driving). |
| 04:30 | Merge to `main`; run self-check. |
| 05:30 | Last push. Nothing after 05:45. |

## 5. Ground rules
1. Branch from `ripple-prototype`; PR into it; only the integrator merges to `main`.
2. Never edit `code/samples/atlas/`, `submission.yaml`, `docs/Use case/`, `docs/Data and FAQs/`, `docs/Presentation template/`.
3. Every code change: tests pass offline (`python -m pytest -q -p no:cacheprovider`).
4. No secrets, no `.env`, no real data in commits.
5. Every new feature needs a named user, a scored criterion, a test and a demo line. Otherwise, cut it.
