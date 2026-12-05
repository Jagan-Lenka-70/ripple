# Team plan: from prototype to submission (T49 · UC10)

Written Sat 5 Dec, 17:00 IST. Freeze: **Sun 6 Dec, 06:00 IST**. Only `main` is evaluated.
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
| A6 | `docs/DECISIONS.md`: questions we asked the problem owners + their answers + our design decisions and tradeoffs | P1 | "How we attack the problem and the questions we ask" is judged. |
| A7 | `docs/BUSINESS_IMPACT.md`: SLA escalations avoided, triage hours saved (state assumptions), adoption cost, pilot plan (2 wk observe → 2 wk warn → block) | P1 | The page senior leads will read. Measured vs estimated must be labelled. |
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
| C2 | Expand rule coverage carefully: XSS in templates, `requests` with `verify=False` already, open redirect, JWT `verify=False`, insecure random for tokens | P2 | Only rules a bank's Python services actually hit. Each needs a test. |
| C3 | Real SCA advisories for Atlas's `uv.lock` (OSV snapshot frozen at build time) | P2 | Today no advisory matches. Show the mechanism with a frozen snapshot; never call the network in tests. |
| C4 | Multi-language bonus: Terraform/Docker done; add a small JS/TS or Java rule pack *only if* cheap | P3 | Bonus criterion; don't let it eat P1 time. |

### D. Remediation (15%)
| # | Item | Priority | Notes |
|---|---|---|---|
| D1 | Regression-test templates for logging (G3) and path traversal (candidate C) → turn PARTIAL into VERIFIED | P2 | Templates in `remediate.py`; tests in `code/test/test_remediation.py`. |
| D2 | "Apply fix" output as a downloadable patch + suggested commit message in the UI | P3 | |

### E. Explainability / UX (10%)
| # | Item | Priority | Notes |
|---|---|---|---|
| E1 | UI polish pass: finding drawer readability, context table grouping, empty states, a "copy PR comment" button | P2 | Judge must read a finding in 10 seconds. |
| E2 | Show the three-way context comparison (changed-only vs naive vs adaptive) in the UI or deck | P2 | It is our proof for criteria 2+3 (35%). |

### F. Optional AI layer (decide, don't drift)
| # | Item | Priority | Notes |
|---|---|---|---|
| F1 | **Decide** whether to build the guarded LLM review of the bounded context pack (plan/02 §3.13, A7) | Decide by 19:00 | Owner's threat is "frontier models find it after prod". Value: catches what rules miss. Cost: model-risk review, non-determinism, data leaving the bank. If built: off by default, cites file:line or dropped, never changes status/severity/decisions, redacts secrets. |

### G. Integration (owner: integrator)
| # | Item | Priority |
|---|---|---|
| G1 | Merge feature branches into `ripple-prototype`, keep tests green, then **merge to `main` by 04:30** | P1 |
| G2 | Re-run `ripple eval -o docs/EVALUATION.md --verify-fixes` after the last rule change; update numbers in CLAUDE.md, README, deck | P1 |
| G3 | Final checks: Docker build, offline tests, app on 8080, no secrets, no edits to protected folders | P1 |

## 3. Who does what (5 people, 3 AI plans)

Rule: **nobody starts from scratch.** Everyone branches from `ripple-prototype`, owns the files below (to avoid merge
conflicts), and opens a PR into `ripple-prototype`. Give your AI tool `CLAUDE.md` + this file + your row as context.

| Seat | Best tool | Owns (files) | Tasks | Done when |
|---|---|---|---|---|
| **1. Integrator + core** (Saksham, Claude Code) | Claude Code on this repo | `code/src/ripple/*` core, `code/test/`, `Dockerfile`, merges | G1–G3, D1, C1 fixes that need core changes, B1 with seat 4 | `main` green, eval re-run, self-check passes |
| **2. Strategy & red team** (Fable — deep reasoning) | Fable | `docs/DECISIONS.md`, `docs/BUSINESS_IMPACT.md` (draft), review notes | Stress-test the idea against the judges' lens: tradeoffs, the owners' four concerns (scale, data quality, "100%", guardrails), F1 decision, rank improvement ideas by value/cost, write the Q&A prep list | A ranked list of ≤5 improvements (each: user, value, cost, risk) delivered by **19:00**; DECISIONS.md + Q&A by 23:00 |
| **3. Generality & detection** (Fable or Opus) | Fable/Opus + local runs | `code/src/ripple/scanners/`, `packs/`, `code/eval/` | C1 (public repos), C2, C3; add a test per rule; report false positives honestly | 2–3 external repos measured in EVALUATION.md; no new false positive on Atlas |
| **4. Pipeline & E2E** (Opus Pro) | Opus | `.github/workflows/ripple-pr.yml`, `scripts/`, `docs/PIPELINES.md`, pre-commit config | B1–B5; record the red→green PR | A real PR shows the Ripple comment and a failing check, then green after the fix |
| **5. Story & artifacts** (no AI needed, or any) | Slides + diagram tool | `README.md`, `artifacts/`, deck, video, UI copy (E1 with seat 1) | A1–A5, A7 final, E2 in the deck; owns the demo script and recording | README complete, diagram in `artifacts/arch/`, deck filled, video link in DEMO.md by 04:00 |

Swap names freely; keep the file ownership so merges stay clean.

## 4. Timeline

| Time (IST) | Milestone |
|---|---|
| 17:00–17:30 | Everyone pulls `ripple-prototype`, runs the tests and the UI (`TEAM_GUIDE_STE.md` §6). |
| 19:00 | Seat 2 delivers the ranked improvement list; team agrees on scope; F1 decision made. Scope freezes here. |
| 23:00 | Feature PRs into `ripple-prototype` (seats 3, 4); README + diagram drafts (seat 5); DECISIONS.md (seat 2). |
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
