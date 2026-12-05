# files2/: T49 · UC10 hackathon preparation (read in order)

| File | What | Who must read |
|---|---|---|
| [00_RULES_AND_CHECKLIST.md](00_RULES_AND_CHECKLIST.md) | Scoring, mandatory items, submission rules, how the automated checker works, conflicts/gaps, questions to ask | **Everyone** |
| [01_PROBLEM_DEEP_DIVE.md](01_PROBLEM_DEEP_DIVE.md) | The real pain, prior art and our wedge, requirement→feature→demo→test matrix, exact 7-status rules, what a WF engineer checks | **Everyone** |
| [02_SOLUTION_DESIGN.md](02_SOLUTION_DESIGN.md) | Architecture, every component, schemas, algorithms, stack, feature triage (must/should/stretch/kill), limitations | Everyone; R1–R3 in depth |
| [03_SAMPLE_REPO_DEMO_AND_EVAL.md](03_SAMPLE_REPO_DEMO_AND_EVAL.md) | Synthetic repo spec, the one PR that hits all 7 statuses, memory scenarios, 5-min video script, eval harness, business impact | R5, presenters |
| [05_STANDOUT_STRATEGY.md](05_STANDOUT_STRATEGY.md) | **How we win: would a WF engineer adopt it?** The feature filter, the questions their engineers will ask, 6 adoption features (A1–A6), what we cut and why, Java position, budget, contract additions, pitch | **Everyone (read before 02)** |
| [MASTER_PROMPT.md](MASTER_PROMPT.md) | Self-contained prompt to paste into a new Claude Code chat at the start of the build | Whoever drives Claude Code |
| [04_BUILD_PLAN_ROLES_RISKS.md](04_BUILD_PLAN_ROLES_RISKS.md) | Roles, API contract, hour-by-hour plan, risk register, deck content, jury Q&A, tonight's checklist | **Everyone** |

## TL;DR: the plan in 60 seconds
> **5 Dec:** the organisers' repo is **Atlas Order Services** (Python/FastAPI + Terraform/Docker), with the official
> diff exercise (candidate A clean, candidate B an unauthenticated SQL injection) and 8 historical findings. It
> replaces FinTrack. What the problem owners told us and what it changed: **05 §0**. Our ground truth: **03 §2**.
- **Score map:** detection 25 · adaptive context 20 · diff impact 15 · remediation 15 · tech 10 · DX 10 · innovation 5
  · bonus: memory quality, reachability, multi-language. **60% is "find it + was it this change?"**
- **How we win:** the judges are senior WF engineers asking "would I bring this into our SDLC?" Every team has AI
  agents and will tick the 12 requirements. We win on **fit, trust and restraint**, not feature count. A feature is
  built only if it has a named user, moves a score, has a test plus a demo/doc line, and fits its slot (05 §1).
- **Thesis:** don't build another scanner. Build the **context + change-impact + governance layer** on top of the
  scanners a bank already runs (built-in open-source ones, or any tool via SARIF import). Deterministic, offline,
  evidence for everything, LLM optional (explains and drafts only).
- **Headline:** **"exposed by the change"**: the PR didn't touch the vulnerable line but made it reachable. The PR
  comment opens with the **attack-surface change** and sits on **the changed line that caused the risk**.
- **Governance:** decision memory with machine-checkable assumptions, expiry, scope, four-eyes and a hash-chained
  ledger; **decision drift** suspends a decision when a PR changes what it relied on. It never suppresses anything.
- **Proof:** fix verifier = rescan + existing tests + a generated regression test that fails before / passes after,
  which the team commits. Gate blocks only change-related critical/high, rolled out **observe → warn → block**.
- **Fits the bank:** SARIF in/out, in-house auth/sanitisers as 3 lines of YAML (`org.yaml`), coverage report on every
  scan, CLI + PR comment + a real GitHub Actions pipeline (no simulated screens).

## Cross-check: design vs every rule and constraint (done)
| Check | Result |
|---|---|
| Every core req 1–12 maps to a feature, demo moment and test | ✅ 01 §3 matrix |
| Scenarios A, B, C + E2E each have a scripted demo path | ✅ 03 §2–§5 |
| Every Appendix "Required Finding Output" field is in the Finding schema | ✅ 02 §3.3 (type, severity, confidence, location, context, status, evidence, remediation) |
| Diff mode is neither diff-only nor an unrestricted full scan | ✅ bounded scope S + stats + pruned list; unrelated findings come from the baseline, not a rescan |
| No auto-suppression | ✅ memory only proposes; confirmation creates a new record; LLM can't close findings |
| Expired/conflicting/out-of-scope → human review | ✅ applicability engine + review queue |
| Offline/local fallback | ✅ LLM_PROVIDER=none default; vendored rules; advisory snapshot; tests mocked |
| Submission items 13–20 all have an owner and a file | ✅ 04 §3 |
| Automated checker: Dockerfile, `/` answers, pytest offline, sample-repo tests excluded, `.env.example` start | ✅ 00 §4, 04 risks |
| Fits in 14h × 5 people | 🟡 tight: ≈50–54 person-hours of must-haves vs ≈55 available (adoption features +9.5h, cuts −5.5h; 05 §5). 🟡 items only after 11 PM; drop order defined |
| Proof that adaptive context earns its cost | ✅ three-way comparison (changed-lines / full fingerprint-diff / adaptive + full-with-reasoning control) in 03 §6 |
| Every feature passes the adoption filter (named user, score, test + demo/doc, fits) | ✅ 05 §1, 02 §5; cut list in 05 §3 |
| Works on a repo we didn't write | ✅ coverage report + test on 2–3 public repos from 11 PM (04 timeline, risks) |
| Licences documented, OSS preferred | ✅ stack table 02 §3.3/§4 (Semgrep rules licence noted) |
| Synthetic data only | ✅ Atlas is the organisers' synthetic repo; its keys/tokens are documented fictional values |

## Open items (need answers on the day)
1. ✅ Sample repo arrived: Atlas (`docs/Data and FAQs/atlas-order-services-main.zip`).
2. ✅ Languages: Python, Terraform, Dockerfile, compose, TOML. No Java → Spring pack cut.
3. Internet/LLM at the venue → decides whether the live demo shows A7 model review (works without it either way).
4. ✅ Demo length: 3–5 min (participant guide, restated by the organisers) → target 4:30.
5. Check the OWASP 2025 category numbers against owasp.org before hard-coding the mapping (2025: A01 Broken Access
   Control, A02 Security Misconfiguration, A03 Software Supply Chain Failures, A04 Cryptographic Failures, A05
   Injection, A06 Insecure Design, A07 Authentication Failures, A08 Software/Data Integrity, A09 Logging & Alerting,
   A10 Mishandling of Exceptional Conditions).
6. Check that Semgrep runs inside `python:3.12-slim` on arm64 with `--network=none` (first hour of the build).
7. ✅ Problem-owner session done (05 §0). Still worth asking a mentor: whether the hidden answer key treats G5/G6/G7 as findings or as context-dependent (we label them `needs_context` with reasons).
8. Check in hour 1: Python 3.14 target venv inside our image so Atlas's tests run offline (02 §4).
