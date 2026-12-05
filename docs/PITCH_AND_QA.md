# Pitch spine, demo narration, and judge Q&A

For the Storyteller (deck and video) and for whoever answers questions. Numbers come from `docs/EVALUATION.md`.
If a number changes after a re-run, change it here too.

## 1. Deck spine (fill the template's slides with this story)

| Slide | Headline (say it in one breath) | Content | The one number |
|---|---|---|---|
| Problem | "Highs are found after production, and the 2-day clock is already running." | The owners' words: post-prod frontier-model findings, 2-day SLA, escalation to top management, scanner noise without context | **2 days** |
| Insight | "The question is not 'what is wrong in this repo?' It is 'what did *this change* do?'" | Seven statuses; "exposed by the change" (safe code made reachable); legacy debt never blocks | Candidate A **PASS** with a high in the repo; candidate B **BLOCK** |
| How it works | "One pipeline step on top of the scanners you already have." | Architecture diagram: PR → context planner (bounded, a reason per item) → rules + Bandit/SARIF → validate → classify → decision memory → gate → PR comment / SARIF / UI | **11 of 48 files** read for candidate B, each with a reason |
| Evidence | "Measured, with the caveat stated first." | Atlas: 16/16 verdicts, 3/3 traps explained, statuses 14/14 vs 13 (changed files only) vs 11 (plain scanner + diff), 5/5 fixes verified. External repos (seat 4 results). Caveat: rules built with Atlas in view | **14 / 14** vs 11 / 14 |
| Trust & governance | "Exceptions that switch themselves off." | Four-eyes approval, 90-day expiry, machine-checked assumptions, drift (candidate C suspends D2), hash-chained, no AI in the verdict, never auto-applies fixes | **0** silent suppressions |
| Adoption | "Pilot next month, no new infrastructure." | 4-week pilot: observe → warn → block; go/no-go criteria; cost = one container step + a YAML org pack | **≈ 1.5 s** per PR scan |
| AI usage & metrics (template slide) | Fill honestly | Where AI helped build (Claude Code, Fable, Gemini for docs), and that Ripple itself uses no model at runtime | — |

## 2. Demo narration (target 5:00; see the video-length question in `docs/STRATEGY.md` §4 #14)

| Time | Show | Say |
|---|---|---|
| 0:00–0:25 | Title + the owners' problem | "Today a high is found after production and must be fixed in two days. Ripple moves that to the pull request, and tells you what *your* change did." |
| 0:25–1:05 | Full scan of Atlas: G1 with entry point, CVSS vector, evidence; non-actionable G2 with reason; a needs-context question | "Every verdict carries its evidence. The false positive Bandit flags is explained, not hidden. Where the answer depends on deployment, Ripple asks the exact question." |
| 1:05–2:05 | Candidate A → PASS. Candidate B → BLOCK: attack-surface banner (new unauthenticated route, `int` → `str`), two new findings anchored on changed lines, context table with reasons (sibling routes require auth; the feature request says bearer auth) | "Same feature, two patches. Both pass their own tests. One is clean. One is an unauthenticated SQL injection. Ripple read 11 of 48 files and tells you why it read each one." |
| 2:05–2:45 | Propose fix → VERIFIED: rescan clean, 19 tests pass, regression test fails before / passes after | "The fix is proven before merge, and the new test stays in your repo." |
| 2:45–3:40 | Seed memory → candidate C: D2 suspended (new route bypasses the lookup); exposed path traversal anchored on the new route; fix memory shown on candidate B | "Memory brings back what was decided and how it was fixed. But an old exception can't cover code that changed: Ripple suspends it and sends it back to a human." |
| 3:40–4:30 | The real PR in GitHub: Ripple comment, red check; fix commit; green check. Pre-commit run on a laptop. | "This is one pipeline step. Same answer on the laptop and in CI." |
| 4:30–5:00 | Evidence slide + pilot plan | "Measured on Atlas, with the caveat stated. Pilot: one team, two weeks observe, two weeks warn, then block only what the change caused." |

## 3. Likely judge questions (answers ≤ 3 sentences)

1. **"Isn't 16/16 just overfitting to Atlas?"** Partly, and we say so first. Atlas-specific names live only in one YAML org pack, so we ran Ripple on four public repositories it had never seen: the first run was 24% true, and after general fixes 87% with Atlas unchanged. A holdout scanned with the code frozen found nothing and missed three weaknesses; we publish that too (`docs/EXTERNAL_EVAL.md`), and a pilot in observe mode is the next measurement.
2. **"We already have Checkmarx/Fortify/CodeQL. Why add this?"** Keep them. Ripple imports their SARIF and adds what they lack: which change caused what, context with reasons, verified fixes, a change-aware gate and exceptions that expire and suspend on drift.
3. **"Why not just run a frontier model on every PR?"** Per-PR cost, non-reproducible verdicts, model-risk review, code leaving the network, and no audit trail of decisions. Our planner already builds the bounded, redacted context pack a model would need, so one can plug in later as a reviewer that can warn but never decide.
4. **"How does it scale to 1,000 PRs a day?"** The analysis scope has a budget and the baseline is cached per main-branch commit; only the index build reads the whole repository (0.6 s for a 451-file public repository). A PR scan takes about 1.5 s on Atlas; we have not measured a monorepo yet.
5. **"Will it block teams on old debt?"** No. It blocks only change-related critical/high findings with at least medium confidence, and rolls out observe → warn → block.
6. **"Can an old exception silently cover new code?"** No. Each exception has machine-checked assumptions; when a change breaks one, the exception is suspended and goes back to the review queue (shown with candidate C).
7. **"Can someone approve their own risk acceptance?"** No. High/critical exceptions need a second approver; self-approval is rejected and logged in a tamper-evident audit chain.
8. **"How do you know a fix works and doesn't break things?"** Applied to a copy, rescanned, the team's own tests run with coverage, and a generated regression test must fail before and pass after. All 5 fixes in our evaluation passed; Ripple never commits or merges.
9. **"What doesn't it see?"** Every scan prints coverage: files analysed, unresolved call edges, unknown decorators, scanner errors. Errors follow a configured `on_error` policy, so there is no silent pass.
10. **"Only Python?"** Python has data flow and reachability; JavaScript, TypeScript and Java have statement rules with routes, guards and callers one call deep; Go and C# have statement rules; plus Terraform, Dockerfile and compose. Other languages enter through SARIF from the scanners the bank already runs, and every layer on top (status, memory, gate) is language-neutral.
11. **"Data quality of imported history?"** Each CSV row is schema-validated and bad rows are rejected with a reason. Rows from other systems are shown as precedents and never applied as decisions.
12. **"How do teams teach it about in-house auth or sanitizers?"** A few lines of YAML in an org pack, reviewed in a PR. No code change.
13. **"Is AI-generated code treated differently?"** No. Provenance is recorded but never scored, and a test proves identical verdicts.
14. **"What would the pilot cost?"** One container step in the existing pipeline and an afternoon to write the org pack. No server, no database, no new licence.
15. **"Why is the exposed path traversal only medium?"** CVSS 3.1 says 6.5: an authenticated user can read files but not change them. We don't inflate scores; if the bank wants exposed mediums to block, it is one line of policy.
