# Business impact: Ripple

**For:** engineering and security leadership. **One-line ask:** a 4-week pilot on one team's repository, in
observe mode first, at no infrastructure cost.

## The problem, in the bank's own terms
- Vulnerabilities are found **after production**, by enterprise-wide frontier-model scans.
- A **high must be fixed within 2 days**, or it escalates to top management. Each new model finds more, so teams stay reactive.
- Scanner output lacks application, architecture and history context. **Engineers spend time proving findings are false positives**, and past decisions are re-argued from scratch.

## What changes with Ripple

| Today | With Ripple |
|---|---|
| Found after deploy; the 2-day clock is already running | Found in the pull request (and before push with the pre-commit hook), before the code reaches higher environments |
| Every scan lists the whole backlog; developers can't tell what they caused | Each finding says whether **this change** introduced, exposed, modified or resolved it. Legacy debt is folded away and never blocks the merge. |
| "Is it real?" triage done by hand | Evidence with each verdict: entry point, auth, data flow, the changed line that caused it. False positives are explained, not just hidden. |
| A fix is a guess until the next scan | The fix is proven before merge: finding gone, the team's tests pass, and a new regression test fails before and passes after |
| Exceptions in spreadsheets or tickets, rarely revisited | Exceptions have an owner, a second approver, an expiry, and machine-checked assumptions. **They switch themselves off when the code they relied on changes.** |
| Another platform to buy and run | One container step in the existing pipeline. Keeps current scanners (SARIF in and out). Offline. No server, no database. |

## Expected improvements, by the four areas the problem statement names

| Area | Today | Expected with Ripple | What the estimate rests on |
|---|---|---|---|
| Detection quality | Findings arrive without context; real ones and false alarms look the same | Each finding is validated and carries its evidence; false alarms are explained | Atlas: 16 of 16 seeded conditions with the correct verdict, 3 of 3 traps explained. Public code: 26 of 30 findings true after our fixes (first run 20 of 84) |
| Developer effort | Every finding is checked by hand | The author acts on what the change caused; the rest is listed apart | Candidate B: 2 of 19 reported findings were caused by the change. A fix is proven in about 10 s |
| Feedback time | After deployment | At commit, then on the pull request | Staged change: 0.5 to 0.9 s over three runs. Pull-request scan: about 1.5 s |
| Security risk | A flaw is live until a later scan finds it; exceptions are rarely re-checked | A change that adds a critical or high finding does not merge; an exception ends when its assumption breaks | Gate correct on 7 of 7 sample patches; 2 decisions suspended by drift, 1 kept |

These are results on samples and on a small set of public repositories. The pilot below is how the real numbers get measured.

## Measured evidence (on the organisers' Atlas sample)
Labelled **measured**. n is given. These show the design works on Atlas; they are not a claim about all code.

| What we measured | Result |
|---|---|
| Seeded conditions found with the correct verdict (n = 16) | **16 / 16** |
| False-positive traps explained as non-actionable, with the reason (n = 3) | **3 / 3**, incl. 1 of Bandit's 2 raw hits |
| Change statuses correct across 7 patches (n = 14) | **14 / 14** (reading only changed files: 13; plain scanner + diff: 11) |
| Merge gate correct (clean patch passes, unauthenticated SQLi is blocked) (n = 7 patches) | **7 / 7** |
| Clean patch with a high-severity legacy issue in the repo | **PASS**: legacy debt reported, not blocking |
| Findings a reviewer must act on in the risky patch (candidate B) | **2 change-related** shown first, out of 19 findings reported (2 relevant-but-not-caused, 15 legacy folded away) |
| Proposed fixes proven (rescan + repo tests ≈ 93% coverage + regression test) (n = 5) | **5 / 5 VERIFIED** |
| Earlier decisions re-checked when code changed (n = 3 cases) | 2 suspended correctly, 1 kept correctly |
| Time for one PR review (diff scan) | **≈ 1.5 s** · full repository ≈ 1.2 s · one fix proof ≈ 10 s |

## Estimated value (assumptions stated; replace with the pilot team's numbers)
These are **estimates**, not measurements. Each line shows the formula, so finance or the team lead can substitute real values.

1. **SLA escalations avoided** = (highs introduced per month) × (share caught at PR time) × (cost of one escalation).
   - On Atlas, both change-related highs in candidate B were blocked before merge.
   - The pilot measures the real share by comparing Ripple's PR blocks with the post-production scan findings for the same repo.
2. **Triage hours saved** = (findings per PR the developer no longer has to investigate) × (minutes per investigation) × (PRs per month).
   - Inputs Ripple removes: legacy findings folded away, plus false positives explained with evidence.
   - In candidate B, 17 of 19 reported findings were not caused by this change.
   - *Illustration only:* 10 such findings a week × 15 min = 2.5 engineer-hours a week per team, before any accuracy gain.
3. **Re-work avoided with fix memory** = (repeat findings of a fixed pattern) × (time to re-derive the fix and its test).
   - Fix memory shows the earlier verified patch and regression test (e.g. D5 shown on candidate B's SQL injection).
4. **Audit effort** = (exceptions reviewed per quarter) × (time to reconstruct who approved what and why).
   - Every decision is attributable, time-boxed and tamper-evident, and drift creates the re-review list automatically.

## Cost of adoption
- **Pipeline:** one container step (`ripple scan --base --head`). It posts a PR comment and sets a check. GitHub Actions is shown; Jenkins/GitLab use the same command.
- **Existing tools:** unchanged. Ripple imports their SARIF.
- **Configuration:** a YAML org pack (in-house auth decorators, sanitizers, approved destinations), about 3 lines per item, reviewed in a PR.
- **Infrastructure:** none new. Decisions live in the repo. Runs offline.
- **Model risk:** low. No AI model makes or changes a verdict, status, score or gate. The optional local model can only send a finding to a person for a manual check (`docs/MODEL_EVAL.md`).

## Pilot plan (4 weeks, one team)
| Weeks | Mode | What happens | Measures |
|---|---|---|---|
| 1–2 | `observe` | Ripple comments on every PR and records "would have blocked". Nothing is blocked. | Confirmed-real rate of change-related findings (engineers mark each), median scan time, comment usefulness (thumbs up/down) |
| 3–4 | `warn` | The check turns yellow on findings; engineers record decisions in memory. | Decisions recorded, drift suspensions, time from finding to verified fix |
| After | `block` | Block only change-related critical/high with confidence ≥ medium. | Blocks overridden by exception, SLA breaches on this repo vs the previous quarter |

**Go/no-go criteria for wider rollout:** at least 80% of change-related critical/high findings confirmed real by the
team; median PR scan under 1 minute; no merge blocked by a tool error without a stated reason.

## Risks and mitigations
| Risk | Mitigation |
|---|---|
| Noisy on code it hasn't seen | Observe mode first; external-repo evaluation; org pack tunes in-house patterns; legacy debt never blocks |
| Teams bypass the gate | It blocks only what the change caused, and an approved, expiring exception is the sanctioned path |
| Stale exceptions | Expiry (max 90 days) + drift suspension + review queue |
| "It said safe and it wasn't" | No silent pass: coverage line on every scan, errors follow `on_error`, several scanner layers. No tool claims 100%. |
| Tool breaks the build | Fixes are never applied automatically; the gate's error behaviour is configured, and stated in the comment |
