# Strategy: what to build next, what to cut, where we are weak

Seat 3 (planner) output, Sat 5 Dec 18:00 IST. **This is the scope freeze for the night.** A new idea after 19:00
needs a named bank user, a scored criterion, an owner with free time and a test, or it waits.

## 1. Verdict on the idea

The idea is right for this audience. Keep it, and do not add new product surface.

**Pitch:** *Ripple stops high-severity issues before merge, shows why with evidence, proves the fix, and keeps
engineering exceptions honest when the code changes. It runs as one pipeline step on top of the scanners the bank
already has.*

Why a Wells Fargo lead would adopt it:
- **It attacks the escalation clock, not the scan count.** The owners' pain is the 2-day SLA for highs found after
  production. Ripple moves detection to PR time and blocks only what *this change* caused (candidate B), not legacy debt
  (candidate A passes). That keeps delivery moving.
- **Two capabilities a plain scanner cannot copy cheaply:**
  - **"Exposed by the change":** the unchanged sink becomes reachable through a new route (candidate C). A plain scanner diff calls it "pre-existing".
  - **Decision drift:** an approved exception is suspended the moment the code it relied on changes.
  Both map directly to audit and risk language.
- **Low adoption cost:** one container step, offline, SARIF in and out, in-house knowledge as YAML, decisions stored
  in the repo and reviewed like code. Nothing to rip out.

What would sink us: claiming accuracy we only measured on Atlas, a missing E2E pipeline, missing artifacts, or a
pile of features that look like maintenance cost.

## 2. Ranked improvements (max 5, in build order)

Score = (value to the bank × score impact) ÷ (hours + risk).

| # | Improvement | Bank user and pain | Criterion | Hours | Risk | Owner | Done when |
|---|---|---|---|---|---|---|---|
| 1 | **PR workflow + real red → green PR** (`ripple-pr.yml`: comment, SARIF artifact, fail on BLOCK) | Developer and platform team: "catch it before the PR, in our pipeline" | E2E scenario (mandatory), policy enforcement (core), ops 5% | 3 | Medium (Actions minutes, permissions) | Coder B | A PR in our repo shows the comment and a red check, then green after the fix commit; screenshots in `artifacts/demo/` |
| 2 | **External-repo evaluation with human labels** (2–3 small public Python repos) | AppSec lead: "how noisy is it on *our* code?" | Detection 25% credibility; owners: "don't solve only the given problem" | 3 (human) + fixes | Low (results may be imperfect, and honest beats perfect) | Seat 4 (Gemini) runs and labels; Coders A and B fix in their files | `docs/EXTERNAL_EVAL.md` with per-repo findings, human verdicts, precision, time; top false positives fixed or explained |
| 3 | **Decision-memory artifact**: JSON Schema for the decision record + `docs/DECISION_MEMORY.md` + `ripple memory export --md` (a reviewable Markdown view of `decisions.jsonl`) | Auditor and risk owner: "show me every exception, who approved it, when it expires, why it is still valid" | **Explicit Q16 deliverable** ("decision memory artifact: reusable schema or module"); bonus: memory quality | 1.5 | Low | Coder A | Schema file validates the stored records in a test; the export renders D1–D5 with status, approver, expiry and assumptions |
| 4 | **Real-time developer feedback**: pre-commit hook (`ripple scan --staged`) + one-page "see findings in VS Code" (SARIF Viewer) | Developer: "tell me before I push" | Real-time feedback is a **core requirement** (Q11); explainability 10% | 1 | Low | Coder B (hook), Coder A (doc line in README) | Hook blocks a staged candidate-B change on a laptop in < 5 s; a screenshot of the SARIF in VS Code |
| 5 | **Make the context proof visible**: the three-way comparison (changed-only 13/14, plain scanner + diff 11/14, Ripple 14/14) as one panel in the UI and one deck slide | Reviewer and judges: "why is your context better than reading the diff?" | Context 20% + diff impact 15% (35% together) | 1.5 | Low | Coder A (UI), Storyteller (slide) | The panel renders from `ripple eval` output; the slide uses the same numbers |

Everything else in `docs/TEAM_PLAN.md` that is not on this list or in the required artifacts (README, diagram, deck,
video, DECISIONS, BUSINESS_IMPACT) is **P3: only after all of the above are merged**.

## 3. Do NOT build (and why)

| Do not build | Why |
|---|---|
| **The LLM review layer tonight** (F1) | **Decision: do not build; document the design.** Value: it answers the owners' threat ("frontier models find it after prod"). Cost: in a bank it triggers model-risk review and data-residency questions, makes results non-reproducible, and needs recorded fixtures for offline tests. With 2 coders and required items open, it would displace P1 work. Our answer instead: the deterministic core plus a specified plug-in point. The context planner already produces a **bounded, redacted pack with reasons**, which is exactly what a model reviewer should see. `Finding.origin` already has `llm`, and the coverage line already reports `model review: not run`. The guardrails are written in `docs/DECISIONS.md`. **Stretch gate:** reconsider only if items 1–5 and all artifacts are merged by 23:00. |
| **Multi-language rule packs** | Bonus credit only. Hours of P1 time for a criterion that does not decide the ranking. Terraform, Dockerfile and compose already show non-Python coverage. |
| **Auto-apply / auto-merge of fixes** | Violates the owners' guardrail concern ("will it break? guardrails in terms of actions"). Ripple proposes and proves; a human commits. Say this proudly. |
| **A dashboard, React rewrite or central server/DB** | UI is not scored on its own. A server is something a bank must run, patch and secure. In-repo JSONL plus the pipeline step needs no new infrastructure. |
| **More speculative detection rules** | Only for misses that item 2 proves. Every rule is code the bank maintains and a new false-positive source. |

## 4. Red team: where a principal engineer will attack us

For each item: the judge question, our honest answer today, and the cheapest fix (or "accept and explain").

| # | Attack | Honest answer today | Fix / stance |
|---|---|---|---|
| 1 | "16/16 on Atlas. You wrote the rules while looking at Atlas. Isn't that overfitting?" | Yes, partly. Atlas scores show fit. Atlas-specific names live only in `org-packs/atlas.yaml`, and `test_generality.py` blocks a new SQLi in a repo the rules never saw. | Improvement #2. In the pitch, say it first ourselves. Credibility is worth more than 100%. |
| 2 | "We have 1,000 PRs a day and monorepos." | Diff scan ≈ 1.5 s on Atlas. Context has a budget (40 items / 3000 LOC). The baseline is cached per tree hash. Not measured on a large repo. | Accept and explain: the work is proportional to the change, not the repo. A baseline per main-branch commit is computed once and cached in CI. Measure one larger public repo in #2 if time allows. |
| 3 | "Python/FastAPI only?" | Yes for code rules. IaC/Docker/compose are covered. The design keeps frameworks in YAML packs, and SARIF import brings any language's scanner. | Accept and explain: our layer (status, context, memory, gate) is language-neutral over SARIF. Native depth per language is a pilot-phase task. |
| 4 | "False negatives? What doesn't it see?" | Every scan prints a coverage line: files analysed, unresolved call edges, unknown decorators, scanners run or errored. | Point at the coverage footer in the PR comment. "No silent pass": scanner errors follow `on_error`. |
| 5 | "Why trust memory? Why not re-verify everything?" (the owners asked for pros and cons) | History never changes a status. Assumptions are machine-checked on every scan. Human re-review only when an assumption fails, expires or goes out of scope. | Already built. Put the trade-off table in DECISIONS.md and on a slide. |
| 6 | "Your historical CSV is from other systems. Data quality?" | Rows are schema-validated and bad rows rejected with a reason. Rows from other systems are precedents: shown, never applied. | Already built. Demo one rejected row if time allows. |
| 7 | "Can you guarantee 100%?" | No tool can. We guarantee no silent pass, a stated coverage, and fail-closed on errors for critical paths. | Say "no" first. That honesty is a differentiator. |
| 8 | "Will the auto-fix break production?" | Fixes are applied to a copy only, verified by rescan + the repo's tests + a generated regression test. A human commits. No auto-merge. | Already built (5/5 VERIFIED). Show the "fails before, passes after" line. |
| 9 | "We already pay for Checkmarx/Fortify/CodeQL. Why this?" | Ripple does not replace them. It imports their SARIF and adds what they lack: change status, context with reasons, decision memory with drift, a change-aware gate, verified fixes. | Slide: "keep your scanners; add the layer that cuts triage and escalations". |
| 10 | "Why not just run a frontier model on every PR?" | Cost and latency per PR, non-reproducible verdicts, model-risk governance, code leaving the network, no audit trail of decisions. Our planner produces the bounded pack a model would need, so a model can plug in later without changing governance. | DECISIONS.md section on F1. |
| 11 | "Who maintains the YAML packs and org pack?" | The AppSec team adds an in-house auth decorator or sanitizer in about 3 lines; the org pack is reviewed in a PR. | Accept: it is the same work they do today in scanner rule tuning, with a smaller blast radius. |
| 12 | "Exposed path traversal is only medium?" | CVSS 6.5: an authenticated user reads files (C:H, I:N). The plan expected high; the formula says medium. | Accept and explain: we do not inflate scores. Policy can block exposed medium findings if the bank wants (one YAML line). |
| 13 | "Does a decision stored in Git get tampered with?" | Hash chain plus PR review. Any edited past line breaks `ripple memory verify`. | Already built. One test proves it. |
| 14 | "Is the demo video length right?" | Sources conflict: FAQ Q16 says 5–10 min; the participant guide and `artifacts/demo/DEMO.md` say shorter (2–3 or 3–5). | **Ask the SPOC (Gourav / Ravikiran) before recording.** If there is no answer, target 5 minutes, which satisfies both "5–10" and "3–5". |

## 5. Gaps against the official deliverables (FAQ Q16), checked

| Q16 deliverable | Status |
|---|---|
| Working prototype, both modes | ✅ |
| Source with build, deploy, run instructions | ⚠️ in CLAUDE.md and the team guide; **README still the template** |
| Architecture diagram | ❌ (Storyteller) |
| Technical documentation | ⚠️ CLAUDE.md covers it; README should link it |
| Evaluation results for both scenarios (expected/detected/missed/non-actionable, time, remediation outcomes) | ✅ `docs/EVALUATION.md`; add external repos (#2) |
| Demo | ❌ (Storyteller + Coder A) |
| Business impact summary | ✅ `docs/BUSINESS_IMPACT.md` (this pass) |
| **Decision memory artifact (reusable schema or module)** | ⚠️ module exists; **schema document missing → improvement #3** |
