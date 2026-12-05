# 05 · How we win: an engineer would adopt it, not just applaud it

Revised 4 Dec (second pass). The judges are senior Wells Fargo engineers asking one question: **"Would I bring this
into our real SDLC?"** Flashy features don't answer that, and every team has AI agents that can build flash. So we
win on **fit, trust and restraint**: a tool a bank could pilot next month, where every feature earns its place.

## 0. Update 5 Dec: what the problem owners said, what the data shows, what changes
**Who they are.** The problem owner runs infrastructure engineering and architecture: public cloud (GCP, Azure, AWS).
This problem is their daily work.

**Their pain, in their words (paraphrased):**
- Vulnerabilities are found **after production**, by frontier-model security scans run across the enterprise.
- A **high must be fixed in 2 days, no exceptions**, or it escalates to top management.
- Each new model finds more, so the loop is always reactive.
- They want vulnerabilities caught **before the PR / before higher environments**, reported with a **remediation plan**.
- Existing findings lack application, architecture, infrastructure and historical context, so engineers waste
  time on false positives.

**What else they said:**
- **Memory = "what we fixed before and whether it worked".** Their example: a TLS error was fixed a certain way; when
  someone hits a similar error, show them the earlier fix, what it looked like and how it was released. "You don't need
  to talk to models; you have your own context."
- **Trust memory or re-verify everything?** "A design call; we just want the pros and cons."
- **Scale:** "think how you'd run this for an organisation with a pipeline in place, not on a developer machine." But
  also: "it's a myth that orgs only have huge codebases; we have apps with 5 files. Don't solve only the one problem
  given."
- **Developer- vs org-friendly:** developer-friendly *is* org-friendly.
- **Diff line:** do both modes; diff-only fails.
- **How we're judged:**
  - how we attack the problem, the questions we ask, and team coordination;
  - **an ambitious attempt beats a simple completed one**;
  - a model also evaluates the code: framing, deployability, fit with their pipeline;
  - operationalisation (5%) = CI/CD integration.
- **Their four concerns:**
  - scalability (assumptions may fail as it scales);
  - data quality;
  - "100% security, fail-proof";
  - "will it break? Guardrails, in terms of actions."
- **Logistics:**
  - demo video **3–5 min**;
  - architecture diagram in `artifacts/arch/`;
  - tests under **`code/test/`**, passing offline;
  - run the self-check after big changes.

**What the data shows** (full detail in 03 §1–§2):
- **The repo is Atlas Order Services**: Python/FastAPI, ~1,000 lines, plus Terraform, Dockerfile and compose. It includes
  the official diff exercise (one feature, **candidate A clean, candidate B an unauthenticated SQL injection whose tests
  pass**).
- **`historical_findings.csv`** has 8 records, each matching a condition in Atlas. They come from *other* fictional
  systems, so they must inform, never apply.
- **The organisers' own report template.** It covers scope, assumptions, disposition, evidence, verification step and
  "engineer confirmation needed". Our output should speak that language.
- **No Java**, and no JS.

**Plan changes (each still passes the filter in §1):**
| Change | Why (their words / data) | Who uses it | Cost |
|---|---|---|---|
| **Atlas replaces FinTrack** as the demo and eval target; we only write 1–2 extra patches against it (03 §2) | The judges know Atlas's conditions; building a fake repo is wasted time | everyone | **saves ~5 h** |
| **Fix memory:** a verified fix (patch, regression test, outcome) is stored with the decision; similar findings later show "how this was fixed and whether it worked". CSV rows import as **precedents** scoped to their own system | Owner's TLS example; CSV has `recommendation_summary` + `verification_status` | developer fixing a finding | ~1.5 h |
| **Decisions stored in the repo** (`.ripple/decisions.jsonl`, hash-chained, rendered to Markdown) so a decision change is reviewed in a PR like code; an org-level store is just another repo | "Run it in the pipeline at scale"; works in any CI with no server | reviewer, auditor | ~0.5 h (storage swap) |
| **Report export in their assessment-template format** (`true_positive / false_positive / needs_context / non_actionable`, external assumptions, verification step, "engineer confirmation needed") | It's literally their format | AppSec reviewer | ~1 h |
| **`needs_context` as a first-class outcome** with the question the engineer must answer (e.g. "does the gateway own probe exposure?") | Template + G6/G7/G9/G10 are all "depends on deployment" | reviewer | ~0.5 h |
| **Pre-commit / local `ripple diff --staged`** is a must-have, as well as the pipeline step | "Even before your pull request" | developer | ~0.5 h |
| **SLA due date per finding** (`policy.yaml sla_days`, high = 2 days per the owner), shown in the PR comment and report | Their escalation pain; makes the business case concrete | team lead | ~0.25 h |
| **IaC/container depth:** Terraform wildcard policies, Dockerfile root/healthcheck, compose port binding, each with the standard clause | The owner runs public cloud | platform team | ~1 h |
| **A7 (should-have): optional frontier-model review of the context pack.** If an LLM is configured, it reviews the **bounded context pack** the planner already built and may propose extra findings. Guardrails: must cite file:line inside the pack; each is validated by deterministic checks (reachable from an entry point? a pack sink?); `origin: llm`; confidence capped at medium unless corroborated; **can never close, downgrade or suppress anything**; LLM-only findings WARN, never BLOCK, unless corroborated or an engineer confirms; offline → skipped and the coverage report says so; tests use recorded responses | Their threat model is "frontier models find what scanners miss, after prod". We run that review *before* merge, and the context planner makes it cheap and explainable | developer at PR time | ~2.5 h |
| **Fail-closed + guardrails list** written into the design, the deck and the README (02 §3.13): what the tool may never do, and its limits | Their "100% / will it break" concerns | everyone | ~0.5 h (docs + tests already planned) |
| **`docs/DECISIONS.md`**: our design decisions + the questions we asked the owners and their answers + the memory trust trade-off | They score how we attacked the problem; a model reads the repo | judges | ~0.5 h |
| **Generality run** on 2–3 small public repos + a tiny one, in the eval | "Don't solve only the given problem; apps with 5 files" | judges | already planned |

**Cut (now fails the filter):**
- FinTrack and its Node/Express service (and the Express pack);
- the Spring pack (no Java in their repo; keep the architectural answer in §4);
- the OpenAPI-mismatch finding (Atlas has no OpenAPI file);
- the hand-written "ExternalSAST" SARIF fixture. The SARIF import demo uses **Bandit's SARIF on Atlas**, which their README already tells teams to run.

**Our answers to their four concerns (put these on a deck slide):**
- **Scale:**
  - Decision assumptions are re-checked by machine on each scan, not trusted.
  - Context has a budget, and anything pruned is listed.
  - Indexing is incremental against a stored baseline.
  - We'll report measured times on Atlas and 2–3 other repos, including a tiny one.
- **Data quality:**
  - Every input is validated against a schema: SARIF, CSV, diffs, decision records.
  - Bad rows are rejected with a reason, never guessed.
  - The same issue from several tools is merged into one finding.
  - The age of the advisory snapshot is shown.
- **"100%":**
  - Say honestly that no tool catches everything.
  - What we guarantee is **no silent pass**: errors and timeouts on change-related paths fail closed (`on_error: block` for critical/high paths).
  - The coverage report lists what wasn't analysed.
  - Several scanners plus optional model review give more than one layer.
- **Guardrails (actions):**
  - Never suppresses.
  - Never commits, merges or deploys a fix.
  - The LLM can't change status or severity, or the gate.
  - The same person can't propose and approve.
  - Decisions expire and suspend on drift.
  - The ledger is append-only.
  - Hard timeouts and size caps.
  - Read-only access to the scanned repo.
  - Secrets are redacted before anything leaves the machine.
  - Offline by default.

**Memory trust trade-off (they asked for pros and cons):**
- **Re-verifying everything** is safe but repeats work and causes reviewer fatigue.
- **Trusting history** is fast but stale exceptions cover new code.
- **Ours sits between:** history never changes a status. It adds context and priority. Each decision carries machine-checkable assumptions that are re-checked cheaply on every scan, and full human re-review happens only when one fails, expires or goes out of scope.

## 1. The filter every feature must pass
A feature ships only if **all four** are true:
1. **Real workflow.** We can name who uses it and when (developer at PR time, AppSec reviewer in triage, risk owner
   approving an exception, platform team rolling it out).
2. **Scoring.** It moves a judged criterion, or it's required.
3. **Proof.** It has an automated test and either a demo beat or a doc line explaining its real use.
4. **Fits the night.** It can be finished, not half-done, inside its time slot.

Anything that fails one test is cut, even if it looks impressive. **Fewer features, each done properly, beats many
half-working ones**, because the judges also read the code.

## 2. What a WF senior engineer will actually ask (and our design answer)
| Their question | What decides it | Our answer |
|---|---|---|
| "We already have enterprise SAST/SCA. Do we rip it out?" | Fit | **No. Ripple reads SARIF from any scanner** (Checkmarx, Fortify, Veracode, CodeQL, Semgrep). Our built-in scanners are only the default. The value is the layer on top (A1) |
| "Our code uses in-house auth and sanitising libraries. Will it understand them?" | Fit, false positives | **Framework knowledge is data, not code.** Routes, auth guards, sources, sinks and sanitisers live in YAML packs; the AppSec team adds an in-house decorator in 3 lines (A2) |
| "Will it block my team on old debt or on its own bugs?" | Trust, velocity | Blocks only change-related critical/high with confidence ≥ medium. **Rollout modes** observe → warn → block, and a configured choice for tool errors (A5) |
| "Can I act on the PR comment without opening another tool?" | Developer time | The comment opens with the **attack-surface change**, and each finding sits on **the changed line that caused it** (A3) |
| "Can someone's old exception silently cover new code?" | Audit, risk | Never auto-suppresses; assumptions re-checked; **if the PR changes code a decision relied on, the decision is suspended** (A4) |
| "How do I know the fix works and stays fixed?" | Remediation | Fix verified by rescan + existing tests + a **generated regression test the team commits** (A6) |
| "Is the AI deciding? Does code leave the network?" | Model risk, data residency | Deterministic core; LLM optional, off by default, only explains and drafts patches; runs offline |
| "What doesn't it see?" | Trust | **Coverage report** on every scan: what was analysed, at what depth, what was skipped and why (A5) |
| "How noisy would it be on our repos?" | Pilot decision | Measured precision/recall + three-way comparison on ground truth; stretch: **backtest** over the repo's history (B1) |

## 3. What changes in the plan

### Add (adoption features, each passes the filter)
**A1. Bring-your-own-scanner (SARIF 2.1.0 import).**
- `ripple scan --import-sarif results.sarif` (repeatable). Imported results become normal `Finding`s with
  `tools: ["<driver name>"]` and go through the same correlation, validators, classifier, memory and gate.
- *Who/when:* platform team integrating with the existing enterprise scanner. *Score:* technical execution, detection
  (corroboration across tools). *Test:* a SARIF fixture shaped like a commercial tool's output, plus Semgrep's own
  `--sarif`. *Cost:* ~1.5 h (R2). It makes the pitch "add, don't replace", which is how anything gets adopted in a bank.

**A2. Framework packs: framework and in-house knowledge as YAML.**
- `code/src/ripple/packs/*.yaml` declare, per framework: route patterns, auth guards, sources, sinks (by CWE) and
  sanitisers. We ship `fastapi`, `flask` and IaC packs (`terraform`, `dockerfile`, `compose`). An `org.yaml` holds
  organisation-specific entries. The indexer and validators read packs instead of hard-coding names.
- *Demo beat (10 s, on Atlas):* `org.yaml` declares `atlas_order_services.auth.current_principal` and `require_role`
  as auth guards, and `PartnerClient.send_local_event` as an approved-destination check. Comment out the
  `current_principal` line and rescan: every business route shows "no auth guard". Restore it: only candidate B's
  route is flagged. That shows how one line of in-house knowledge drives the verdicts.
- *Who/when:* AppSec team tuning for in-house libraries (the real cause of most SAST false positives). *Score:*
  detection (FPs), adaptive context, multi-language bonus (a new framework = a new pack). *Test:* pack loading +
  the toggle above. *Cost:* ~+1.5 h over hard-coding (R1), since we'd need the lists anyway.

**A3. A PR result a reviewer can act on.**
- **Attack-surface change** at the top: routes added/removed, auth changes, sinks newly reachable from an entry point,
  config/IaC exposure changes, dependency changes, one-line verdict. Shown even when there are no findings.
- **Root cause per finding:** `caused_by: [{file, line, hunk_id, fact}]`, kept from the delta facts the classifier
  already uses. PR comments anchor on that **changed** line (GitHub only allows comments on changed lines, so a
  diff-only tool can't point at an untouched vulnerable function at all).
- *Who/when:* developer and reviewer at PR time. *Score:* diff impact, developer experience, adaptive context.
  *Cost:* ~3 h (R1 data, R3 markdown, R4 view).

**A4. Decision drift (part of decision memory, not an add-on).**
- In diff mode, check every active decision's evidence anchors (symbol/config key + content hash) against Δ, in any
  file. If the PR changed something a decision relied on, re-run its assumptions on the new code. If one fails (or
  can't be checked): decision **suspended**, finding back to the review queue, and a risk acceptance stops counting at
  the gate. If all still hold: the decision stays active and the PR comment just notes "evidence changed, assumptions
  re-checked ✔". Strict where it matters, quiet on harmless edits. Recorded in the ledger.
- *Demo (Atlas):* our candidate C adds a document preview route that calls `read_by_name` directly. `read_by_name` is
  untouched, but decision D2 ("mitigated: only reached after a DB lookup") relied on that → suspended (03 §3).
- *Who/when:* risk owner and auditor. Stale exceptions covering changed code are a real audit finding in banks.
  *Score:* decision-memory bonus, diff impact. *Cost:* ~2 h (R5), using the evidence hashes already in the schema.

**A5. Safe rollout and honest coverage.**
- `policy.yaml` gets `mode: observe | warn | block` (per rule) and `on_error: warn | block` (what to do when a scanner
  fails or times out; default warn and say so in the PR comment, never a silent pass).
- **Coverage report** on every scan: files/LOC per language and depth (full / file-level / skipped), packs that
  matched, call edges resolved vs unresolved, rules run per category, scanner errors, skipped files.
- *Who/when:* platform team rolling out; judges running it on their own repo. *Score:* technical execution,
  developer experience. *Cost:* ~1.5 h (R3 + R1).

**A6. Fix proof the team keeps (a reframing of what's planned).**
- The fix verifier's generated security test is written as an ordinary pytest file using the framework's test client,
  offered with the patch so the team commits it as a regression test. If it fails on the current code, the finding's
  confidence gets the factor `reproduced_by_test`. Top CWEs and Python only; elsewhere, verification is rescan + existing
  tests, labelled as such.
- *Cost:* no change to the 4 h already planned (R3).

### Stretch (only if everything above is green at 1 AM)
**B1. Backtest (`ripple backtest --last N`).** Run diff mode over the last N commit pairs: what would have been
flagged, blocked, and later fixed. This is the exact evidence a team needs before turning on blocking ("over the
last 30 commits: 2 blocks, both true positives"). Reuses diff mode; runs over the `ripple demo init` history
(Atlas baseline + patches) or a public repo's history. ~2–3 h.

### Cut from the current plan (fails the filter)
| Cut | Why | Replace with |
|---|---|---|
| E2E pipeline page in the UI, `POST /api/pipeline/run`, SSE events | A simulated pipeline is theatre; engineers trust a real one | A **real GitHub Actions workflow** in our repo (build → `ripple diff` → PR comment → gate → build-and-tag "deploy") plus `scripts/e2e.sh` running the same steps locally. Poll for scan status |
| react-flow context graph | Looks good, reads poorly; costs ~1.5 h | **Context table** grouped by reason (item, why, depth, used by which finding) + the **attack path** as an ordered chain (entry → … → sink, with guards on each step) + pruned list |
| Compliance view page, trend dashboard | No workflow uses them during the hackathon demo | CWE → OWASP (+ PCI DSS 6.2.4 / NIST SSDF as a static column) in the exports |
| LLM adjudicator, LLM-suggested context | Adds model risk and nondeterminism for little gain | LLM (optional) explains findings, drafts patches and (A7, §0) proposes extra findings from the context pack; all of it checked deterministically, none of it can close or downgrade anything |
| SSVC label | A second priority scale confuses people | P0–P3 from the documented risk formula |
| Earlier 05 ideas: sandboxed exploitation of arbitrary apps, mutation robustness eval, LLM citation checker, standalone HTML report | Running exploits against arbitrary code in CI is something a bank's security team would refuse; the others didn't pass "who uses it" | A6 regression tests, the coverage report, SARIF/markdown outputs |

### Kept as is (already passes the filter)
Deterministic multi-scanner core · repo knowledge graph · context planner with rationale and budget · 7-status
classifier with "exposed by the change" · validators + evidence-based confidence + contextual CVSS · decision memory
with machine-checkable assumptions, expiry, scope, maker-checker, hash-chained ledger · policy gate · CLI, pre-commit,
SARIF out, PR-comment markdown · three-way measured evaluation with miss reasons.

## 4. Java and multi-language: the honest position
Atlas is Python, so Java is no longer a build item. A judge from a Java shop may still ask. Answer with architecture:
language support = tree-sitter grammar + a framework pack. We ship Python (FastAPI, Flask) in depth. For the
multi-language bonus we cover **Terraform (HCL), Dockerfile, docker-compose (YAML) and dependency manifests (TOML/lock)**,
which are the languages in their repo. A Spring pack is future work, and the coverage report shows exactly what was
analysed in each language.

## 5. Budget (revised 5 Dec)
- **Earlier adds:** A1–A6 ≈ 9.5 h.
- **Earlier cuts:** save ≈ 5.5 h.
- **5 Dec adds:** fix memory 1.5 · in-repo store 0.5 · template report 1 · needs_context 0.5 · pre-commit 0.5 · SLA 0.25 · IaC depth 1 · guardrails/DECISIONS docs 1 · 3.14 target env for verification 0.5 ≈ **6.75 h**, plus A7 2.5 h (should-have).
- **5 Dec cuts:** FinTrack + Node sample ≈ 5 · Express pack 1 · OpenAPI mismatch 1 · ExternalSAST fixture 0.5 ≈ **7.5 h**.
- **Net:** about the same as before, **~48–52 of ~55 person-hours** with A7 included.

If behind at 11 PM, trade in this order: A7 (LLM review) → dependency reachability → candidate D → B1. Never trade
tests, the self-check, the demo path, the guardrails or the docs.

`caused_by`, `attack_surface` and `coverage` are just data the indexer and classifier must **keep from the start**.
They go into `models.py` at 4:45 PM; adding them later is a refactor.

## 6. Contract additions for `models.py` (freeze at 4:45 PM)
- `Finding.caused_by: list[Cause]`, `Cause {file, line, hunk_id, fact}`.
- `Finding.tools` may contain imported SARIF driver names; `Finding.origin: builtin | imported_sarif | llm`.
- `Finding.disposition: true_positive | false_positive | needs_context | non_actionable` (their template's values),
  `Finding.confirmation_question: str | None`, `Finding.external_assumptions: list[str]`,
  `Finding.standard_ref: str | None` (clause of their secure coding standard), `Finding.sla_due: date | None`,
  `Finding.precedents: list[{source: decision|csv, id, system, outcome, fix_summary, verified}]`.
- `Decision.fix: {patch_ref, regression_test, verified: bool, outcome} | None` (fix memory);
  `Decision.kind: decision | precedent` (CSV rows are precedents, scoped to their own system, never applied).
- `DiffResult.attack_surface {routes_added, routes_removed, auth_changes, newly_reachable_sinks, exposure_changes,
  dependency_changes, verdict}`.
- `DiffResult.invalidated_decisions: list[{decision_id, anchor, old_hash, new_hash, finding_id, effect}]`.
- `ScanResult.coverage {by_language: {files, loc, depth}, packs_matched, edges_resolved, edges_unresolved,
  rules_run_by_category, scanner_errors, skipped_files}`.
- `GateResult {verdict: PASS | WARN | BLOCK, mode, blocking[], warnings[], errors[], policy_rule_ids}`.

## 7. Demo and pitch, through this lens
- **Pitch line:** *"Today you find vulnerabilities after production and have two days to fix them. Ripple finds them
  before the merge. It runs on top of the scanners you already use, tells a developer which risks their change
  created or exposed, on the line they wrote, brings back how the team fixed it last time, proves the fix with a test
  they keep, and never lets an old exception quietly cover new code."*
- **Demo beats that show adoption, not tricks (all on Atlas):** Bandit SARIF imported → candidate B's PR comment
  (unauthenticated route + SQL sink, on the changed lines) vs candidate A's PASS → fix verified, regression test offered
  → fix memory → decision drift reopens D2 → pre-commit + Actions → coverage panel.
- **Deck "Value" slide ends with a concrete pilot:** one team's repo, 2 weeks `observe`, 2 weeks `warn`, then `block`
  for change-related critical/high only. Success measures: % of flagged change-related findings that reviewers
  confirm as real, median PR scan time, number of blocks overridden.

## 8. Positioning against other teams
| They will say | We say, and show |
|---|---|
| "AI-powered triage" | "Deterministic and reproducible; the model can add findings from a bounded context but never decides or closes anything" |
| "We found the SQL injection in candidate B" | "So did we. We also passed candidate A cleanly, explained why G2 and the northstar package are not issues, and showed the fix the team already used" |
| "Our own scanner engine" | "Keep your scanners. We read their SARIF and add context, change impact and governance" |
| "Diff-aware scanning" | "We comment on the line that caused the risk, even when the bug is in a file you didn't touch" |
| "Remembers decisions" | "Notices when your PR breaks the reason behind a past decision, and reopens it" |
| "Low false positives" | "Measured on ground truth, with every miss explained, and tunable to your in-house libraries in YAML" |
| (silent on limits) | "Here's exactly what we couldn't see on your repo" |
