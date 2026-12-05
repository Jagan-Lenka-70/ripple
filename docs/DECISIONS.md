# Design decisions, questions we asked, and known limits

How team T49 attacked UC10: what we asked, what we decided, what we gave up, and why. Each decision lists the
alternatives we rejected. Measured numbers are from `docs/EVALUATION.md` (Atlas only unless stated).

## 1. Questions we asked the problem owners, and their answers

Problem owners: Infrastructure Engineering & Architecture, Cloud Platform Engineering. Answers are paraphrased from our notes and the FAQ.

| # | Our question | Their answer | What we did with it |
|---|---|---|---|
| 1 | Where does the pain show up today? | Vulnerabilities are found after production by enterprise-wide frontier-model scans. A high must be fixed in 2 days or it escalates to top management. Each new model finds more. | Detection at PR and pre-commit time; SLA due date on each finding (high = 2 days, `policy_default.yaml`); the gate blocks only what the change caused. |
| 2 | What should "memory" mean? | "What we fixed before and whether it worked." Example: a TLS error fixed one way should show that fix next time. "You have your own context; you don't need to talk to models." | Fix memory: a verified fix (patch, regression test, outcome) is stored with the decision and shown on similar findings (D5 on candidate B's SQLi). |
| 3 | Trust past decisions, or re-verify everything? | "A design call. Give us the pros and cons." | Decision 4.5 below: history never changes a status; assumptions are re-checked by machine on every scan. |
| 4 | Developer tool or pipeline tool? | Think of an organisation that already has a pipeline, at scale. Developer-friendly *is* org-friendly. Small apps (5 files) exist too. | One container image: CLI step in CI, pre-commit locally, a UI for triage. Tested on a tiny unseen app (`test_generality.py`). |
| 5 | Diff mode only? | No. Both modes. Diff-only fails. (FAQ Q2–Q3: neither diff-only nor an unrestricted full scan.) | Full scan + diff scan with a bounded context planner that gives a reason for every item it reads. |
| 6 | What worries you about tools like this? | Scalability (assumptions break at scale), data quality, "100% security", guardrails on actions ("will it break?"). | Section 3 answers each one. |
| 7 | How will you judge? | How we attack the problem and the questions we ask; team coordination; an ambitious attempt beats a simple completed one; a model also reads the code (framing, deployability, pipeline fit). | This document; deterministic, tested code; the evaluation harness. |
| 8 | Can memory suppress repeated findings? | No (FAQ Q9). An engineer confirms before resolution; expired, conflicting or out-of-scope evidence goes to human review. | Matches are shown with an applicability verdict and never suppress. Confirming reuse writes a **new linked decision**. |
| 9 | Treat AI-generated code differently? | No (FAQ Q10). Analyse it the same way. | Provenance is recorded, never scored. A test proves identical verdicts. |
| 10 | Is a block gate required? | Yes (FAQ Q11): prevent promotion of builds with critical/high vulnerabilities. Wider CI/CD is optional, but the E2E flow must be shown. | Policy gate with observe → warn → block rollout; CI workflow in progress. |

## 2. Major design decisions

### 2.1 Deterministic core; no LLM in the verdict path
- **Chosen:** AST rules, a call graph, reachability, CVSS 3.1, and policy as code. The same input always gives the same output.
- **Rejected:** an LLM as the detector or judge.
- **Why:** reproducible verdicts are auditable; no model-risk review is needed to pilot; no code leaves the network; tests run offline.
- **Cost:** the rules must be written and maintained per framework (mitigated by YAML packs).
- **Plug-in point kept for later:** the context planner already builds a bounded, redacted pack with reasons. `Finding.origin` supports `llm`, and the coverage line reports `model review: not run`.
- **Guardrails if a model reviewer is ever added:** off by default; every candidate must cite `file:line` inside the pack or it is dropped; it can never change a status, severity, decision or gate; LLM-only findings warn, never block, unless corroborated or confirmed by an engineer; secrets are redacted; offline means skipped and stated.
- **Not built tonight:** it would displace required work, and its governance cost is real for a bank.

### 2.2 A layer on top of existing scanners, not a replacement
- **Chosen:** built-in rules plus a Bandit runner and **SARIF 2.1.0 import** from any tool (Checkmarx, Fortify, CodeQL, Semgrep…). Duplicate results are correlated into one finding (same file, family, ±3 lines or same symbol).
- **Rejected:** a new scanner that asks the bank to switch.
- **Why:** the bank already pays for and trusts its scanners. Our value is the status, context, memory, gate and verified fix on top.

### 2.3 Diff scan + cached baseline, not a full rescan per PR
- **Chosen:** scan only the planned scope on base and head. Unrelated findings come from a full-repo baseline cached per tree hash (as CI caches `main`).
- **Rejected:**
  - Diff lines only: misses *exposed* (changed-only scored 13/14 statuses; Ripple 14/14).
  - Full scan of base and head + fingerprint diff: calls exposed findings "pre-existing" and edited ones "new" (11/14).
- **Cost:** a stale baseline cache after rule changes. Mitigated: the key includes the tree hash, and the docs say to clear it after rule edits.

### 2.4 Context with a budget and a reason per item
- **Chosen:** changed hunks → enclosing functions → callers/callees (depth ≤ 3) → auth guards and sibling routes → API contracts → tests → requirement docs → config/IaC. Budget: 40 items / 3000 LOC. Every item has a trigger and a rationale; pruned items are listed.
- **Why:** FAQ Q3 asks for intelligent expansion with an explanation for each piece. A budget makes cost predictable at scale.
- **Measured:** candidate B used 11 of 48 files and 265 of 3400 LOC.

### 2.5 Memory: trust history or re-verify? (the trade-off the owners asked for)
| Option | Pro | Con |
|---|---|---|
| Re-verify everything every time | Safest | Repeats work; reviewer fatigue; slow |
| Trust past decisions | Fast | Stale exceptions silently cover new code |
| **Ours: verify assumptions, not everything** | Cheap machine checks on every scan; humans review only when something changed | Assumptions must be written in a checkable form (we support `only_called_via`, `value_from_allowlist`, `no_network_io`, `route_has_auth`, `manual`) |

- Rules: a decision never changes a status and never suppresses a finding.
- Validity is at most 90 days.
- High/critical exceptions need a second approver (four-eyes; self-approval is rejected and logged).
- **Drift:** when a change breaks an assumption, the decision is suspended and returns to the queue (candidate C suspends D2; candidate D suspends D3; a harmless edit keeps D2).
- In PR scans, a suspension is reported but not written. On `main` it is written (`--persist-drift`).

### 2.6 Decisions stored in the repository, hash-chained
- **Chosen:** `decisions.jsonl` + `audit.jsonl`, append-only, SHA-256 chain. A change to a decision is reviewed in a PR like code.
- **Rejected:** a central database or server.
- **Why:** no new infrastructure to run; works in any CI; tamper-evident (a test edits a past line and `memory verify` fails).
- **Cost:** org-wide queries need aggregation across repos. An org-level store can be just another repo.

### 2.7 Precedents from other systems are shown, never applied
- The organisers' `historical_findings.csv` comes from other fictional systems. Rows are schema-validated (bad rows rejected with a reason) and stored as precedents scoped to their own system.
- They give context ("this pattern was fixed this way, verified"), never a verdict.

### 2.8 Gate blocks only change-related, confident, serious findings
- **Chosen:** block on change-related critical/high with confidence ≥ medium and no valid approved exception. Pre-existing findings are reported as legacy debt.
- **Rejected:** blocking on any high in the repo.
- **Why:** blocking teams on old debt kills adoption and gets the gate switched off.
- **Rollout:** observe ("would have blocked") → warn → block. Scanner errors follow `on_error`.
- **Release gate (separate):** `ripple scan --release` checks the whole build before promotion and blocks on any
  critical/high, legacy included, unless a valid approved exception covers it (FAQ Q11: builds with critical/high
  findings must not be promoted). Developers are not blocked by debt they did not cause, and debt cannot ship
  silently either: it needs a fix or a named, time-limited exception. On Atlas the corrected candidate B passes the PR
  gate and is held at release by the old catalog-search SQL injection until Ripple's verified fix is applied.

### 2.9 Prove fixes; never apply them
- Fix templates for SQLi, missing auth, sensitive logging and path traversal, plus one-line fixes for TLS verification, debug mode, MD5/SHA-1, `yaml.load` and a switched-off token signature check.
- Each fix is applied to a **copy**, then: rescan, the repo's own tests with coverage, and a generated regression test that must fail before and pass after. Result: VERIFIED, PARTIAL or FAILED.
- Measured: 5/5 VERIFIED.
- Ripple never commits, merges or deploys.

### 2.10 Severity from a real formula; confidence from evidence
- Contextual CVSS 3.1 (real formula): AV:N when reachable from a route; PR from the route's auth; non-actionable findings shown as info.
- Confidence is a sum of named factors (rule prior, corroboration, taint to request input, reachability), each shown.
- We do not inflate. The exposed path traversal in candidate C is 6.5 (medium), because it reads files but does not write them.

### 2.11 Framework and organisation knowledge as data
- FastAPI and Python knowledge (sinks, guards, sources) lives in YAML packs.
- The bank's own auth decorators, sanitizers and approved destinations go in an org pack (`code/samples/org-packs/atlas.yaml` holds the only Atlas-specific names).
- The AppSec team edits YAML, not code.

### 2.12 Engineering choices for the prototype
| Choice | Alternative | Reason |
|---|---|---|
| Python 3.14, one interpreter for Ripple and Atlas | 3.12 (original plan) | Atlas targets 3.14; the fix verifier runs Atlas's tests in-process. One interpreter = smaller image. |
| Vanilla JS UI served by FastAPI | React | No build step, smaller image, fewer dependencies to license-check. The UI is not scored on its own. |
| Bandit + SARIF import | Semgrep CE bundled | Bandit is what the Atlas README tells teams to run; SARIF covers every other tool. |
| `needs_context` as a real outcome with the question to ask | Forcing a yes/no | Matches the organisers' assessment template; it warns and never blocks until an engineer answers. |

## 3. Answers to the owners' four concerns

| Concern | Answer |
|---|---|
| **Scalability** | Work is proportional to the change (bounded context), not the repo. The baseline is cached per commit. Assumptions are re-checked by machine, not trusted. Measured: ~1.5 s per diff scan, ~1.2 s full scan on Atlas. Not yet measured on a large repo. |
| **Data quality** | Every input is validated: SARIF, CSV rows, diffs (path-escape check), git revisions (pattern check), decision records (schema). Bad input is rejected with a reason, never guessed. Duplicates across tools are merged. |
| **"100% security"** | No tool catches everything, and we say so. We guarantee **no silent pass**: a coverage line on every scan (files analysed, unresolved edges, scanner errors); errors follow `on_error`; several layers (own rules + Bandit + any SARIF). |
| **Guardrails on actions** | Never suppresses. Never commits, merges or deploys. The author cannot approve their own exception. Decisions expire and suspend on drift. The ledger is append-only and tamper-evident. Scans of uploaded patches are confined to a temp copy; the API only reads repos under `RIPPLE_REPOS`. Offline by default. |

## 4. Known limitations (stated plainly)
- **Accuracy is measured on Atlas, which we studied while writing the rules.** On four public repositories it had never seen, the first run was 24% true (20 of 84 findings); after general fixes 87% (26 of 30). A holdout repository scanned with the code frozen gave 0 findings and 3 misses. Details and limits: `docs/EXTERNAL_EVAL.md`.
- Code rules cover Python (FastAPI, Starlette, Flask, Django, OpenAPI-bound handlers). Dependency manifests are read for pip, Maven, Gradle and npm. JavaScript, TypeScript, Java, Go and C# have statement rules with routes, guards and callers one call deep. Code in other languages comes in through SARIF import only.
- Call resolution is static and conservative: dynamic dispatch and heavy metaprogramming become "unresolved" edges (reported in coverage), not guesses.
- Fix templates exist for nine classes. Command injection, SSRF, secrets, code injection and XSS get guidance, not a patch: a correct fix depends on intent (which hosts, which commands), so a person or an AI agent writes it and `fix --candidate` proves it.
- The advisory snapshot is offline and dated. In production it would be refreshed in the image build.
- No LLM layer (by decision 2.1).
