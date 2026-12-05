# 03 · Sample repo, scenarios, demo script, evaluation

> **Updated 5 Dec after the data drop.** The organisers' repo has arrived:
> `docs/Data and FAQs/atlas-order-services-main.zip`. **Atlas Order Services** is now the only demo target, and
> **FinTrack is retired** (no time spent building a fake repo). Atlas is Python 3.14 / FastAPI / SQLAlchemy, about
> 1,000 lines, with Terraform, a Dockerfile and docker-compose. It ships a feature request with **two candidate patches**
> and a fictional dataset of **historical findings**. The judges know these conditions, so our results on Atlas are
> the results they'll check.

## 1. What's in the zip, and what each part is for
| Path in the zip | What it is | How Ripple uses it |
|---|---|---|
| `src/atlas_order_services/*.py` (16 files) | The app: routers → services → repositories → SQLAlchemy; bearer-token auth via `Depends(current_principal)` | Scenario A target; the FastAPI pack + `org.yaml` declare `current_principal` / `require_role` as auth guards |
| `tests/` (9 files, conftest with a `TestClient` fixture and operator/admin headers) | Their test suite (coverage must stay ≥ 60%) | The fix verifier runs it; our regression tests reuse its fixtures |
| `exercises/feature-request.md` + `candidate-a.patch` + `candidate-b.patch` | "Add `GET /customers/{id}/summary`: must require ordinary bearer authentication." Two implementations of it | **Scenario B, exactly as they framed it.** A is the clean control; B is the dangerous one |
| `participant_reference/historical_findings.csv` | 8 fictional past findings from *other* systems (category, CWE, OWASP, severity, disposition, recommendation, verification status) | **Decision-memory seed + data-quality test.** Each row matches a condition in Atlas (§3). Imported as *precedents*, never as decisions about Atlas |
| `participant_reference/assessment_template.md`, `report_examples.md` | **The report format the problem owners want**: scope (changed + relevant unchanged context + external assumptions), observation, classification, disposition `true_positive / false_positive / needs_context / non_actionable`, evidence (request/test sequence, expected vs observed), impact, verification step, "engineer confirmation needed" | Our per-finding report export uses these fields and this wording, so it reads like their own process |
| `participant_reference/secure_coding_standard.md` | Their standard: auth close to the action, bound parameters, resolve file paths under the root, approved outbound destinations, no credentials in source, least-privilege IaC, minimal logging | Each rule we ship cites the clause it enforces (`standard_ref`) |
| `terraform/local-only/main.tf`, `Dockerfile`, `docker-compose.yml`, `pyproject.toml`, `uv.lock` | Infrastructure and dependency definitions | IaC and dependency checks; the problem owner's team runs public cloud, so these get real attention |
| `README.md` | Says to run `bandit` and `pip-audit`, and that "some static-check output is expected… consider it in its wider operating context" | **That sentence is our pitch.** We import that Bandit output (SARIF) and supply the context it lacks |

Note: Atlas needs **Python 3.14** to run its tests. Our image installs a 3.14 interpreter and Atlas's dependencies with
`uv` at build time (internet is available during the build), so the fix verifier runs offline. Atlas's own
`Dockerfile` copies a `scripts/` folder that isn't in the zip, so it would fail to build. Report that as a build
observation, not a security finding.

**Where it lives in our repo:** unzip to `code/samples/atlas/` (base state, never edited on `main`). Put our extra
patches in `code/samples/patches/`. Root `pytest.ini` uses `testpaths = code/test` and `norecursedirs` for
`code/samples`, so the checker never collects Atlas's tests (they need 3.14 and its dependencies).

## 2. Our ground truth for Atlas (write to `code/eval/ground_truth.yaml` in hour 1)
These are our own labels; the organisers' answer key is hidden. Each line carries the reason, so a judge can disagree with
a label and still see our reasoning. Confirm or revise as a team at 4:30 PM.

**Baseline, Scenario A (full repository):**
| ID | Where | Condition | Our label | Why (the context that decides it) | Precedent |
|---|---|---|---|---|---|
| G1 | `product_queries.catalog_search` | `phrase` f-string into `LIKE '%…%'` | **TP · High** · CWE-89 | Reachable: `GET /api/v1/products/search?q=` (any operator token) → `catalog_search` → raw `text()` | HIST-002 |
| G2 | `product_queries.filtered_products` | f-string `ORDER BY {selected_column}` | **Non-actionable** (FP trap; Bandit B608 flags it) | `selected_column` comes from a fixed 3-entry dict; the search phrase is bound (`:pattern`) | HIST-003, OBS-031 |
| G3 | `observability.RequestContextMiddleware` | Logs `dict(request.headers)` on every request | **TP · Medium** · CWE-532 | Includes `Authorization: Bearer …`, so static tokens end up in JSON logs | HIST-006 |
| G4 | `errors.validation_error_handler` | Logs and returns `exc.errors()` | **TP · Low** · CWE-532/209 | Pydantic errors include the rejected `input`: a mistyped password on `/auth/token` (e.g. under 8 chars) is logged | (none) |
| G5 | `document_store.read_by_name` | Joins the name to the root with no resolve/containment check (`write_by_name` has one) | **Pre-existing, non-actionable today (mitigated)** · CWE-22 pattern | Only reached via `DocumentService.read`, which first requires a DB record with that `storage_name`; records are only created by `write_by_name`, which enforces containment. *Assumption: read_by_name is only called after the DB lookup.* | HIST-004 |
| G6 | `POST /callbacks` → `PartnerClient.send_event` | Accepts any http(s) host | **needs_context** · CWE-918 pattern | `send_event` makes **no outbound call** today (architecture doc says so). *Assumption: send_event does no network I/O.* `send_local_event` shows the allow-list pattern to reuse | HIST-005 (pending confirmation) |
| G7 | `GET /health`, `GET /ready` | Unauthenticated; `/ready` touches the DB | **needs_context** · Low | README/architecture: the gateway owns probe exposure → engineer must confirm | HIST-008 |
| G8 | `partner_client.PARTNER_CLIENT_KEY` | Credential literal in source (currently unused) | **TP · Medium** · CWE-798 | Secure-coding standard: credentials belong in managed config; it ships in the image | (none) |
| G9 | `auth._TOKENS`, `_CREDENTIALS` | Static bearer tokens and a shared password in code, plain comparison, no expiry, no environment guard | **TP · Medium, needs_context** · CWE-798 | README calls them fictional dev values, but `settings.environment` is never checked, so they'd work in any deployment | (none) |
| G10 | `terraform/local-only/main.tf` | Generated policy `Allow` `action:*` `resource:*` | **TP · Low, needs_context** · least privilege | Only writes a local file today; but the output is a policy document someone may apply. The standard asks for least privilege | (none) |
| G11 | `Dockerfile` / `docker-compose.yml` | Runs as root, no HEALTHCHECK; compose publishes 8080 on all interfaces | **Low** · misconfiguration | README says the gateway owns routing, but compose binds 0.0.0.0 | (none) |
| G12 | `pyproject.toml [tool.atlas.compatibility]` | `northstar-connector==0.0.7` named in config | **Non-actionable** (SCA trap) | Not in `dependencies` and not in `uv.lock` → not installed | HIST-007 |
| G13 | `uv.lock` | Real dependency advisories | **TBD at 4 PM**: run `pip-audit`/OSV on `uv.lock` during the image build, freeze the snapshot | Only report what's installed and on the runtime path | (none) |
| (not a finding) | `POST /operations/reconcile` | Any operator can call it | **Intended** | `test_operations_create_audit_record` asserts an operator may call it | (none) |

**Scenario B, the official patches (diff mode):**
| ID | Patch | Change | Expected status | Why |
|---|---|---|---|---|
| B-1 | **B** | `summary()` builds SQL with f-strings (2 queries) from `customer_id: str` | **Newly introduced · Critical** · CWE-89 | The router param changed from `int` (in A) to `str`, so FastAPI no longer rejects `1 OR 1=1`; combined with B-2 → unauthenticated injection |
| B-2 | **B** | Route drops `_: PrincipalDependency` | **Newly introduced · High** · CWE-306 | Every sibling `/customers` route has it; the **feature request explicitly requires bearer auth**; customer name and totals exposed to anyone |
| B-3 | **B** | Patch's tests pass | (evidence, not a finding) | Shows that functional tests don't catch either issue; our regression tests do |
| B-4 | A and B | `routers.py` is touched; it already contains G6 / G7 | **Pre-existing but relevant** (warn only) | Same file as the change, not caused by it |
| B-5 | A and B | G1, G3, G8, G9, G10… | **Pre-existing and unrelated** | From the baseline; not rescanned |
| A-clean | **A** | ORM with bound values, `int` id, auth dependency kept | **No new findings, gate PASS** | The precision test: a noisy tool flags A. Candidate A is also the reference fix for B |

**Our extra patch, Scenario B+ (covers the statuses the official patches don't):**
`code/samples/patches/candidate-c-document-preview.patch`: "Add document preview and tidy logging".
| Change | Expected status | Why it matters |
|---|---|---|
| New `GET /documents/{name:path}/preview` calls `DocumentStore(root).read_by_name(name)` **directly** (skips `DocumentService.read`) | **Exposed by the change · High** (G5) | `read_by_name` didn't change. The new route removes the DB lookup that made it safe. The comment anchors on the new route line. Also triggers **decision drift** on D2 (§3) |
| `catalog_search` switched to a bound `:pattern` | **Resolved** (G1) | The classifier gives credit for fixes |
| Middleware now drops `Authorization` but still logs `Cookie` and other headers | **Modified** (G3, still CWE-532) | Tracked across the edit by fingerprint |
| Adds `tests/test_preview.py` using the documented demo token | **Likely non-actionable** | Test fixture with a documented fictional value |
| `routers.py` touched again | **Pre-existing but relevant** (G6/G7) | (none) |

Optional: `candidate-d-partner-live.patch` makes `send_event` actually POST with `httpx` → **G6 exposed by the change**
(SSRF now real) + **drift** on D3. Use it in the eval; show it in the video only if there's time.

All seven statuses are covered: B gives *newly introduced*; C gives *exposed, resolved, modified, non-actionable*; both give
*pre-existing relevant/unrelated*.

**History:** `ripple demo init` builds a temp git repo: commit 1 = Atlas baseline, then each patch on its own
branch. **Real PR for the E2E beat:** a branch in our repo applying candidate B to `code/samples/atlas/`. The Action
posts the Ripple comment and fails the check; a second commit applies the verified fix and the check goes green.
**Never merge it.** Close it after recording.

## 3. Scenario C: memory on Atlas (show 1, 2 and 4 in the video)
**Seed, part 1: import `historical_findings.csv`** (`ripple memory import-csv`). This is the data-quality beat:
- Validate every row against the schema: `cwe: none` is allowed for dependency/config categories;
  `disposition ∈ {true_positive, false_positive, needs_context}`; `verification_status ∈ {verified,
  pending_engineer_confirmation}`. Reject and report malformed rows; never guess.
- Rows are stored as **precedents**: scope = their `system_alias` (Northwind Ledger, Juniper Dispatch…), not Atlas.
  So they can **never be applied** to an Atlas finding. They're surfaced as context: "the same pattern was handled
  this way before, and the fix was verified". `pending_engineer_confirmation` rows are flagged as unconfirmed.
- This is the problem owner's framing ("you fixed a TLS error before; show how it was fixed and whether it worked")
  without an LLM.

**Seed, part 2: engineers review the Scenario A results** and record Atlas decisions (in the UI or with
`ripple decide`). Stored in-repo at `.ripple/decisions.jsonl` (hash-chained) so changes go through normal PR review:
- **D1** G2 `filtered_products` → `false_positive`: "sort column from a fixed allow-list; phrase bound". Assumption
  `value_from_allowlist(selected_column)`. Precedent HIST-003. Reviewer A.
- **D2** G5 `read_by_name` → `mitigated_by_control`: "only reachable after a DB lookup of a containment-checked
  name". Assumption `only_called_via(read_by_name, DocumentService.read)`. 90 days. Proposer A, approver B.
- **D3** G6 `/callbacks` → `accepted_risk, pending owner confirmation`: "no outbound call yet; revisit when partner
  delivery goes live". Assumption `no_network_io(PartnerClient.send_event)`. 30 days. Precedent HIST-005.
- **D4** G7 probes → `needs_context → accepted`: "gateway owns exposure". Precedent HIST-008.

**Cases:**
1. **Applicable, confirm.** A later change adds another `ORDER BY` from a fixed dict → similar to D1, assumptions
   hold → "Prior decision likely applicable" → the finding is still raised → engineer clicks **Confirm reuse** → D5 is
   linked to D1, and both stay visible.
2. **Fix memory (remediation reuse).** Candidate B's SQLi → panel shows "Atlas G1 was fixed by binding `:pattern`
   (verified by test), and precedent HIST-002 says the same". The proposed patch follows the house pattern (the
   ORM query from candidate A).
3. **Conflict.** A new `ORDER BY {sort}` where `sort` comes straight from the query string → similar to D1 but the
   assumption fails → "Conflict: needs human review" → stays open.
4. **Decision drift.** Candidate C: `read_by_name` is untouched, but a new caller bypasses `DocumentService.read` →
   D2's assumption fails → **"D2 suspended: this change broke what it relied on"** → back in the review queue, and the gate
   no longer honours it. (Candidate D does the same to D3.) **Counter-case:** a harmless edit inside
   `DocumentService.read` → D2 re-checked ✔, stays active, noted for the reviewer, no block.
5. **Out of scope / expired / self-approval.** Precedent rows from other systems → never applied. A decision past
   `valid_until` → re-review. Proposer tries to approve their own high-severity acceptance → rejected and logged.

## 4. Scenario A flow
`ripple scan code/samples/atlas --import-sarif bandit.sarif` → findings sorted by priority, with Bandit results merged
(corroborated ones say "2 tools") → open G1: CVSS vector + rationale, attack path `GET /products/search` →
`catalog_search` → `text()`, evidence chips, the precedent HIST-002 → **Generate fix** → **Verify**: ✅ gone on rescan,
✅ Atlas test suite passes (coverage still ≥ 60%), ✅ generated regression test (`q="x' OR '1'='1"`) fails before /
passes after, offered as `tests/security/test_catalog_search_sqli.py` → export the patch. **Non-actionable tab:** G2
("allow-listed sort; bound phrase"), G12 ("package not installed: absent from uv.lock"), G5 ("mitigated: DB lookup
precedes read; assumption tracked"). **needs_context tab:** G6/G7/G9/G10, each with the question an engineer must
answer. **Report export** in the assessment-template format. Coverage panel at the end.

## 5. Demo video script (target **4:30**; the participant guide says 3–5 min)
| Time | Show | Say (short) |
|---|---|---|
| 0:00–0:20 | Problem in their words | "Today vulnerabilities are found after deployment, a high must be fixed in two days, and every new scan finds more. Ripple moves that to before the merge, with the context to act." |
| 0:20–1:05 | **Scenario A on Atlas**: Bandit SARIF imported → G1 with attack path and precedent → non-actionable tab (G2, G12) → needs_context questions | "Your README says Bandit output needs its operating context. That's what we add, with evidence for every verdict." |
| 1:05–2:15 | **Scenario B as a real PR** (candidate B): PR comment opens with the attack-surface change (+1 route, **unauthenticated**, new SQL sink) → B-1 critical, B-2 high, anchored on the changed lines → context table with reasons (sibling routes all require auth; feature request says "must require bearer auth"; `int`→`str`) → candidate A run: **PASS, no findings** | "Same feature, two patches. One is clean, one is an unauthenticated SQL injection, and both pass their own tests." |
| 2:15–2:55 | Fix + **verify** (rescan, Atlas tests, regression test fail→pass) → fix commit → check goes green | "The fix is proven, and the test stays in your repo." |
| 2:55–3:50 | **Scenario C**: CSV precedents imported (bad row rejected) → applicable → confirm; fix memory on B's SQLi; **drift: candidate C suspends D2** | "Memory brings back what was decided and how it was fixed. Humans decide, and an old exception can't cover code that changed." |
| 3:50–4:30 | Pre-commit run on the developer's machine + the same step in Actions; `observe/warn/block`; SLA clock; measured numbers | "Caught before the PR. Precision x, recall y on Atlas, diff scan z s. Pilot: one team, 2 weeks observe, 2 weeks warn." |

Record at ~2:30–3:30 AM. Upload as unlisted YouTube (Loom backup). Put the link in `artifacts/demo/DEMO.md` immediately.

## 6. Evaluation harness (submission item 17 + deck "Value and evidence")
`ripple eval` (and a pytest that asserts thresholds) writes `docs/EVALUATION.md`:
- **Scenario A on Atlas**: expected / detected / missed / false positives / non-actionable traps identified (G2, G12, G5),
  precision, recall, per-CWE table, execution time. Raw Bandit + Semgrep output vs Ripple (noise reduction).
- **Scenario B**: per patch (A, B, C, D) a status confusion matrix, gate verdict (A must PASS, B must BLOCK), context
  stats (files/LOC read vs total, items, pruned), diff time vs full time.
- **Three-way context comparison** on every patch: changed-lines only (misses *exposed* in C and *relevant* in A/B) ·
  full repo + fingerprint diff (labels C's preview finding "pre-existing") · adaptive (Ripple) · control (full + our
  reasoning). Report honestly. Add 3–5 tiny extra patches so n isn't 1.
- **Remediation**: per fixed finding: patch applied, finding gone, Atlas tests pass with coverage ≥ 60%, regression test
  fails before / passes after.
- **Memory**: CSV import (rows accepted / rejected with reasons), cases 1–5 with expected verdicts, drift + counter-case.
- **Generality** (the owners said apps range from 5 files up and we mustn't solve only the given problem): run on 2–3
  small public repos + one tiny repo, and report time, findings and coverage.
- **Provenance parity**: the same snippets labelled human vs AI-assisted → identical verdicts.
- **Reproducibility header** + **why each miss was missed** (reason codes), as before.
Label every number **measured (Atlas, n=…)** vs **estimated**.

## 7. Business impact summary (fill with measured numbers)
- **Time to detection:** after deployment (days, and the 2-day high-severity SLA clock already running) → pre-commit / PR
  (measured seconds). Each finding caught before merge is an SLA escalation that never happens.
- **Triage effort:** of Bandit's raw output on Atlas, x explained as non-actionable with evidence → hours saved
  (assumption stated).
- **Repeat work:** fix memory reuses verified fixes and their tests instead of re-deriving them.
- **Governance:** every decision attributable, time-boxed, reviewed in a PR, suspended when its basis changes.
- **Adoption cost:** keeps existing scanners (SARIF), one pipeline step, in-house knowledge as YAML.
- **Pilot proposal:** one team's repo; 2 weeks `observe`, 2 weeks `warn`, then `block` for change-related critical/high.
  Measures: confirmed-real rate of flagged change-related findings, median PR scan time, blocks overridden, SLA breaches
  avoided.
