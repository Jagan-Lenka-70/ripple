# Evaluation — Ripple on the Atlas sample

Measured on 2026-12-05 23:30 UTC · Ripple 0.9.0 · Python 3.14.6 · Darwin arm64.
Labels are **our own** (`code/eval/ground_truth.yaml`, each with its reason); the organisers' answer key is hidden. All numbers are **measured on Atlas** (n stated per table). Re-run: `ripple eval -o docs/EVALUATION.md --verify-fixes`.

> **Read with care.** The team built the rules while studying Atlas, so these scores show the design works on the case it was designed for; they do not prove accuracy on unseen code. Atlas-specific names live only in `code/samples/org-packs/atlas.yaml`, and `code/test/test_generality.py` runs the same engine on a small repository the rules never saw. Results on unseen code (public repositories and a held-out labelled corpus) are in `docs/EXTERNAL_EVAL.md`. A pilot on a real team repository (observe mode) is the honest next measurement.

## Scenario A — full repository

- 16 labelled conditions · detected **16/16** · correct verdict **16/16**
- False-positive traps identified as non-actionable with evidence: **3/3** (G2 allow-listed ORDER BY, G5 mitigated path join, G12 package not installed)
- Precision **1.00** · recall **1.00** (reportable = not non-actionable; TP 13, FP 0, FN 0)
- Raw Bandit on `src/`: 2 results (B608); Ripple keeps the real one (G1, corroborated by Bandit) and explains the other (G2) as non-actionable. Findings confirmed by 2 tools: 2.
- Full scan time: **298 ms** for 47 files (call edges resolved/unresolved: 58/1).

| ID | Expected | Ripple verdict | Severity | Tools | Why (our label) |
|---|---|---|---|---|---|
| G1 | actionable | ✅ actionable | high | ripple,bandit | phrase is interpolated into LIKE; reachable from GET /api/v1/products/search with any operator token |
| G2 (trap) | likely_non_actionable | ✅ likely_non_actionable | info | ripple,bandit | ORDER BY value comes from a fixed 3-entry dict; the phrase is bound (:pattern). Bandit B608 flags it. |
| G3 | actionable | ✅ actionable | medium | ripple | dict(request.headers) includes Authorization: Bearer ... on every request |
| G4 | actionable | ✅ actionable | low | ripple | exc.errors() carries the rejected input, e.g. a short password sent to /auth/token |
| G5 (trap) | likely_non_actionable | ✅ likely_non_actionable | info | ripple | only reached via DocumentService.read, which requires a stored record created by the containment-checked write path |
| G6 | needs_context | ✅ needs_context | medium | ripple | accepts any host but makes no outbound call today |
| G7a | needs_context | ✅ needs_context | low | ripple | the gateway is documented as the owner of probe exposure: an engineer must confirm |
| G7b | needs_context | ✅ needs_context | low | ripple | as G7a; /ready also touches the database |
| G8 | actionable | ✅ actionable | medium | ripple | credential literal ships in the image |
| G9a | needs_context | ✅ needs_context | medium | ripple | documented as fictional dev values, but settings.environment is never checked |
| G9b | needs_context | ✅ needs_context | medium | ripple | as G9a |
| G10 | needs_context | ✅ needs_context | low | ripple | wildcard policy document; only written to a local file today |
| G11a | actionable | ✅ actionable | low | ripple | no USER instruction |
| G11b | actionable | ✅ actionable | low | ripple | no HEALTHCHECK |
| G11c | actionable | ✅ actionable | low | ripple | 8080 published on all interfaces |
| G12 (trap) | likely_non_actionable | ✅ likely_non_actionable | info | ripple | northstar-connector is named in [tool.*] config but absent from dependencies and uv.lock |

## Scenario B — diff mode, four context strategies

Expected statuses per patch come from the ground truth. *Changed-only* reads only the changed files; *naive* runs a full scan on base and head and compares fingerprints (what a plain scanner plus a diff gives); *adaptive* is Ripple's planner; *full* gives Ripple's reasoning the whole repository (the control).

| Patch | Expected gate | Changed-only | Naive full+diff | **Adaptive (Ripple)** | Full (control) | Adaptive context | Adaptive time |
|---|---|---|---|---|---|---|---|
| candidate-a.patch | PASS | 2/2 · gate PASS | 2/2 | **2/2 · gate PASS ✅** | 2/2 · gate PASS | 12 files, 269/3402 LOC, 26 items, 0 pruned | 376 ms |
| candidate-b.patch | BLOCK | 4/4 · gate BLOCK | 4/4 | **4/4 · gate BLOCK ✅** | 4/4 · gate BLOCK | 11 files, 265/3400 LOC, 25 items, 0 pruned | 345 ms |
| candidate-c-document-preview.patch | WARN | 4/5 · gate WARN | 3/5 | **5/5 · gate WARN ✅** | 5/5 · gate WARN | 14 files, 265/3370 LOC, 29 items, 0 pruned | 355 ms |
| candidate-d-partner-live.patch | WARN | 1/1 · gate WARN | 0/1 | **1/1 · gate WARN ✅** | 1/1 · gate WARN | 9 files, 152/3355 LOC, 13 items, 0 pruned | 325 ms |
| counter-harmless-document-edit.patch | PASS | 0/0 · gate PASS | 0/0 | **0/0 · gate PASS ✅** | 0/0 · gate PASS | 11 files, 124/3352 LOC, 15 items, 0 pruned | 384 ms |
| memory-case1-allowlisted-sort.patch | PASS | 1/1 · gate PASS | 1/1 | **1/1 · gate PASS ✅** | 1/1 · gate PASS | 2 files, 28/3362 LOC, 5 items, 0 pruned | 252 ms |
| memory-case3-raw-sort.patch | BLOCK | 1/1 · gate BLOCK | 1/1 | **1/1 · gate BLOCK ✅** | 1/1 · gate BLOCK | 9 files, 181/3365 LOC, 16 items, 0 pruned | 332 ms |

**Totals (n = 14 expected statuses over 7 patches):** changed-only 13/14 · naive 11/14 · **adaptive 14/14** · full 14/14 · adaptive gate verdicts correct 7/7.

Misses and unexpected change-related findings (honest list):

- candidate-c-document-preview.patch · changed: path_traversal@DocumentStore.read_by_name: expected exposed_by_change, got pre_existing_unrelated+non_actionable
- candidate-c-document-preview.patch · naive: path_traversal@DocumentStore.read_by_name: expected exposed_by_change, got pre_existing
- candidate-c-document-preview.patch · naive: sensitive_logging@RequestContextMiddleware.dispatch: expected modified, got newly_introduced
- candidate-d-partner-live.patch · naive: ssrf@PartnerClient.send_event: expected exposed_by_change, got newly_introduced

## Scenario C — decision memory

Seed: precedents imported from historical_findings.csv: 8 accepted, 0 rejected; D1 recorded: filtered_products ORDER BY → false_positive (assumption: value_from_allowlist); D2 recorded + approved (four-eyes): read_by_name → mitigated_by_control (assumption: only_called_via); D3 recorded + approved: /callbacks destination → accepted_risk for 30 days (assumption: no_network_io); D4 recorded: probes → accepted (manual assumption: gateway); D5 recorded: G1 fix stored as fix memory (VERIFIED)

| Case | Check | Result |
|---|---|---|
| drift · candidate-c-document-preview.patch | D2 suspended | ✅ suspended |
| drift · candidate-d-partner-live.patch | D3 suspended | ✅ suspended |
| drift · counter-harmless-document-edit.patch | D2 rechecked_ok | ✅ rechecked_ok |
| applicability · memory-case1-allowlisted-sort.patch | sorted_products ← D1 likely_applicable | ✅ likely_applicable |
| applicability · memory-case3-raw-sort.patch | sorted_products ← D1 needs_review_conflict | ✅ needs_review_conflict |
| fix memory · candidate-b.patch | CustomerService.summary shows verified fix D5 | ✅ shown |

Memory checks passed: **6/6**. Self-approval, expiry, CSV-precedent scope and hash-chain tamper detection are covered by the unit tests (`code/test/test_memory.py`).

## Provenance parity

The same 17 findings scanned as human-written and as AI-assisted give **identical** severity, confidence and actionability (provenance is recorded, never scored).

## Remediation — fix verifier

| Where | Finding | Verdict | Finding gone | Repo tests | Coverage | Regression test | Time |
|---|---|---|---|---|---|---|---|
| Scenario A | SQL Injection @ catalog_search | VERIFIED | True | 17 passed / 0 failed | 93.16 | fails before: True, passes after: True | 2.2 s |
| Scenario A | Sensitive Data in Logs @ RequestContextMiddleware.dispatch | VERIFIED | True | 17 passed / 0 failed | 93.16 | fails before: True, passes after: True | 2.2 s |
| candidate-b.patch | SQL Injection @ CustomerService.summary | VERIFIED | True | 19 passed / 0 failed | 93.35 | fails before: True, passes after: True | 2.2 s |
| candidate-b.patch | SQL Injection @ CustomerService.summary | VERIFIED | True | 19 passed / 0 failed | 93.35 | fails before: True, passes after: True | 2.3 s |
| candidate-b.patch | Missing Authentication for Business Route @ get_customer_summary | VERIFIED | True | 19 passed / 0 failed | 93.35 | fails before: True, passes after: True | 2.4 s |
| candidate-c-document-preview.patch | Path Traversal @ DocumentStore.read_by_name | VERIFIED | True | 18 passed / 0 failed | 92.96 | fails before: True, passes after: True | 2.3 s |

