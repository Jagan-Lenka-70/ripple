# 01 · Problem deep dive: what they are *really* asking for

## 1. The real pain (in a bank's words)
1. Security scans (SAST/SCA/IaC) run **late** (post-merge, pre-release, or post-deploy). Developers get a big list of
   findings days after they wrote the code.
2. The findings **lack context**. A scanner says "SQL injection at line 88" but not whether line 88 is reachable from an
   HTTP route, whether the route is authenticated, whether the input is user-controlled, or whether the service is even
   internet-facing. Engineers spend **hours to days validating** each finding, and many turn out to be **false
   positives**.
3. AI-assisted coding raises PR volume and speed, so there are more findings and the triage queue grows.
4. The same false positive gets re-triaged again and again, because past engineering decisions are lost in tickets.
   The opposite risk also exists: a risk acceptance from last year silently covers a new case where its assumptions no
   longer hold.
5. Controls/audit: a regulated bank must prove **who decided what, when, why, on what evidence, and until when.**

So the product is **not a new scanner.** It is a **context and decision layer** around scanners that:
- tells developers, *at PR time*, **which findings this change caused or made worse**, with proof;
- reduces triage effort by **validating** findings against the repo context (reachability, auth, input source, exposure);
- **remembers** human decisions without ever letting memory silently suppress anything;
- **gates** promotion on real, change-related critical/high risk, without blocking the team on legacy debt.

> Pitch line: *"Scanners tell you **what** looks wrong. We tell you **whether it matters, whether you caused it, how to
> fix it, and what your team decided last time**, before the code merges."*

## 2. Prior art and the gap we exploit (useful for the Q&A "why not just use X?")
| Tool | What it does | Gap |
|---|---|---|
| Semgrep CE / Opengrep (LGPL-2.1) | Fast pattern + taint SAST | CE taint is **intraprocedural (single function)**. Cross-file taint is Pro-only, and Semgrep's own docs say **cross-file analysis does not run on diff-aware PR scans**. Diff-aware mode just filters results to changed lines |
| Bandit, ESLint-security, SpotBugs | Language-specific SAST | No repo context, many FPs |
| Snyk / Checkmarx / Veracode / Fortify | Enterprise SAST/SCA | Commercial. PR mode is mostly "new vs baseline" by fingerprint. No "exposed by change" reasoning. Suppressions are static and never expire with their assumptions |
| GitHub Copilot Autofix | LLM patches for CodeQL alerts | Fix suggestion only, no change-impact classification, no governed memory |
| Research (ZeroFalse 2025, LLM4FPM 2024/25, SAST-Genius 2025, "Sifting the Noise" 2026) | LLM adjudication of SAST alerts with precise context (slices, dataflow paths) | Shows that **precise context, not whole files**, is what cuts FPs. This backs our context planner. None of them is diff-centric or governed |

**Our wedge = "change-impact reasoning".** We answer: *did this diff introduce, modify, expose or resolve risk*,
including when the vulnerable line itself didn't change (a removed auth decorator, a new route calling an old unsafe
helper, `DEBUG=True`, a security group opened to 0.0.0.0/0, a dependency bumped into a vulnerable range). Diff-only
scanners **cannot** see any of these.

## 3. Requirement → feature → proof matrix (the master checklist)
Every row must have a working feature, a visible demo moment and an automated test. Use this as the definition of
done.

| Req | Requirement | Our feature | Demo moment | Test |
|---|---|---|---|---|
| 1,2 | Full-repo mode: code + deps + config + IaC | Full scan = indexer + multi-scanner (SAST, secrets, SCA, IaC, config) | Scenario A dashboard | `test_full_scan_finds_seeded` |
| 1,3 | Diff mode with context expansion | Context Planner (graph expansion with budget + rationale) | Context table with "why" on each item + attack path, "read 14/212 files" | `test_context_planner_selects_callers_auth_config` |
| 4 | Validate, classify, prioritise (sev, conf, exploitability, evidence) | Validators + contextual CVSS + evidence-based confidence + risk score | Finding detail: score breakdown | `test_cvss_from_context`, `test_confidence_*` |
| 5 | 7 statuses | Base/head scoped differential + fingerprinting + exposure deltas | Scenario B, one PR covering all 7 statuses | one test per status |
| 6 | Location, context, explanation, remediation + **verified fix** | Patch generator + Fix Verifier (rescan + tests + generated regression test the team commits) | "Verify fix" → 3 green checks, test fails before / passes after | `test_fix_verification_*` |
| 7 | AI/human code treated the same | Provenance recorded as metadata only, **never used in scoring** | Badge "AI-assisted (metadata only)" | `test_provenance_invariance` (same code + different label = identical result) |
| 8 | Minimise FPs | Validation pipeline + non-actionable status (kept visible with a reason) | Raw scanner 47 → 29 actionable, every drop explained | eval harness precision metric |
| 9 | Block critical/high | Policy-as-code gate (YAML) with CLI exit code | Gate BLOCKED → fix → PASSED | `test_policy_gate_*` |
| 10 | Decision memory, scope, validity, no auto-suppress, route expired/conflict/out-of-scope | Append-only decision ledger + deterministic matching + **assumption re-validation** + **decision drift** + review queue | Scenario C: applicable / conflicting / expired / out of scope / drift | `test_memory_never_suppresses`, `test_expired_routes_to_review`, `test_drift_suspends_decision` |
| 11 | Traceability + compliance reporting | Hash-chained audit log, finding lifecycle timeline, CWE→OWASP 2021/2025 (+ PCI DSS 4.0 6.2.4 / NIST SSDF column) in exports (SARIF/JSON/markdown) | Decision ledger + "verify ledger" + exported report | `test_audit_chain_tamper_detected` |
| 12 | Real-time dev feedback in their workflow | CLI + PR-comment markdown (attack-surface change + findings on their `caused_by` line) + SARIF (inline in VS Code) + pre-commit | PR comment on the line the developer wrote | `test_cli_exit_codes`, `test_pr_comment_anchors_on_cause` |
| E2E | submit → build scan → detect → feedback → fix → deploy | Real GitHub Actions workflow in our repo (+ `scripts/e2e.sh` locally) | A real PR goes red → fix commit → green → image built and tagged | `test_e2e_script` |
| ★ | Reachability | Entry-point → sink call-graph reachability + dependency symbol reachability | "Reachable from `POST /export` (unauthenticated)" | `test_reachability` |
| ★ | Multi-language | Python + Terraform + Dockerfile + compose + dependency manifests (the languages in Atlas) via tree-sitter/ast + packs + Semgrep | Findings across languages on Atlas | per-language tests |
| fit | Works with the bank's existing tools | SARIF import from any scanner; framework packs incl. `org.yaml`; policy modes observe/warn/block; coverage report | Import external SARIF; teach an in-house sanitiser in 3 lines | `test_sarif_import`, `test_org_pack_sanitizer`, `test_policy_modes` |
| 13–20 | Submission docs | eval harness, decision schema, docs, diagram | n/a | `test_eval_ground_truth` |

## 4. Precise definitions of the 7 statuses (write these into the docs. Judges will probe the edges)
Let **B** = base revision, **H** = head revision, **Δ** = changed lines (added + removed), **S** = the selected context
set (changed hunks + planner-selected context), **fp(f)** = line-independent fingerprint of a finding.

| Status | Rule (first match wins, top to bottom) | Example |
|---|---|---|
| **Resolved** | fp in B, not in H (or validator in H shows it is now mitigated) | PR adds `safe_join()` to `download()` |
| **Newly introduced** | fp in H, not in B, and its sink/evidence lines overlap added lines | new `subprocess.run(f"...{name}", shell=True)` |
| **Modified** | fp in B and H, and Δ touches the finding's lines or its evidence path, with the vuln still present | `md5` changed to `sha1`, still weak |
| **Exposed by the change** | fp in B and H (or latent), sink lines **not** in Δ, but **exploitability(H) > exploitability(B)** because of a Δ in a guard, caller, config, IaC or dependency (new caller from an entry point, auth removed, sanitiser removed, DEBUG on, port opened, dep bumped into a vulnerable range) | new unauthenticated `/export` route calls old `build_report_query()` with string-formatted SQL |
| **Pre-existing but relevant** | fp in B and H, unchanged exploitability, but the finding is **inside S** (same function/file as the change, or on the changed code's call path) | hard-coded key in the same module the PR edits |
| **Pre-existing and unrelated** | fp in baseline, outside S. Taken from the cached full-repo baseline, **not rescanned** | public S3 bucket in unrelated Terraform |
| **Likely non-actionable** | validators say: unreachable, test/fixture code, sanitised on every path, placeholder secret, dev-only config, or a vulnerable dep symbol never used. **Kept visible with the reason, never deleted** | `password="test-password"` in `tests/fixtures.py` |

Notes:
- "Non-actionable" is an **orthogonal validation verdict**. Store `change_status` and `actionability` as two fields, and
  show the combined label. This avoids contradictions such as an "introduced" finding that is also a test fixture.
- "Exposed" is our headline. It needs **base vs head exploitability**, which is why we compute exploitability from
  evidence instead of taking scanner severity as-is.

## 5. What a Wells Fargo senior engineer will check (and how we pass)
| Their question | Our answer |
|---|---|
| "Will this block my team on legacy debt?" | No. The gate blocks only on **change-related** (introduced/modified/exposed) critical/high findings with confidence ≥ medium and no valid approved exception. Pre-existing findings are reported, not blocking (configurable) |
| "Can someone silently suppress a finding?" | No. Memory never suppresses. Every reuse needs a named engineer's confirmation and creates a **new** linked record. Risk acceptance on High/Critical needs a second approver (four-eyes), an expiry date and **machine-checkable assumptions** |
| "Can I trust the severity?" | Contextual CVSS 3.1 vector derived from evidence (AV from IaC exposure, PR from auth controls…), with the vector string shown, plus a CWE baseline. Formula documented |
| "Is the AI making decisions?" | No. Deterministic analysis decides. The LLM (optional, off by default) only explains findings and drafts patches, which the deterministic verifier checks. It never changes a status, severity, confidence or decision. The system works fully offline |
| "Is it auditable?" | Append-only, hash-chained audit log. Every scan records the tool versions, rule versions and the context set used. Reports map to OWASP / PCI DSS 4.0 req 6.2.4 / NIST SSDF |
| "Does it fit our pipeline?" | CLI with exit codes, SARIF 2.1.0 **in and out** (keeps your existing scanners), GitHub Action, pre-commit hook, PR-comment markdown. The CLI drops into Jenkins/Azure DevOps |
| "Will it understand our in-house libraries?" | Framework packs: add an internal auth decorator or sanitiser to `org.yaml` in 3 lines; every verdict that used it cites the line |
| "Can we roll it out safely?" | `observe` → `warn` → `block`; `on_error` decides what a scanner failure does (never a silent pass); a coverage report says what wasn't analysed |
| "Can an old exception cover changed code?" | No. If a PR changes code a decision relied on, the decision is suspended and goes back to review (decision drift) |
| "Does it leak code?" | Runs on-prem/offline. The LLM provider is configurable (local Ollama). Secrets are redacted before any LLM call |
| "Is the tool itself secure?" | Non-root container, zip-slip-safe upload, test execution sandboxed (timeout, no network), LLM output treated as untrusted (prompt-injection aware) and never decisive. **We scan ourselves, and our own gate passes** |

## 6. Risks in interpretation (and how we hedge)
- **Their hidden repo may be in languages we don't index deeply.** Mitigation: Semgrep's generic multi-language rules
  still produce findings. Context expansion falls back to file-level/import-level heuristics plus a "grep for symbol
  name" call graph for unknown languages. Graceful degradation, never a crash.
- **"Diff" may come as a raw .patch without git history.** Support three inputs: (a) git repo + base..head, (b) repo
  zip + unified `.patch` (apply it in a temp copy to get H), (c) GitHub PR-style diff text. All three normalise to
  (B tree, H tree, Δ).
- **Detection scoring on seeded vulns:** breadth matters. Make sure the rules cover the OWASP Top 10 classes plus
  secrets, IaC and dependencies (rule list in 02).
