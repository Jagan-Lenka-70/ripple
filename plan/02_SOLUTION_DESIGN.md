# 02 · Solution design: the winning idea

> **5 Dec update.** The target repo is the organisers' **Atlas Order Services** (Python/FastAPI + Terraform/Docker; 03 §1).
> These changes come from the problem-owner session (05 §0):
> - fix memory and CSV precedents (3.9);
> - decisions stored in the repo (3.9);
> - their assessment-template report format and the `needs_context` outcome (3.12);
> - SLA due dates (3.10);
> - optional model review of the context pack, A7 (3.13);
> - an explicit guardrails / fail-closed section (3.14).
>
> Express, Spring and the OpenAPI mismatch are cut.

## 0. Name and promise
Working name: **Ripple** (alternatives: *BlastRadius*, *DeltaGuard*). Pick one at 2 PM and don't revisit it.
> **"See the security ripple of every change, before it merges."**
> One-sentence promise (deck slide 1): *Developers learn within seconds which vulnerabilities their change introduced,
> modified or exposed, with proof, a verified fix and their team's prior decision, so only real risk blocks a release.*

## 1. Design principles (put these in the README and the deck. Judges at a bank will love them)
1. **Deterministic core, AI on top.** Scanners + program analysis produce findings and evidence. The LLM is optional:
   it explains findings and drafts patches (checked by the verifier). **It never changes a status, severity, confidence
   or decision.**
   The system works fully offline (a constraint in the problem statement).
2. **Evidence or it didn't happen.** Every severity, confidence point, status and context item carries a recorded
   reason that can be shown in the UI.
3. **Change-impact first.** Classify every finding relative to the change, including risk **exposed** by unchanged code.
4. **Humans govern, memory informs.** Prior decisions are surfaced, compared and re-validated, never applied silently.
5. **Don't block velocity on legacy debt.** The gate blocks change-related critical/high risk only (configurable).
6. **Provenance-blind.** AI-generated and human-written code get identical analysis (a test proves it).
7. **Bounded context.** Diff mode reads the minimum context needed to answer the security question, and shows how much.
8. **Add, don't replace.** Ripple reads SARIF from the scanners a bank already runs and writes SARIF back. Framework
   and in-house knowledge (routes, auth guards, sinks, sanitisers) is YAML a security team can extend. Rollout goes
   observe → warn → block.
9. **Honest about blind spots.** Every scan reports what it analysed, how deeply, and what it skipped.
10. **Every feature earns its place.** It ships only with a named user, a test, and a demo beat or doc line (05 §1).

## 2. Architecture

```
                ┌──────────────── Inputs ────────────────┐
  Repo (path / zip / git URL)   Diff (base..head | .patch | PR diff)   Decisions import (CSV/JSON)
  External scanner results (SARIF 2.1.0, any tool)   Framework packs (packs/*.yaml + org.yaml)
                └───────────────┬────────────────────────┘
                                ▼
 ┌──────────────────────── Ingest & Normalise ────────────────────────┐
 │ zip-slip-safe extract · git worktrees for B and H · unified-diff    │
 │ parser → Δ (file, hunk, added/removed lines) · rename detection     │
 └──────────────────────────────┬─────────────────────────────────────┘
                                ▼
 ┌──────────────── Repo Knowledge Graph (per commit, cached in SQLite) ─┐
 │ tree-sitter parse (py, js/ts, java) → symbols, defs, calls, imports │
 │ entry points (FastAPI/Flask routes, CLI main)                        │
 │ auth controls (decorators, middleware, Depends(), @PreAuthorize)    │
 │ config keys (settings/env/yaml) · deps (manifests+lockfiles)        │
 │ IaC (Terraform/K8s/Dockerfile/compose) → exposure facts             │
 │ tests ↔ functions map · sibling-route consistency                   │
 └───────┬────────────────────────────────────────┬────────────────────┘
         │ FULL MODE: whole graph                 │ DIFF MODE: Context Planner
         │                                        │ seeds = Δ hunks → typed expansion
         │                                        │ (enclosing fn, callers→entry,
         │                                        │ callees→sinks, authz, config, deps,
         │                                        │ tests, API contract, IaC) under a
         │                                        │ budget, each item with a rationale
         ▼                                        ▼  scope S (on both B and H)
 ┌────────────────────────── Multi-scanner layer ─────────────────────┐
 │ Semgrep CE (vendored local rules, --metrics=off) · Bandit           │
 │ Secrets (regex+entropy) · IaC rules (Checkov or built-in)          │
 │ SCA (manifest parse + offline advisory snapshot, OSV API if online) │
 │ Built-in AST rules (fallback if a scanner is unavailable)           │
 │ SARIF import: results from any external scanner (Checkmarx, CodeQL…)│
 └──────────────────────────────┬─────────────────────────────────────┘
                                ▼
 ┌────────────── Correlate → Validate → Score ──────────────┐
 │ normalise to Finding · dedupe/corroborate across tools   │
 │ validators: reachability · taint source · sanitiser/guard │
 │ auth · exposure (IaC) · test/dead code · placeholder      │
 │ contextual CVSS 3.1 · evidence-based confidence · risk    │
 │ coverage report (what was analysed, how deep, skipped)    │
 └───────────────┬──────────────────────────────────────────┘
                 ▼  (diff mode)
 ┌──────── Change-Impact Classifier ────────┐     ┌──── Decision Memory ────┐
 │ fingerprints B vs H · exploitability Δ   │◄───►│ append-only ledger      │
 │ → 7 statuses + rationale + caused_by     │     │ similarity + assumption │
 │ + attack-surface change summary          │     │ re-validation + drift   │
 └───────────────┬──────────────────────────┘     │ check → review queue    │
                 ▼                                 └─────────────────────────┘
 ┌──────── Remediation & Fix Verification ───────┐   ┌──── Policy Gate ─────┐
 │ template patches (+LLM drafts) → apply in     │──►│ policy.yaml → PASS / │
 │ sandbox → rescan scope · run mapped tests ·   │   │ WARN / BLOCK; modes  │
 │ generated regression test → verdict           │   │ observe|warn|block   │
 └───────────────────────────────────────────────┘   └──────────┬───────────┘
                                                                 ▼
 ┌─────────────── Feedback & Reporting ───────────────────────────────┐
 │ CLI (exit codes) · PR-comment markdown · SARIF 2.1.0 · pre-commit · │
 │ real GitHub Actions workflow · Web UI (React) for triage/memory ·   │
 │ hash-chained audit log · CWE→OWASP (+PCI DSS/NIST column) in exports│
 └────────────────────────────────────────────────────────────────────┘
```

**How the two modes differ (this must be on the diagram):**
| | Full-repo | Diff |
|---|---|---|
| Scope | All files, deps, config, IaC | Δ + planner-selected context S (typically 3–10% of the repo) |
| Revisions | H only | B and H, both scoped to S. Unrelated pre-existing findings come from the cached baseline |
| Output | Prioritised findings (baseline) | Findings with 7 change-statuses, root cause, attack-surface change, context table + rationale |
| Used for | Nightly/main baseline, onboarding a repo | Pre-commit, PR, build gate |
| Escalation | — | Auto-escalates to a wider scope, **with a stated reason**, when Δ touches global surfaces (manifests, shared auth middleware, base Dockerfile, global config) |

## 3. Components in detail

### 3.1 Ingest
- Inputs: local path, zip upload (**zip-slip safe**, size limits), git URL (optional), plus a diff as
  `base..head`, a `.patch` file, or pasted PR diff text.
- For a `.patch` with no history, copy the tree to a temp dir as B, apply the patch (`git apply` / `unidiff` lib) to
  get H.
- Δ model: `{file, old_path, change_type (A/M/D/R), hunks:[{old_start, old_len, new_start, new_len, added:[lines], removed:[lines]}]}`.

- **SARIF import** (`--import-sarif FILE`, repeatable): results from any external scanner become normal Findings
  (`origin: imported_sarif`, `tools: [driver name]`) and go through the same correlation, validation, classification,
  memory and gate. Rule → CWE from SARIF `taxa`/`properties.tags` when present, else "unmapped" (shown, not hidden).
  This is what lets a bank keep Checkmarx/Fortify/CodeQL and add Ripple on top.

### 3.2 Repo Knowledge Graph (indexer)
**Framework packs.** Everything framework-specific below (entry-point patterns, auth guards, sources, sinks by CWE,
sanitisers) is declared in `code/src/ripple/packs/*.yaml`, not hard-coded. We ship `fastapi` and `flask`, plus IaC
packs (`terraform`, `dockerfile`, `compose`), and an `org.yaml` for in-house entries. For Atlas:
```yaml
# packs/org.yaml: an AppSec team teaches Ripple its own libraries
auth_guards:   [{dependency: atlas_order_services.auth.current_principal},
                {dependency_factory: atlas_order_services.auth.require_role}]
sanitizers:    [{function: DocumentStore.write_by_name, cwe: [CWE-22], note: "resolve + relative_to root"}]
destination_policies: [{function: PartnerClient.send_local_event, cwe: [CWE-918]}]
```
Every verdict that relied on a pack entry cites it as evidence (`packs/org.yaml:3`). Packs are versioned with the
repo, so a change to them shows up in review like any other code.

- **tree-sitter** via `tree-sitter-language-pack` (MIT) for Python, JavaScript/TypeScript, Java. Fallback: Python's
  `ast` module for Python, so we have a pure-stdlib path if tree-sitter wheels misbehave.
- Extract: functions/methods (name, span, params), calls (callee name and resolved target when possible: same file →
  imports → unique-name match across the repo, best effort, with a recorded resolution confidence), imports, classes,
  decorators.
- **Entry points** (pattern-based): Flask `@app.route`/`@bp.get`, FastAPI `@app.get/post` + `APIRouter`, Django
  `urls.py` `path()`, `if __name__ == "__main__"`,
  CLI (click/argparse), message consumers.
- **Auth controls**: `@login_required`, `@jwt_required`, `@roles_required`, FastAPI `Depends(current_principal)` /
  `Depends(require_role(...))` (Atlas), plus any decorator/middleware whose name matches `auth|login|permission|role|token`.
- **Sources**: `request.args/form/json/GET/POST/cookies/headers`, `req.query/body/params`, `@RequestParam`, `input()`,
  `sys.argv`, file reads, env vars (lower trust).
- **Sinks** by CWE: SQL (`execute`, raw ORM, string-built queries), OS command (`os.system`, `subprocess(shell=True)`,
  `child_process.exec`), eval/exec, file paths (`open`, `send_file`, `fs.readFile`), HTTP clients (SSRF), deserialisation
  (`pickle`, `yaml.load`, `ObjectInputStream`), templates (XSS: `Markup`, `|safe`, `innerHTML`,
  `dangerouslySetInnerHTML`), crypto APIs, redirects, logging of sensitive fields.
- **Config facts**: DEBUG, SECRET_KEY, CORS origins, CSRF, cookie flags, TLS verify, JWT algorithms, from
  `settings.py`, `.env*`, `config/*.yaml|json`, `application.properties`.
- **IaC facts**: Terraform (`aws_security_group` ingress `0.0.0.0/0`, public S3 ACL/policy, `aws_lb` internet-facing,
  unencrypted storage, IAM `*`), K8s (`Service type: LoadBalancer`, `Ingress`, `privileged`, `runAsRoot`,
  `hostNetwork`), Dockerfile (root user, `latest` tag, `ADD` from URL, secrets in `ENV`), docker-compose ports.
  → **Exposure model**: service X is `internet-facing | internal | unknown`, used by the CVSS AV metric.
- **Tests map**: test files → functions/routes they reference (import + call/name match), used for fix verification.
- **Sibling consistency** (replaces the cut OpenAPI check; Atlas has no spec): for a changed route, compare its auth
  dependencies, parameter types and data-access style with the other routes under the same prefix. "All 4 other
  `/customers` routes require `current_principal`; this one doesn't" is the evidence for candidate B-2.
- **Requirement docs as context** (cheap, no NLP): if the repo has a feature request or ADR that names the changed
  route, include it as a context item with reason "stated requirement". The judge sees "must require ordinary bearer
  authentication" next to B-2.
- Store in SQLite tables `files, symbols, calls, routes, auth_guards, config_facts, iac_facts, deps, test_links`,
  keyed by `(repo_id, commit_sha)` so the index is built once per commit (performance and scalability story).

### 3.3 Scanners (multi-scanner, normalised)
| Scanner | Licence | Covers | Offline notes |
|---|---|---|---|
| **Semgrep CE** (pip) | LGPL-2.1 engine. Registry rules under Semgrep Rules License (internal use OK, document it) | SAST for 30+ languages, intraprocedural taint, secrets patterns | Vendor rule YAMLs into the repo (or fetch at Docker build time, which has internet). Run with `--metrics=off --disable-version-check` and env `SEMGREP_ENABLE_VERSION_CHECK=0`. Verify it runs with `--network=none` |
| **Bandit** | Apache-2.0 | Python SAST | Fully offline |
| **Secrets** (own regex + Shannon entropy, or `detect-secrets` Apache-2.0) | — | AWS keys, private keys, JWTs, passwords in code/config | Offline |
| **IaC** (Checkov Apache-2.0 *or* ~20 built-in rules) | — | Terraform/K8s/Dockerfile | Checkov is heavy (~hundreds of MB). Decide at 4 PM; built-in rules are the safe default |
| **SCA** (own) | — | requirements.txt, Pipfile/poetry.lock, package.json/package-lock.json, pom.xml, go.mod | Bundled advisory snapshot JSON (CVE/GHSA id, affected range, fixed version, **vulnerable symbols**). OSV API (`api.osv.dev`) when online. Use the provided "historical vulnerability dataset" if it arrives |
| **Built-in AST rules** | ours | Top classes for py/js | Guarantees findings even if Semgrep is unavailable; also used to unit-test the pipeline deterministically |
| **SARIF import** | ours | Any tool that emits SARIF 2.1.0 | Offline; tested with a fixture shaped like a commercial tool's output and with Semgrep `--sarif` |

**Rule coverage checklist (detection breadth = 25%)**. Each needs ≥1 rule and a seeded example:
SQLi · command injection · code injection (eval/exec) · path traversal · SSRF · XSS (server templates + React
`dangerouslySetInnerHTML`) · insecure deserialisation (pickle, yaml.load, Java) · XXE · open redirect · hard-coded
secrets/keys · weak hashing (md5/sha1 for passwords) · weak crypto (DES/ECB, static IV) · insecure randomness for
tokens · JWT `verify=False`/`alg none` · TLS `verify=False` · missing authN/authZ on a route (+ IDOR heuristic:
`/accounts/<id>` without an ownership check) · debug mode on · permissive CORS `*` with credentials · CSRF disabled ·
insecure cookies · sensitive data in logs (PAN/SSN/password, very bank-relevant) · mass assignment
(`Model(**request.json)`) · ReDoS (stretch) · vulnerable dependencies · IaC public exposure / unencrypted / privileged
/ root containers · secrets in Dockerfile `ENV`.

**Normalised Finding** (one schema used everywhere, frozen at 4:30 PM):
```json
{
  "id": "F-2f9c…", "fingerprint": "sha256(rule_family|path|enclosing_symbol|normalized_snippet)",
  "rule_id": "python.sqli.string-format", "tools": ["semgrep", "builtin"],
  "vuln_type": "SQL Injection", "cwe": "CWE-89", "owasp_2021": "A03", "owasp_2025": "A05",
  "location": {"file": "app/reports.py", "start_line": 41, "end_line": 43, "symbol": "build_report_query"},
  "snippet": "...",
  "severity": {"level": "critical", "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N", "cvss_score": 9.1,
               "rationale": ["AV:N, service is behind internet-facing ALB (infra/main.tf:22)", "PR:N, route /export has no auth guard"]},
  "confidence": {"score": 0.92, "level": "high", "factors": [{"name": "taint_path_confirmed", "delta": 0.25, "evidence": "…"}]},
  "exploitability": {"reachable": true, "entry_points": ["POST /export"], "authenticated": false, "internet_facing": true,
                     "user_controlled_input": true, "sanitized": false},
  "evidence": [{"kind": "dataflow", "path": [{"file": "...", "line": 12, "code": "q = request.args['month']"}, "…"]},
               {"kind": "config", "file": "infra/main.tf", "line": 22, "why": "…"}],
  "context_used": ["ctx-3", "ctx-7"],
  "change_status": "exposed", "change_rationale": "Sink unchanged; new caller export_csv() (added L88) makes it reachable from unauthenticated POST /export",
  "caused_by": [{"file": "api/app.py", "line": 88, "hunk_id": "h3", "fact": "new route POST /export without an auth guard calls build_report_query()"}],
  "origin": "builtin",
  "actionability": {"verdict": "actionable", "reasons": []},
  "provenance": {"ai_assisted": true, "source": "commit trailer", "used_in_scoring": false},
  "remediation": {"summary": "...", "patch": "unified diff", "verification": null},
  "memory_matches": [], "priority": "P0"
}
```

### 3.4 Correlation & dedupe
- Group by (file, overlapping line window ±3, CWE family). Merge tools into `tools[]`. **Corroboration by ≥2
  independent tools raises confidence.**
- Map every rule to a CWE (Semgrep/Bandit metadata carry CWE tags) → OWASP 2021 + 2025 → compliance controls.
- Fingerprint is line-number-independent: `rule_family + normalized path (rename-aware) + enclosing symbol +
  normalized snippet` (whitespace/literal/identifier normalised). Fuzzy fallback: same family + same symbol + snippet
  similarity ≥ 0.8. This is the **finding-correlation approach** the docs must describe.

### 3.5 Validators (FP reduction, criterion 1 + req 8)
Each validator returns `{passed: bool|null, evidence, confidence_delta}`:
| Validator | Question | How |
|---|---|---|
| Reachability | Is the sink's function reachable from an entry point? | BFS over the reverse call graph from the sink's function to entry points. Record the path |
| Taint source | Does user-controlled data reach the sink? | Semgrep taint inside the function + our interprocedural stitch: the sink's argument comes from a parameter → callers pass a source (follow up to N hops) |
| Sanitiser/guard | Is there a validated/parameterised path? | Patterns: parameterised query `execute(q, params)`, `shlex.quote`, `int()` casts, allowlist `in ALLOWED`, `secure_filename`, `os.path.realpath` + prefix check, `escape()`. If present on every path → non-actionable |
| AuthN/AuthZ | Is the entry point protected? | Guards on the route/middleware chain. Affects CVSS PR and priority |
| Exposure | Is the service internet-facing? | IaC exposure model → CVSS AV:N vs AV:A/L |
| Code context | Test, fixture, example, migration, vendored, dead code? | Path heuristics + unreachable from any entry/test |
| Secret validity | Placeholder/example? | `changeme`, `example`, `xxx`, `.env.example`, low entropy, documented AWS example keys |
| Dependency reachability | Is the vulnerable package/function imported and called? | Advisory `vulnerable_symbols` ∩ import/call graph |
| Reproduced by test | Does the generated regression test (3.8) fail on the current code? | Only for top CWEs in Python web frameworks; adds the confidence factor `reproduced_by_test` |

No LLM validator: verdicts stay deterministic and reproducible (no model-risk question for a bank to answer).

**Confidence**: start from the rule's prior precision (HIGH 0.7 / MEDIUM 0.5 / LOW 0.3). Add the validators' deltas
(taint confirmed +0.2, reachable +0.1, corroborated +0.1, sanitised −0.4, test code −0.3, unreachable −0.3), then
clamp to [0, 1]. Show the waterfall in the UI.
*Stretch (a real ML angle that stays explainable):* fit the deltas as logistic-regression weights on the organisers'
TP/FP dataset and show "weights learned from the provided labelled findings, AUC x.xx".

**Severity**: CWE baseline + **contextual CVSS 3.1** computed from evidence (AV from exposure, PR from auth, AC/UI
defaults per CWE, C/I/A per CWE class). The CVSS 3.1 base formula is about 30 lines. Show the vector string; bankers
recognise it.
**Risk score / priority**: `risk = cvss × confidence × (1.2 if change-related) `→ P0–P3. One documented scale only
(no second label scheme).

**Coverage report** (every scan, `ScanResult.coverage`): files/LOC per language and analysis depth (full / file-level
/ skipped), packs that matched, call edges resolved vs unresolved, rules run per category, scanner errors and timeouts,
skipped files with reasons. Shown in the CLI summary, the PR comment footer and the UI. When a judge runs us on an
unfamiliar repo, this is what tells them what we did and didn't see.

### 3.6 Context Planner (criterion 2, 20%: our showpiece)
**Algorithm** (typed, budgeted graph expansion; deterministic and explainable):
1. **Seed** with the Δ hunks. Classify each hunk's *security signals* from added/removed lines and the enclosing code:
   `touches_sink(type)`, `touches_source`, `touches_auth`, `touches_config`, `touches_deps`, `touches_iac`,
   `touches_crypto`, `touches_api_contract`, `docs_only`.
2. **Expansion rules** (each adds context items with a typed edge and a rationale template):

| Trigger | Expand to | Rationale (shown to the user) |
|---|---|---|
| any code hunk | enclosing function/class | "Need the full function to follow data flow around the changed lines" |
| hunk touches/feeds a sink | **callers, transitively, until an entry point or depth 4** | "Determine whether input reaching `build_report_query` is user-controlled and how it is exposed" |
| hunk touches a source or modifies a value | **callees down to sinks (depth 3)** | "Changed value flows into `run_query()`, which executes SQL" |
| entry point found on the path | its **auth guards + middleware** chain | "Check whether `POST /export` requires authentication" |
| changed code reads config/env | the **config files** defining those keys (+ env-specific overrides) | "`settings.DB_URL`/`DEBUG` is used here; its value changes exploitability" |
| imports or manifest changed | **lockfile + advisory + usage sites of the package** | "requests bumped to 2.5.0: check advisories and whether the vulnerable API is called" |
| changed functions/routes | **tests that exercise them** | "Needed to verify expected behaviour after a fix" |
| changed/added route | **sibling routes** under the same prefix + any feature request/ADR naming it | "All other `/customers` routes require `current_principal`" · "Feature request: must require bearer auth" |
| route's service | **IaC/Dockerfile/K8s** that deploys it | "Determines internet exposure (CVSS AV)" |
| removed lines contain a guard/sanitiser | every **other caller** relying on it | "Removed `@login_required`: who else is now exposed?" |

3. **Budget and stopping**: max N items / L lines (e.g., 40 items, 3,000 LOC), priority queue by
   `relevance = signal_weight × edge_weight × 1/depth`. Stop a branch when its question is answered (an entry point is
   reached, the sink is confirmed or excluded). Record **pruned candidates with the reason** ("skipped 6 callers in
   `tests/` for the reachability question"). This proves restraint.
4. **Adaptive depth**: risky signals (auth, crypto, deserialisation, IaC) get a deeper budget. Docs-only/whitespace
   diffs → minimal scope ("no security-relevant signals; scanned changed files only").
5. **Scope escalation**: Δ touches a global surface (dependency manifest, shared auth middleware, base image, global
   security config) → planner widens to "all importers of X" / "all routes using middleware Y" and **says so**.
6. **Output**: `ContextItem {id, file, span, kind (enclosing_fn|caller|callee|auth|config|dep|test|api|iac),
   trigger_hunk, edge_path, rationale, relevance, used_by_findings[]}` + stats: *files read 14/212 (6.6%), LOC 1,180
   / 18,400, items 23, pruned 9, planning time 140 ms*.
7. **UI**: a **context table** grouped by reason (item, why it was pulled in, depth, which findings used it) plus the
   **attack path** for each finding as an ordered chain (entry point → … → sink, with the guards and sanitisers checked
   at each step), and the pruned list with reasons. A table reads faster than a graph for an engineer and costs less
   to build. "Context used" chips on each finding. **The `used_by_findings` link closes the loop: we show that the
   context we picked was what decided the verdict.**

### 3.7 Change-Impact Classifier (criterion 3, 15%)
1. Compute S on both B and H (union of files).
2. Run scanners + validators on S at B and at H (scoped, in parallel). Index B and H (cached per commit).
3. Match findings by fingerprint (+ fuzzy). For each finding compute `exploitability_vector` at B and H
   (reachable, authenticated, internet_facing, sanitized, user_controlled, dep_in_vuln_range).
4. Apply the status rules from 01 §4 in order. Each gets a **one-sentence rationale** generated from the specific
   delta, e.g., "Exposed: `@login_required` removed from `GET /admin/users` (L14, removed), making the existing
   `os.system` call at utils.py:88 reachable without authentication."
5. Pull "pre-existing and unrelated" from the latest full-repo baseline (Scenario A run) for files outside S,
   collapsed by default. If there's no baseline, say "No baseline yet: run a full scan" (honest, no hidden full scan).
6. **Root cause (`caused_by`)**: every delta fact used in step 4 (new call edge, removed guard/sanitiser, config flip,
   IaC exposure change, dependency bump, changed sink line) keeps the hunk and line it came from. Each introduced /
   modified / exposed / resolved finding lists them. The PR comment is **anchored on that changed line**: GitHub only
   allows review comments on changed lines, so this is how an "exposed" finding in an untouched file still lands where
   the developer is looking.
7. **Attack-surface change** (`DiffResult.attack_surface`), computed from the B and H graphs over S: routes
   added/removed, auth guards added/removed (and parameter-type changes such as `int` → `str`), sinks newly reachable from an entry point,
   config/IaC exposure changes, dependency changes, plus a one-line verdict. It goes at the top of the PR comment and
   is shown even when there are no findings ("2 routes added, both authenticated").
8. **Decision drift**: see 3.9 step 0.

### 3.8 Remediation & fix verification (criterion 4, 15%)
- **Deterministic patch templates** for the top classes (fast, reliable for the demo): SQLi → parameterised query;
  command injection → `subprocess.run([...], shell=False)` + allowlist; path traversal → `safe_join`/realpath prefix
  check; yaml → `safe_load`; pickle → json; weak hash → `hashlib.sha256`/bcrypt for passwords; debug → env-driven;
  hard-coded secret → `os.environ[...]` + `.env.example` entry; missing auth → re-add the guard; vulnerable dep → bump
  to the first fixed version; TLS verify → True; IaC CIDR → restrict + note.
- **LLM-drafted patch** for everything else (when an LLM is configured). Always treated as untrusted and goes through
  the same verification.
- **Fix Verifier** (requirement 6: "verify the fix removes the vulnerability without breaking expected behaviour"):
  1. Apply the patch to a temp copy (sandbox: subprocess, timeout, no network, non-root).
  2. **Rescan the scope** → the finding's fingerprint must be gone and no new findings introduced.
  3. **Run the mapped tests** (from the tests map) → must still pass. Show "12/12 passed".
  4. **Generated security regression test**: an ordinary pytest file using the framework's test client (template per
     CWE: SQLi payload `' OR '1'='1` → no extra rows / 400; traversal `../../etc/passwd` → 400/404; command injection
     `; touch $CANARY` → file not created; missing auth → 401/403 without credentials). It fails on the vulnerable
     code and passes on the fixed code. **It is offered with the patch so the team commits it**: the fix stays fixed.
     Top CWEs and Python web frameworks only; elsewhere the verdict says "verified by rescan + existing tests".
  5. Verdict: `VERIFIED` / `PARTIAL` / `FAILED`, recorded in the audit log, with exportable patch + test file.
- Output can be a git branch/patch file ("Open fix PR" as markdown). No auto-merge: a bank wants a human to merge.
- **Fix memory** (the problem owner's "you fixed a TLS error before; show how" example): when a fix is `VERIFIED`, the
  patch, the regression test and the outcome are saved on the finding's decision (`Decision.fix`). When a similar
  finding appears later, the remediation panel leads with "fixed this way before in `<file>` (verified by `<test>`)"
  and the template patch follows that house pattern. Imported CSV precedents add "same pattern in `<system>`: fix
  `<recommendation_summary>`, `<verification_status>`". No LLM needed.
- **Target-repo test runtime:** Atlas needs Python 3.14. The image installs it with `uv` at build time and pre-syncs
  Atlas's dependencies, so steps 3–4 run offline. If a target's tests can't run, the verdict is `PARTIAL (tests not
  runnable: <reason>)`, never a silent pass.

### 3.9 Human-governed Decision Memory (Scenario C + bonus)
**Schema** (ship as `decision_memory.schema.json` + SQL DDL + Python module, which is deliverable #20):
```
Decision {
  decision_id, version, supersedes_decision_id | null, chain_hash (hash of prev + this),
  finding_fingerprint, pattern_signature {rule_family, cwe, sink_api, source_kind, code_skeleton_hash, tokens},
  disposition: true_positive_fix_required | fixed | false_positive | mitigated_by_control | accepted_risk | not_applicable | duplicate,
  rationale (text), evidence [{type: link|file_ref|control_id|ticket|test, value,
                               anchor {file, symbol | config_key}, content_hash}],   // hash of the normalised
                               // enclosing function / config value at decision time, located by symbol, not line
  assumptions [ {id, description, check: {type: route_has_auth | input_source_is | config_equals |
                 dep_version_lt | file_path_matches | sanitizer_present, params}, last_result} ],
  scope {repos[], path_globs[], services[], environments[], branches[]},
  validity {created_at, valid_until, review_cadence_days},
  severity_at_decision, reviewer, approver (required for accepted_risk on high/critical: four-eyes),
  status: active | suspended | expired | superseded | revoked, created_from_scan_id
}
DecisionApplication {  // every time memory is consulted, also append-only
  id, decision_id, new_finding_id, similarity {score, components},
  applicability: likely_applicable | needs_review_expired | needs_review_conflict | needs_review_out_of_scope | needs_review_drift | not_applicable,
  assumption_results[], engineer_action: confirmed_reuse | rejected | new_decision, engineer, comment, timestamp
}
```
**Matching**: candidate retrieval by `rule_family/cwe` + `sink_api`, then score = weighted (code skeleton similarity
(token Jaccard / normalised AST shape), same scope, same source kind, same file family). No vector DB and no
embeddings: matching stays deterministic and explainable.
**Applicability engine** (our novel bit, and what a senior engineer would actually approve):
0. **Decision drift (runs on every diff scan, before any matching):** for every active decision, check whether Δ
   touches one of its evidence anchors (symbol or config key, in any file) or whether an anchor's content hash differs
   at H. If so, re-run its assumptions on H:
   - an assumption **fails or can't be checked**, or an anchor is gone → write a `DecisionApplication` with
     `needs_review_drift`, mark the decision **suspended** (new ledger record, original kept), put its finding back in
     the review queue, list it in `DiffResult.invalidated_decisions` and the PR comment ("This PR added
     a new caller of `read_by_name` that skips `DocumentService.read`; D2's assumption no longer holds, so D2 is suspended"). A suspended
     risk acceptance no longer counts at the gate.
   - all assumptions **still hold** → the decision stays active, but the PR comment notes "evidence for D2 changed in
     this PR; assumptions re-checked ✔" so the reviewer sees it. No block, no noise from harmless edits.
   This catches the audit failure banks worry about: an old exception quietly covering code whose basis changed,
   including when the change is in a different file from the finding.
1. **Expiry** check → past `valid_until` → `needs_review_expired`.
2. **Scope** check → new finding outside the path globs/services/envs → `needs_review_out_of_scope`.
3. **Assumption re-validation**: decisions carry **machine-checkable assumptions** captured when the engineer records
   them (we suggest them from the evidence: "you marked this FP because the route requires auth; record the
   assumption `route_has_auth(GET /rates)`?"). Re-run each check against the *current* code graph. Any failure →
   `needs_review_conflict` with the failing assumption shown ("Prior decision assumed input came from config
   constant; in the new code it comes from `request.args['url']`").
4. Severity rose since the decision, **or two active matching decisions disagree** (e.g., one FP, one accepted
   risk) → `needs_review_conflict`.
5. **Evidence hashes**: re-locate each evidence anchor by symbol/config key and recompute its hash. If it changed,
   show **the diff of what changed** next to the assumption results. Changed evidence + assumptions still hold →
   `likely_applicable (evidence changed)`, flagged. Changed evidence + an assumption that fails or can't be checked
   → `needs_review_conflict`. Anchor gone → `needs_review_conflict`. Hashes catch *any* change (sensitive);
   assumptions explain *whether it matters* (semantic). Showing both is the point.
6. Maker-checker: the approver must differ from the author. Self-approval is rejected and logged.
7. All pass → `likely_applicable`. **Still not resolved**: the finding stays open until an engineer clicks
   "Confirm reuse" with a comment, which writes a *new* Decision (`supersedes`/`derived_from` link). Original preserved.
- The **review queue** lists all `needs_review_*` items. Expiring-soon decisions trigger re-review (a scheduled job
  is a stretch).
- **Import the organisers' `historical_findings.csv`** (`ripple memory import-csv`). Every row is schema-validated
  (data quality): known disposition and verification values, CWE or `none`, OWASP 2025 id, no empty evidence. Bad rows
  are rejected with a reason and counted in the import report. Valid rows become `kind: precedent`, scoped to their
  own `system_alias`, so they are **never applicable** to another system's findings. They're surfaced as context and
  fix guidance; `pending_engineer_confirmation` rows are shown as unconfirmed. Mapping: `true_positive + verified` →
  precedent with a verified fix; `false_positive` → "was judged FP there because…"; `needs_context` → the open question
  they had.
- **Where decisions live:** in the scanned repo at `.ripple/decisions.jsonl` (append-only, hash-chained), with a
  generated `.ripple/DECISIONS.md` for humans. A decision change is a commit, so it gets normal PR review, and four-eyes
  becomes ordinary code review plus our approver field. It works in any CI with no server. An organisation-wide store is
  just a shared repo of the same files (scope `repos[]`). SQLite stays as a local query cache only.
- **Trust trade-off (stated in the docs, because the owners asked for pros and cons):** history never changes a status.
  It adds context and priority. Assumptions are re-checked by machine on every scan, and full human re-review happens
  only when one fails, expires or goes out of scope.
- Tamper evidence: each record's `chain_hash = sha256(prev_hash + canonical_json(record))`. An "Verify ledger" button
  shows integrity. Audit-friendly and cheap.

### 3.10 Policy gate (core req 9)
`policy.yaml` (policy-as-code, versioned in the repo; optional OPA/Rego export is future work):
```yaml
version: 1
mode: block            # observe (record only) | warn (report, exit 0) | block (enforce); per-rule override allowed
on_error: warn         # a scanner failed or timed out: warn (say so loudly) | block (fail closed). Never a silent pass
block_when:
  - severity: [critical, high]
    change_status: [introduced, modified, exposed]
    min_confidence: medium
    unless: valid_approved_exception      # accepted_risk decision, not expired, approver present
warn_when:
  - severity: [critical, high]
    change_status: [pre_existing_relevant, pre_existing_unrelated]
exceptions:
  require_approver_for: [critical, high]
  max_validity_days: 90
sla_days: {critical: 1, high: 2, medium: 30, low: 90}   # high = 2 days, as the problem owner described; tunable
on_error_by_scope: {change_related_critical_paths: block}  # fail closed where it matters (3.14)
```
Each finding gets `sla_due` from `sla_days` (shown in the PR comment and report: "fix by Mon 7 Dec"). Found at PR time,
the clock never starts in production.
Output (`GateResult`): `PASS | WARN | BLOCK` + mode + blocking findings + warnings + scanner errors + policy rule ids.
CLI exit code 0/1/2. Shown as a banner in the UI and in the PR comment. In `observe` mode the result is recorded and
shown as "would have blocked", which is how a team pilots it before enforcing (observe → warn → block). A suspended
decision (3.9 step 0) never counts as `valid_approved_exception`.

### 3.11 Developer feedback & CI/CD (core req 12 + E2E)
- **CLI** (the primary interface; API and UI are thin callers): `ripple scan --full PATH` ·
  `ripple scan --diff BASE..HEAD` · `ripple scan --patch x.patch` · `--import-sarif FILE` · `--scope
  changed|adaptive|full` · `ripple gate` · `ripple fix F-id --verify` · `--format sarif|json|md`. Must work on any
  repo via `docker run -v <repo>:/repo …` (tested on 2–3 public repos we didn't write before the freeze).
- **PR comment markdown** (the main developer surface): attack-surface change → gate verdict and mode → findings
  grouped by status, each anchored on its `caused_by` line → invalidated decisions → coverage footer.
- **pre-commit hook (must-have)**: `ripple diff --staged` scans the staged diff in seconds, prints findings with
  `file:line` and blocks on policy. The owner asked for detection "even before your pull request". The same command
  runs as the pipeline step, so laptop and CI give the same answer.
- **Pipeline-first packaging** (they asked how it runs at scale in an org that already has a pipeline): one container
  image, run as a step. We ship the GitHub Actions workflow; `docs/PIPELINES.md` shows the same step for Jenkins and
  GitLab (documentation only, no plugins).
- **SARIF 2.1.0** → GitHub code scanning *and* the VS Code **SARIF Viewer** extension shows findings inline, which
  gives us IDE feedback without building an extension.
- **E2E = a real pipeline, not a simulated one.** `.github/workflows/ripple-pr.yml` in our repo, on a PR: build →
  `ripple scan --diff` → post the PR comment → upload SARIF as an artifact → gate (fail the check on BLOCK); on merge
  to main: rerun the gate and build + tag the image ("deploy"). The video shows a real PR in our repo going red, the
  fix commit, then green. `scripts/e2e.sh` runs the same steps locally (for judges, and as the fallback if Actions is
  unavailable). Use few runs; don't let it interfere with the organisers' self-check workflow. No pipeline page in
  the UI.

### 3.12 Reporting, traceability, compliance (req 11)
- Audit log: every scan (tool + rule versions, scope, timing), finding lifecycle event, decision, fix, gate result.
  Append-only + hash chain.
- Finding timeline: detected (scan id) → status changes → decision → fix verified → resolved.
- Compliance mapping as **columns in the exports**, not a separate page: CWE → OWASP 2021/2025, plus a static
  control-reference column (PCI DSS v4.0 6.2.4 and 6.3.1/6.3.3, NIST SSDF PW.7/PW.8/RV.1/RV.2). Exports: JSON, SARIF,
  markdown.
- **Assessment report in the organisers' own format** (`--format assessment`), one worksheet per finding, following
  `participant_reference/assessment_template.md`:
  - **Scope:** changed files/lines, relevant unchanged context (from the planner, with reasons), external assumptions.
  - **Observation.**
  - **Classification:** CWE / OWASP 2025, severity, confidence, disposition `true_positive | false_positive |
    needs_context | non_actionable`.
  - **Evidence:** file/symbol/line or hunk, request or test sequence, expected vs observed.
  - **Impact and recommendation:** affected boundary, proposed outcome, verification step, engineer confirmation needed.

  Facts and inferences are kept apart, as their report checklist asks. Each rule cites the clause of their secure coding
  standard it enforces (`standard_ref`).
- **`needs_context` is a real outcome, not a shrug.** When the verdict depends on deployment (gateway owns `/health`,
  whether the Terraform output is applied, whether demo tokens can reach prod), the finding carries the exact
  `confirmation_question` and the facts on both sides. It warns, never blocks, until an engineer answers. The answer is
  recorded as a decision with an assumption.

### 3.13 LLM layer (optional, never required)
- `LLM_PROVIDER=none|ollama|anthropic|openai_compatible`, plus `LLM_MODEL`, `LLM_BASE_URL`, `LLM_API_KEY` in
  `.env.example` (dummy values). Default **`none`** so the container starts and tests run offline.
- Uses: plain-English explanation of a finding, and patch drafts for classes without a template. Drafts go through the
  same deterministic fix verifier. The LLM never changes a status, severity, confidence or decision; that keeps the
  tool outside model-risk review and keeps results reproducible.
- **A7 (should-have): model review of the context pack.** The problem owner's threat is "frontier models find what our
  scanners missed, after production". With an LLM configured, `--llm-review` sends the planner's **bounded** context
  pack (already redacted, with reasons per item) and asks for candidate findings as JSON. Guardrails:
  - every candidate must cite `file:line` inside the pack, or it's dropped;
  - each one is then checked deterministically (is the line reachable from an entry point? does it touch a pack sink?
    is the source user-controlled?);
  - it gets `origin: llm`, with confidence capped at medium unless a scanner corroborates it or the reachability check
    passes;
  - LLM-only findings **WARN, never BLOCK**, until corroborated or confirmed by an engineer;
  - they can never close, downgrade or suppress another finding;
  - offline or `LLM_PROVIDER=none`, the step is skipped and the coverage report says "model review: not run";
  - tests replay recorded responses.

  The pitch: "the same kind of review that finds things after production, run before the merge on exactly the
  context that matters."
- Safety: redact detected secrets before sending, cap context to the planner's slice, ask for JSON, validate the
  output, treat code comments as untrusted (prompt-injection), cache responses by hash.
- Tests: a `MockLLM` returning fixtures. **No network in tests.**

### 3.14 Guardrails and fail-closed behaviour (the owners asked: "100% security?", "will it break?")
No tool catches everything, and we say so. What we guarantee is **no silent pass**, and a fixed list of things the tool
will never do. Each line has a test.

| Guardrail | How it's enforced |
|---|---|
| Never suppresses or closes a finding on its own | Only an engineer action writes a resolving decision; memory and LLM paths have no write access to status |
| Never commits, merges, pushes or deploys a fix | Fixes are exported as patch + test; the pipeline step needs no write token |
| LLM can't change status, severity, confidence, decisions or the gate | Typed interfaces: LLM output only reaches `explanation`, `patch_draft`, `candidate_findings` |
| One person can't propose and approve a high/critical exception | Approver ≠ author check; rejected attempts are logged |
| Old decisions can't cover changed code | Expiry, scope, assumption re-check, drift suspension (3.9) |
| Tamper-evident history | Append-only, hash-chained ledger; `ripple ledger verify` |
| Errors don't pass silently | Any scanner error/timeout is listed in the gate result and PR comment; `on_error: block` for change-related critical/high paths by default; `PARTIAL` when tests can't run |
| Bounded resources | Per-tool timeouts, file-size cap, context budget, max findings per rule. Anything skipped goes into the coverage report |
| Read-only on the scanned repo | Scans work on a temp copy; fix verification on a separate temp copy, no network, non-root |
| Nothing leaves the machine by default | `LLM_PROVIDER=none`; when enabled, secrets are redacted and only the bounded pack is sent |
| Bad input is rejected, not guessed | Schema validation for SARIF, CSV, diffs, decision files, packs; a rejection report with reasons |

## 4. Tech stack (recommended, all free)
- **Backend**: Python 3.12, FastAPI, Uvicorn, Pydantic v2, SQLite (stdlib `sqlite3`, or SQLModel), `unidiff`,
  `tree-sitter` + `tree-sitter-language-pack`, `semgrep`, `bandit`, `PyYAML`, `httpx` (OSV/LLM, optional), `pytest`.
- **Frontend**: React + Vite + TypeScript + Tailwind; plain tables for the context and attack path (no graph lib); a diff viewer
  (`react-diff-viewer-continued`, MIT); Monaco or Prism for code. Built in a multi-stage Docker build and served by
  FastAPI as static files at `/`.
- **Container**: one image, `python:3.12-slim`, node stage for the UI build, non-root user, `HEALTHCHECK` on
  `/health`, `EXPOSE 8080`, `.dockerignore`.
- ⚠️ Local Python is 3.14, but the image uses 3.12. **Develop and test inside the container or in a 3.12 venv**
  (`uv`/pyenv) to avoid wheel issues (semgrep/tree-sitter).
- ⚠️ **Second interpreter for the target repo:** Atlas requires Python 3.14. At image build: `uv python install 3.14`
  and `uv sync --python 3.14 --group dev` inside `code/samples/atlas` into a separate venv. The fix verifier calls that
  venv's pytest. Ripple itself stays on 3.12. Check this in the first hour.
- Root `pytest.ini`: `testpaths = code/test`, `norecursedirs = code/samples …`, so the checker never collects Atlas's
  tests.
- ⚠️ Check that Semgrep has linux/arm64 wheels (Apple Silicon Docker) **in the first 30 minutes**. If it fails, pin
  `--platform linux/amd64` or fall back to Bandit + built-in rules.

## 5. Feature triage: every feature passes the 05 §1 filter (named user · scores · test + demo/doc · fits)
Legend: ✅ must · 🟡 should (after 11 PM) · 🔵 stretch (only if green at 1 AM) · ❌ cut. Effort in person-hours.

| Feature | Who uses it, when | Criterion it scores | Effort | Verdict |
|---|---|---|---|---|
| Multi-scanner + normalised findings | AppSec, every scan | Detection 25% | 3h | ✅ |
| **SARIF import (bring your own scanner)** | Platform team integrating with existing enterprise SAST/SCA | Tech execution, detection | 1.5h | ✅ |
| Repo knowledge graph (calls, routes, auth, config, IaC) | Foundation for everything | Context 20%, reachability bonus | 5h | ✅ |
| **Framework packs (YAML) incl. `org.yaml`** | AppSec team teaching in-house auth/sanitisers | Detection (FPs), context, multi-language | +1.5h | ✅ |
| Context planner with rationale + budget stats | Reviewer reading a scoped view | Context 20% | 4h | ✅ |
| 7-status classifier incl. **exposed-by-change** | Developer + reviewer at PR time | Diff 15% | 4h | ✅ |
| **Root cause (`caused_by`) + attack-surface change** | Developer + reviewer at PR time | Diff 15%, DX 10% | 3h | ✅ |
| Validators + evidence-based confidence + contextual CVSS | AppSec triage | Detection 25% | 4.5h | ✅ |
| **Coverage report** | Anyone running it on a new repo (incl. judges) | Tech execution, DX | 1h | ✅ |
| Template patches + fix verifier (rescan + tests + committed regression test) | Developer fixing | Remediation 15% | 4h | ✅ |
| Decision memory + assumptions + expiry + review queue + **decision drift** | Risk owner, auditor | Scenario C, memory bonus | 6h | ✅ |
| Policy gate (YAML) + **observe/warn/block + on_error** + exit codes | Platform team rolling out | Req 9 | 2h | ✅ |
| CLI + PR-comment markdown + SARIF out | Developers in their pipeline | Req 12, DX | 2h | ✅ |
| Real GitHub Actions workflow + `scripts/e2e.sh` (E2E) | Platform team | E2E flow | 1.5h | ✅ |
| Web UI: findings, detail (attack path, evidence, fix, memory), diff result, review queue | AppSec reviewer, demo | DX 10% | 6.5h | ✅ |
| Eval harness (ground truth, P/R, three-way comparison, miss reasons) | Whoever decides on a pilot | Deliverable 17, deck | 2.5h | ✅ |
| Atlas ground truth + our extra patches C/D + `ripple demo init` history | Needed for every scenario and the eval | All scenarios | 2h | ✅ |
| **Fix memory + CSV precedent import (validated)** | Developer fixing; data-quality proof | Remediation, Scenario C, memory bonus | 2.5h | ✅ |
| **Assessment-template report + `needs_context` outcome** | AppSec reviewer (their own format) | DX, detection | 1.5h | ✅ |
| **Guardrails + fail-closed (3.14) + SLA due dates** | Platform team, risk owner | Tech execution, req 9 | 1h | ✅ |
| IaC/container depth (Terraform policy, Dockerfile, compose) | Platform team (owner runs public cloud) | Detection, multi-language | 1h | ✅ |
| Hash-chained audit log + compliance columns in exports | Auditor | Req 11 | 1h | 🟡 |
| pre-commit hook (`ripple diff --staged`) | Developer before the PR ("even before your pull request") | Req 12 | 0.5h | ✅ |
| Dependency reachability (vulnerable symbol used?) | AppSec, SCA triage | Reachability bonus | 1.5h | 🟡 |
| **A7 model review of the context pack (optional, guarded)** | Developer at PR time | Detection, innovation | 2.5h | 🟡 |
| LLM explanation + patch drafts (optional, off by default) | Developer | Remediation | 1h | 🟡 |
| Spring pack, Express pack, OpenAPI mismatch, FinTrack sample | Not in the organisers' repo | — | — | ❌ (5 Dec) |
| Learned confidence weights | Only 8 historical rows: too few | — | — | ❌ |
| `ripple backtest --last N` | Team deciding whether to turn on blocking | Diff impact, pilot evidence | 2.5h | 🔵 |
| E2E pipeline page in the UI, SSE | Nobody; a real workflow is more credible | — | — | ❌ |
| react-flow context graph | Looks good, reads poorly | — | — | ❌ (tables + attack path) |
| Compliance page, trend dashboard, SSVC label | No workflow during the demo; second priority scale confuses | — | — | ❌ |
| LLM adjudicator, LLM-suggested context | Adds model risk and nondeterminism | — | — | ❌ |
| Sandboxed exploitation of arbitrary apps | A bank won't run exploits against arbitrary code in CI | — | — | ❌ (regression tests instead) |
| Custom VS Code extension | SARIF viewer gives 90% of the value | — | 6h+ | ❌ |
| Fine-tuning a model / vector DB | No value at this scale. Banks distrust it | — | — | ❌ |
| Joern/CodeQL CPG | Heavy JVM, slow, licence issues | — | — | ❌ |
| Auto-merging fixes / auto-suppression | **Forbidden** / banks won't accept it | — | — | ❌ |
| Real cloud deploy, Jenkins/GitLab plugins, RBAC/SSO | Demo noise; mock roles instead | — | — | ❌ |
| Chatbot UI | Every team will build one; moves no criterion | — | — | ❌ |

Total ✅ ≈ 48–52 person-hours against ~55 available (05 §5). **🟡 only after the 11 PM checkpoint, 🔵 only if
everything is green at 1 AM.** If behind at 11 PM, drop in this order: A7 model review → dependency reachability →
candidate D → backtest. Never drop tests, the self-check, the demo path, the guardrails or docs.

## 6. Known limitations to state honestly in the docs (judges reward honesty)
- Call-graph resolution is name-based and best effort (no full type inference). Dynamic dispatch/reflection may be
  missed. We record the resolution confidence, and the coverage report shows unresolved edges.
- Interprocedural taint is a stitched approximation (Semgrep intraprocedural + our call graph), not full alias analysis.
- Framework knowledge is only as good as the packs: an unknown in-house auth decorator is invisible until it's added
  to `org.yaml` (the coverage report lists unrecognised decorators on routes to make this easy).
- SARIF imports without CWE tags can't be mapped to OWASP and get no CWE-specific validators.
- The SCA advisory snapshot is static offline. Live OSV only when online.
- Generated regression tests exist for the top CWEs in Python web frameworks only.
- The LLM is optional. It explains, drafts and (A7) proposes candidates that are checked deterministically; it is never authoritative.
- Ground truth for Atlas is our own labelling; the organisers' key is hidden. Each label carries its reason (03 §2).

## 7. Future enhancements (docs + last deck line)
OPA/Rego policies · Jenkins/Azure DevOps plugins · IDE extension · cross-repo decision sharing with org-level scopes ·
SBOM (CycloneDX) + VEX output · EPSS/CISA-KEV enrichment for dependency risk · incremental indexing in a service ·
learning-to-rank from engineer decisions · scheduled re-validation of all active risk acceptances · shared
organisation-wide framework packs · decision export to the bank's GRC/ticketing system.
