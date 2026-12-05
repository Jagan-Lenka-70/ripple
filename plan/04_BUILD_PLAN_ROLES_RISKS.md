# 04 · Build plan, roles, risks, Q&A prep

> **5 Dec update:** target = Atlas (03); FinTrack retired; new items from the owner session (05 §0). Tests go in
> **`code/test/`**. Video **3–5 min**.

## 1. Roles (map names at 2 PM by strengths)
| Role | Owns (package dirs, to avoid merge conflicts) | Key deliverable by 11 PM |
|---|---|---|
| **R1 Core/Graph lead** (strongest backend) | `index/`, `packs/`, `context/`, `diffmode/` Framework packs (FastAPI + `org.yaml` for Atlas) + context planner (sibling-route consistency, requirement docs) + 7-status classifier with `caused_by` and attack-surface change, on **candidate A, B and C** via CLI (A = PASS, B = BLOCK) |
| **R2 Detection** | `scanners/` (incl. SARIF import, IaC rules), `validate/`, `scoring/` (CVSS, confidence, coverage, SLA) | Full scan of Atlas (+ Bandit SARIF imported) matching our ground truth G1–G12, with `needs_context` questions and a coverage report; A7 model review after 11 PM |
| **R3 Remediation & pipeline** | `remediate/`, `policy/`, `cli.py`, `report/` (SARIF/md), Dockerfile, `.github/workflows/ripple-pr.yml`, `scripts/e2e.sh` | Template patches + fix verifier running **Atlas's tests under Python 3.14** + regression tests + gate (modes, on_error, SLA) + pre-commit + PR-comment markdown + assessment-template report + Docker green |
| **R4 Frontend** | `code/web/` (React), API client | Findings list + detail (attack path, evidence, fix) + diff result (attack-surface change, context table) rendering real JSON |
| **R5 Data, memory & storytelling** | `code/samples/`, `code/eval/`, `memory/`, docs, diagram, deck, video | Atlas into `code/samples/atlas/`, `ground_truth.yaml`, candidate C/D patches, `ripple demo init` by 6 PM; memory (CSV precedent import with validation, fix memory, in-repo ledger, drift) by 11 PM; `docs/DECISIONS.md` (questions asked + answers) and docs from 1 AM |

Shared contracts frozen by **4:45 PM**: `Finding` (incl. `caused_by`, `origin`), `ContextItem`, `DiffResult` (incl.
`attack_surface`, `invalidated_decisions`), `ScanResult.coverage`, `GateResult`, `Decision` Pydantic models (in
`models.py`) + the REST API list below. The extra fields are cheap now and a refactor later (05 §6). R4 builds against **mock JSON fixtures** until the backend is ready, so nobody waits.

**API** (FastAPI): `GET /health` · `POST /api/repos` (zip/path) · `POST /api/scans {mode: full|diff, repo_id, base,
head | patch, scope, import_sarif}` · `GET /api/scans/{id}` (polled) · `GET /api/scans/{id}/findings?status=` ·
`GET /api/findings/{id}` · `GET /api/scans/{id}/context` · `POST /api/findings/{id}/fix` ·
`POST /api/fixes/{id}/verify` · `GET /api/scans/{id}/gate` · `POST /api/decisions` ·
`GET /api/findings/{id}/memory` · `POST /api/decisions/{id}/confirm` · `GET /api/review-queue` · `GET /api/audit` ·
`GET /api/scans/{id}/report?format=sarif|json|md`.

## 2. Timeline (Sat 4 PM → Sun 6 AM)
| Time | Milestone | Gate |
|---|---|---|
| 2:30–3:30 | Deep dive done (05 §0). **4:30 PM: team agrees the Atlas ground truth labels (03 §2)** and the LLM provider for A7 | Decisions + owner Q&A written in `docs/DECISIONS.md` |
| **4:00–4:45** | R3: skeleton repo, Dockerfile, `/health`, root `pytest.ini`, one passing test, **self-check green locally**. R1+R2: models.py contracts. R5: unzip Atlas to `code/samples/atlas/`, ground truth draft. R3: check `uv python install 3.14` + Atlas `uv sync` inside the image. R4: Vite app + mock fixtures | Container builds and answers on `/`; tests pass offline |
| 4:45–8:00 | Parallel build. R2 gets Semgrep running offline in the container **first** (arm64 check) | 8 PM: **Scenario A end-to-end via CLI** (JSON findings with evidence) |
| 8:00–11:00 | R1 planner + classifier (+ `caused_by`, attack-surface change, `--scope changed\|adaptive\|full`); R2 SARIF import + coverage; R3 fixes + verifier + gate modes + PR-comment markdown; R4 pages wired to the real API; R5 memory module (CSV import + validation, fix memory, drift) + candidate C/D patches + `ripple eval` skeleton | **11 PM checkpoint, all from the CLI: `scan --full` (with an imported SARIF), `scan --diff` producing the PR-comment markdown, gate result, and a first `ripple eval` run. A in UI.** Commit + merge to main. Run self-check (1st Actions run) |
| 11:00–2:00 | Integration: diff UI (attack-surface change, context table, attack path), memory UI + review queue, `ripple-pr.yml` on a real PR + `scripts/e2e.sh`; eval: three-way comparison, miss reasons, tunability, reproducibility header; run on 2–3 public repos we didn't write | **2 AM feature freeze.** Only 🟡 features done by now ship |

**CLI-first rule:** analysis logic lives only in the core package. CLI, API and UI are thin callers of the same
functions. A feature is "done" when it works from the CLI with evidence and a gate result. The UI then only renders
it. R4 keeps building against fixtures in parallel, so the UI isn't late; it just never holds up the analysis.
| 2:00–3:30 | Bug bash on the exact demo path, eval numbers → `EVALUATION.md`, README, diagram, docs, deck | Demo path runs 3× in a row from a fresh container |
| 2:30–3:30 | **Record the video (3–5 min, target 4:30)** (R5 + one presenter), upload unlisted, link into `artifacts/demo/DEMO.md`, push | Link on main by 3:45 |
| ~4:00 | **Self-check Actions run** on main. Fix only ❌ items | Green |
| 4:00–5:15 | Polish docs/deck. Delete placeholders and template checklist sections. Final README run-through from a **fresh clone** by someone who didn't write it | |
| **5:15** | **Final push. Stop coding.** | |
| 5:15–6:00 | Buffer. Verify on github.com that main has everything (DEMO link, deck, diagram) | Freeze 6:00 |

Rules: commit small and often to `main` (pull --rebase), one owner per directory, never force-push, and tag
`demo-ok` whenever the demo path works so there's always a known-good state to fall back to.

## 3. Docs to produce (where they go)
- `README.md`: template headings + dependency/licence table + "synthetic data" note + team roles.
- `docs/TECHNICAL.md`: problem understanding, design decisions, **context-selection strategy**, **finding-correlation
  approach**, remediation workflow, decision-memory design, policy, security of the tool, **known limitations**,
  **future enhancements** (most of it already drafted in 01/02, so adapt it).
- `docs/EVALUATION.md`: generated by the eval harness.
- `docs/BUSINESS_IMPACT.md`: from 03 §7.
- `docs/DECISIONS.md`: our key design decisions, **the questions we asked the problem owners and their answers**, the memory trust trade-off, and the guardrails list. They score how we attacked the problem, and a model reads the repo.
- `docs/PIPELINES.md`: the same Ripple step for GitHub Actions (shipped), Jenkins and GitLab (snippets).
- `docs/decision_memory/`: `schema.json`, `schema.sql`, README (deliverable #20). The module lives in `code/src`.
- `artifacts/arch/architecture.png` (+ `.svg`/`.md`): draw from 02 §2 in draw.io/Excalidraw. Include components, data
  flow, context retrieval, analysis flow, **security controls**, **both modes side by side**.
- `docs/CodeItOn_LT_Demo_UC10_Team49_2026.pptx` (content in §5).
- Decide whether `files2/` stays in the submission (it shows a design process) or is deleted at 5 AM. Recommendation:
  move the useful parts into `docs/` and delete `files2/` so judges see one clean set of docs.

## 4. Risk register
| Risk | Likelihood | Impact | Mitigation |
|---|---|---|---|
| Semgrep won't install/run offline in Docker (arm64, network calls) | Med | High | Check in the first hour. `--metrics=off`, vendored rules, version-check off. Fallback: Bandit + built-in AST rules (they're also our test backbone) |
| tree-sitter wheel issues | Low-Med | High | Python `ast` fallback for Python; regex-level fallback for JS |
| Atlas tests need Python 3.14, Ripple runs on 3.12 | High | High | Separate uv-managed 3.14 venv for the target, built at image build time; checked in hour 1; fallback verdict `PARTIAL (tests not runnable)` |
| We overfit to Atlas | Med | High | Rules are generic, Atlas knowledge lives only in `org.yaml`; generality run on 2–3 public repos + a tiny one (owners: "apps with 5 files") |
| Our ground truth disagrees with the organisers' hidden key | Med | Med | Every label has a written reason; `needs_context` where it depends on deployment; agree labels as a team at 4:30 |
| Our tool works only on our own sample | Med | High | From 11 PM, run `docker run … ripple scan` on 2–3 public repos we didn't write; fix crashes before features |
| Actions unavailable / slow for the real-PR demo | Low-Med | Med | `scripts/e2e.sh` runs the same steps locally; record that instead. Never merge the demo PR |
| Scope creep ("one more feature") | High | High | 05 §1 filter: no named user + test + demo/doc line → it doesn't get built |
| Frontend eats the night | High | Med | Fixed page list (no graph library, no pipeline page); mock fixtures; Tailwind + a component kit; no design bikeshedding |
| Integration hell at 1 AM | High | High | Contracts frozen at 4:45. 8 PM and 11 PM integration checkpoints are mandatory |
| Tests flaky or need network | Med | Med | MockLLM with recorded responses (A7 too); no OSV calls in tests; Atlas read from local files |
| App slow to start (index at boot) | Low | High | Lazy indexing on scan request; startup < 5 s |
| Pytest collects the sample repo's tests | High if forgotten | Med | `testpaths=code/test`, `norecursedirs=samples` (covers `code/samples/`) |
| GitHub push protection blocks Atlas's fake keys (`PARTNER_CLIENT_KEY`, demo tokens) | Med | Med | They're the organisers' documented fictional values; if blocked, mark them allowed in the push-protection prompt or keep the zip and unpack at build time |
| Demo-day crash | Low | High | Recorded backup, `demo-ok` tag, demo uses pre-built scenarios |
| Running out of time for docs/video | High | High | R5 owns docs from 1 AM; video by 3:30 AM, non-negotiable |

## 5. Deck content (template has 4 pitch slides + an AI metrics slide; delete the guidance slide)
1. **Cover**: Ripple · UC10 · Team 49 · "See the security ripple of every change, before it merges."
2. **Opportunity**: Who: developers + AppSec reviewers + platform teams. What breaks (the owner's words): vulnerabilities
   found after production by ever-better model scans, a 2-day fix SLA for highs with escalation, context-free findings,
   lost knowledge of how things were fixed. Evidence: *from the supplied data*: Bandit's raw output on Atlas vs what is
   actionable; 2 of 8 historical records were false positives and 2 needed context. Leadership takeaway: "Without change-aware
   context, AI-accelerated delivery multiplies unvalidated findings and late fixes."
3. **Solution** (3 capabilities = 3 demo beats): **Detect/Understand**: full + diff with adaptive context, the
   7-status impact, the attack-surface change and the line that caused each risk, on top of the scanners you already
   run (SARIF in). **Decide/Assist**: evidence-based severity/confidence + governed decision memory with assumption
   re-validation and drift detection. **Act/Demonstrate**: verified fix with a regression test the team keeps + a
   policy gate in a real pipeline, rolled out observe → warn → block. Differentiator: "finds risk the change
   *exposed* even when the vulnerable line didn't change; an old exception can never quietly cover changed code."
4. **Value**: three measured numbers (e.g., **"x% fewer non-actionable findings"** vs raw scanners · **"y s diff
   feedback vs full scan z s, reading 7% of files"** · **"100% of seeded change-related vulns classified correctly
   (n=…)"**), each labelled measured/estimated with sample size. End with one leadership ask: "pilot on one team's
   repo: 2 weeks observe, 2 weeks warn, then block for change-related critical/high only; success = reviewer-confirmed
   rate of flagged findings, median PR scan time, blocks overridden."
5. **Their four concerns, answered** (scale · data quality · "100%" · guardrails), from 05 §0, one line each.
6. **AI usage & metrics**: tools/models used, tasks delegated, % AI-assisted, tokens/credits (screenshots), task
   count, average iterations. **Collect these during the night.**

## 6. Likely jury questions (prepare a one-line answer each)
- *How is diff mode different from just filtering a full scan?* → We scan only S (bounded, stats shown) on both B and
  H, and we compute exploitability deltas, so we find **exposed** risk a filter can't see.
- *How do you know the context you picked was the right context?* → `used_by_findings` links: the decisive evidence
  for each verdict came from the selected items. Pruned items are listed with reasons. Recall on the ground truth.
- *What if the call graph is wrong?* → Resolution confidence is recorded. Unresolved calls widen the scope (fail
  open toward more context, never toward hiding findings).
- *Couldn't memory hide a real vuln?* → It can't resolve anything. It only proposes. Assumptions are re-checked.
  Expired/conflicting/out-of-scope cases go to review. Four-eyes on high/critical risk acceptance.
- *Why trust the severity?* → Contextual CVSS with the vector shown, derived from evidence.
- *What happens offline/without an LLM?* → Everything works. The LLM adds explanations, patch drafts and (optionally) extra candidate findings from the bounded context; the coverage report says when model review didn't run.
- *Can you guarantee 100% security?* → No tool can, and we won't claim it. We guarantee no silent pass: errors fail closed on change-related critical/high paths, and the coverage report shows what wasn't analysed.
- *Do you trust memory or re-verify everything?* → Neither extreme: memory never changes a status; its assumptions are re-checked by machine on every scan; humans re-review only when one fails, expires or is out of scope.
- *How does this run across an org?* → One container step in the existing pipeline + a pre-commit hook; decisions live in the repo and are reviewed like code; org-wide knowledge = a shared packs/decisions repo.
- *AI-generated code?* → Provenance is metadata only. A test proves identical results.
- *Scalability?* → Per-commit cached index, scoped diff scans (seconds), stateless scan workers. The CLI runs in any CI.
- *False negatives?* → Missed items are reported in EVALUATION.md honestly, with the reason (e.g., dynamic dispatch).
- *Is your tool secure?* → Non-root, sandboxed test execution, zip-slip-safe upload, secrets redacted before LLM
  calls, LLM output untrusted, self-scan passes.
- *Why not Semgrep Pro/CodeQL?* → Licensing/cost. And Pro's cross-file analysis doesn't run on diff-aware scans; our
  context planner is built specifically for the diff case. **And you don't have to choose: Ripple imports their SARIF.**
- *We already have Checkmarx/Fortify. Why this?* → Keep them. Ripple adds change impact, context validation and
  governed memory on top of any SARIF-producing scanner.
- *Our code uses in-house auth libraries.* → Add them to `org.yaml` (3 lines); every verdict that relied on it cites
  the line. Show it live.
- *What if your tool fails in CI?* → `on_error` in policy decides (warn by default, block if you want fail-closed);
  it's always stated in the PR comment, never a silent pass.
- *Java/Spring?* → Language = tree-sitter grammar + framework pack. Python, Terraform, Dockerfile and compose ship today (the languages in Atlas); a Spring pack is future work, and the coverage report says what was analysed.
- *What if a PR changes the code behind an approved exception?* → Decision drift: assumptions re-run; if one fails,
  the exception is suspended and the finding goes back to review.

## 7. Tonight's prep checklist (no product code)
- [ ] Every member: accept the org invite, clone the repo, push `ACCESS_CHECK.md` with their name.
- [x] Sample repo arrived (Atlas zip in `docs/Data and FAQs/`).
- [ ] Every laptop: VS Code, Python **3.12** (in addition to 3.14; use `uv` or pyenv), Node 22 LTS, Docker running,
      Git, Chrome, an AI coding agent connected, screen recorder. Optional: Ollama + a small coder model.
- [ ] `docker pull python:3.12-slim node:22-slim` (saves venue Wi-Fi).
- [ ] Each member reads 00 → 01 → 05 → 02 (≈40 min) and their role's section; R1 reads 02 §3.2/3.6/3.7 twice.
- [ ] Read up (15 min each): Semgrep rule syntax + taint mode; tree-sitter Python bindings query API; SARIF 2.1.0
      minimal structure (read *and* write); CVSS 3.1 base formula; FastAPI StaticFiles; GitHub Actions PR comments
      with `GITHUB_TOKEN` and line-anchored review comments.
- [ ] Decide team name + presenters (2–3 people for the finals).
- [ ] Sleep. The overnight build is 14 hours.
