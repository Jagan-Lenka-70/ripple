# 00 · Rules, scoring and hard constraints (read this first)

Team **T49** · Use case **UC10 – Adaptive Context-Aware Vulnerability Detection and Remediation**
Repo: `ewfx/codeiton26-uc10-t49` · Members: saksham-seth, Tummala-Dinesh, SM-247, Jagan-Lenka-70, divyanshkhurana06

Sources read: `USE_CASE.md`, the problem statement PDF (5 pages), the FAQ, `README.md` template, `Dockerfile` placeholder,
`.github/scripts/self-check.sh`, the deck template (6 slides + speaker notes), the participant guide, the help repo
README and every help issue (#1–#9).

---

## 1. Scoring (from the PDF + FAQ Q17)

| # | Criterion | Weight | What actually earns it |
|---|---|---|---|
| 1 | Detection & validation effectiveness (accuracy, coverage, severity/confidence quality) | **25%** | Catch the seeded vulns in *their* sample repo, few false positives, severity/confidence that are defensible, not guessed |
| 2 | Adaptive context selection (relevant context retrieval for diffs, clear rationale) | **20%** | Diff mode pulls the *right* unchanged code/config/IaC/tests and says **why** for each item |
| 3 | Diff-based impact analysis (change-related vs pre-existing) | **15%** | The 7 statuses, correctly assigned |
| 4 | Remediation quality & validation (practical, correct, **fix verification**) | **15%** | Patch + proof the vuln is gone + proof tests still pass |
| 5 | Technical execution & performance (reliability, architecture, scalability) | 10% | Builds, runs, fast, clean architecture |
| 6 | Explainability & developer experience (clarity, actionability, traceability) | 10% | Every finding readable in 10 seconds; audit trail |
| 7 | Innovation & optional operationalization (novel reasoning, CI/CD) | 5% | CI gate, PR comment, SARIF |
| ★ | **Bonus:** decision-memory quality, **reachability analysis**, **multi-language** support | — | Cheap wins if planned in from the start |

**Diff mode alone (criteria 2 + 3) = 35%.** Together with detection, 60% of the score is "find it, and say correctly
whether this change caused it". UI polish is not a criterion on its own. It counts only through explainability (10%).

Separate, automated "artifact" checks (from the template README): README completeness, tests present and passing,
Dockerfile builds, app answers HTTP, architecture diagram, demo link, deck.

## 2. Mandatory things (we can't skip any of these)

### Two analysis modes (core req 1–3)
- **Full-repo**: whole codebase + dependencies + configuration + infrastructure definitions (IaC).
- **Diff-based**: start from changed files/lines, then *retrieve enough unchanged context* (enclosing functions,
  callers/callees, data-flow paths, authz controls, dependencies, config, tests, API contracts, IaC).
- ❗ **Constraint:** diff mode must show *intelligent context expansion*: **not diff-only, and not an unrestricted full
  scan.** We need to show we read a *small, chosen* part of the repo and explain each choice.

### Three scenarios + end-to-end flow
- **A – Full repo:** ingest sample repo → find and prioritize the seeded vulns → **show the evidence and context for each**
  → remediation guidance/patch/auto-fix for **at least one**.
- **B – Diff:** accept a patch, commit or PR diff **plus** the repo → start from changed lines → pull in unchanged
  context → **explain why each piece of context was selected** → find introduced/modified/exposed issues → **keep
  change-related separate from unrelated pre-existing ones**.
- **C – Decision reuse:** an engineer categorises a finding with comments/evidence → a later change has a similar
  pattern → retrieve the earlier decision as evidence → **show whether it seems to apply** → **the engineer must confirm
  before it is resolved** → **keep both the original and the new decision** (traceability).
- **E2E:** code submission → build-time scan → detection → developer feedback → remediation → **successful deployment**.

### Finding output (Appendix: "Required Finding Output")
Every finding must carry: **vulnerability type, severity, confidence, file + code location, supporting context,
status, evidence for the decision, recommended remediation.**

### The 7 statuses (core req 5)
`newly introduced` · `modified` · `exposed by the change` · `pre-existing but relevant` ·
`pre-existing and unrelated` · `resolved` · `likely non-actionable`

### Other core requirements
- (4) Detect → **validate** → classify → prioritize using **severity, confidence, exploitability, evidence**.
- (6) Location + context + explanation + remediation/patch. **Demo ≥1 fix AND verify it removes the vuln without
  breaking expected behaviour** (i.e., run tests).
- (7) Treat **AI-written and human-written code the same**.
- (8) Cut false positives by validating findings.
- (9) **Policy enforcement: block promotion of builds with critical/high vulns.** (This is core, not optional; FAQ Q11.)
- (10) **Decision memory**: dispositions, comments, evidence, **applicable scope**, **review validity (expiry)**. Raise
  the finding again, compare it with the old decision, categorise it. **Never auto-suppress on similarity alone.**
  **Send expired, conflicting or out-of-scope evidence to human review.**
- (11) Traceability + reporting for vulns, remediation actions, **compliance requirements**.
- (12) **Real-time developer feedback inside their workflow** (core, not optional).

### Constraints
- Synthetic/sample data only. No real Wells Fargo code/data. No confidential repos or prod systems.
- Prefer open source; **document every dependency and its licence** (README + FAQ).
- **Internet and hosted models may be restricted → we need a local/offline fallback path.** (Design decision: the
  engine is deterministic and works offline. The LLM is an optional extra.)
- No auto-suppression based on similarity or past acceptance.

## 3. Submission deliverables. Two lists, and we must meet both

**Problem-statement list (items 13–20):**
1. Working prototype, both modes.
2. Source with clear structure + build/deploy/run instructions.
3. **Architecture diagram** showing: components, data flow, **context-retrieval approach**, analysis flow, **security
   controls**, and **how the two modes differ**. (It must show all six of these.)
4. **Technical documentation**: problem understanding, design decisions, context-selection strategy,
   **finding-correlation approach**, remediation workflow, **known limitations**, **future enhancements**.
5. **Evaluation results for both scenarios**: detected / expected / missed / non-actionable, **execution time**,
   remediation outcomes. → we need an eval harness and ground truth.
6. Demo video covering both modes, diff context selection, evidence, remediation, **business value**.
7. **Business impact summary**: detection quality, developer effort, feedback time, security risk.
8. **Decision memory artifact**: a reusable schema/module (ship a JSON Schema + SQL DDL + Python module).

**Hackathon-repo list:**
| Item | Rule |
|---|---|
| `README.md` | Our own; keep the headings: Problem, Solution, Architecture, How to run, Tech stack, Security, Team (roles). Delete the template's "Must-have files" and "Submission checklist" sections |
| Code | `code/src`. Tests in `code/test`, **pass offline** (mock LLM; tests that need internet count as *inconclusive*, not passed) |
| `Dockerfile` | Repo root or `code/`. Builds from a fresh clone (commit every file it COPYs). Test tool installed in the image. App on **0.0.0.0**, `EXPOSE` its port. Must start with only the `.env.example` values. Nice to have: non-root `USER`, `HEALTHCHECK`, `GET /health`, small image, `.dockerignore` |
| `artifacts/arch/` | PNG/SVG diagram (+ optional md). Delete its README placeholder |
| `artifacts/demo/DEMO.md` | Unlisted YouTube/Loom link (not Google Drive). Delete `artifacts/demo/README.md` |
| Deck | Copy the template to `docs/CodeItOn_LT_Demo_UC10_Team49_2026.pptx` (do not edit the template copy). Fill every `[placeholder]`, **delete the guidance slide**, fill in the **AI Usage & Metrics** slide |
| `.env.example` | Every variable, dummy values only |
| `submission.yaml` | **Do not touch** |
| `docs/Data and FAQs/`, `docs/Use case/` | **Do not edit**. Organiser material |
| Placeholders | Delete `code/src/README.md`, `code/test/README.md` (a test dir containing only the placeholder scores 0 on `tests_present`), and the artifacts READMEs |

## 4. How the automated checker works (from `self-check.sh`): design around it

1. It finds the Dockerfile at `Dockerfile`, `code/Dockerfile`, … The Docker build **has internet** (help issue #9).
2. **Test runner choice:** if *any* `test_*.py` / `*_test.py` exists **anywhere in the repo**, it runs
   `docker run --network=none <image> python -m pytest -q -p no:cacheprovider` **from the image's WORKDIR**.
   - ⚠️ So: WORKDIR must be where pytest finds `code/test` → add a root `pytest.ini`/`pyproject` with
     `testpaths = code/test` and `pythonpath = code/src`, and COPY it into the image.
   - ⚠️ Our **vulnerable sample repo will contain its own `test_*.py` files.** Exclude it from collection
     (`testpaths` + `norecursedirs = samples`), or the run picks up the wrong tests.
   - ⚠️ Python wins over npm here. React tests won't run unless they are wrapped. That's fine: keep the tests in Python.
3. It starts the container with `--env-file .env.example` and curls **`/`** (any HTTP code except 000 counts), trying
   the EXPOSEd port, then 8080/8000/3000/5000, for up to 60 s. → Serve the UI (or a redirect) at `/` and start in
   well under 60 s. **No model download or full index build at startup.**
4. Warnings: README still template, no `.env.example`, `.env` committed (that one is an error), no diagram, no demo link.
5. In the human review, **the problem owners clone and run it themselves**. The README must work for a first-timer.

## 5. Time and freeze
- Sat 2:00–2:30 rooms · 2:30–3:30 **problem deep dive (ask our questions here)** · **4:00 PM build starts** ·
  **Sun 6:00 AM freeze, no grace period** (the demo link counts too).
- Only `main` is evaluated. Branches are fine, but merge early.
- Run the self-check after big merges and **around 4:00 AM**. It is manual-only (workflow_dispatch) and limited by
  org Actions minutes, so don't spam it. Run `bash .github/scripts/self-check.sh` locally instead (we have Docker).

## 6. Conflicts and gaps in the material: resolve these on the day

| Issue | What we found | What we do |
|---|---|---|
| **Sample repo / datasets missing** | The PDF promises a sample repo zip "in Raw Data folder", scan reports, TP/FP findings and reviewed-findings data. **None of it is in our repo** (checked locally and on GitHub; last organiser commit 3 Dec 18:47Z). `Data and FAQs/README.md` has an empty table | Ask in the help repo **today** (draft below). Plan to **build our own synthetic sample repo** anyway. The design must handle *any* repo they drop in |
| **Demo length** | PDF: 5–10 min · Guide + help README: 3–5 min · `DEMO.md` comment: 2–3 min · Finalist pitch: 2 min deck + 2 min live demo + 1 min Q&A | Organisers restated **3–5 min** on 5 Dec → target **4:30** (was: ~5:00, meets both "3–5" and "5–10"), plus a tight 2-min live demo path for the finals |
| Pushing ACCESS_CHECK.md | Guide asks each member to push `ACCESS_CHECK.md`. Our repo has none yet | Each member: clone, add their name, push **today** |
| Hidden evaluation repo? | Unclear whether judges run our tool on *their* repo | Ask the mentor. Design for generality (any Python/JS/Java repo), never hard-code to our sample |

**Draft help-repo issue (post it yourself from your account):**
> Title: [UC10 / t49] Sample repository zip and datasets not in repo
> Hi, team t49 (uc10), GitHub user saksham-seth. The UC10 problem statement says a sample repository zip is provided "in
> Raw Data folder", along with sample scan reports, TP/FP findings and synthetic reviewed findings. Our repo only has
> the FAQ and an empty `Data and FAQs/README.md` table. Will these be added before the event, or should we generate our
> own synthetic data? Thanks!

## 7. Questions for the mentor / problem owner (2:30–3:30 deep dive)
1. Will detection be scored on **their** sample repo (and will the judges run our tool on it), or on ours?
2. Which languages are in their sample repo? (This decides how much multi-language work we do for the bonus.)
3. Is internet/a hosted LLM available at the venue for the live demo, or must the demo be fully offline?
4. For "successful deployment" in the E2E flow, is building and tagging the image after the gate passes acceptable?
5. Are they expecting the "exposed by the change" status to cover auth/config/IaC changes, not only code-path changes?
   (Confirms that our headline feature is what they want.)
6. Do they want SARIF / GitHub code-scanning compatibility, or is their CI something else (Jenkins/Azure DevOps)?
7. For decision memory, do they expect four-eyes approval for risk acceptance? (Bank practice. We plan to model it.)
8. **Adoption questions (they shape our pitch, and they show we think like their engineers):** which scanners do
   teams run today, and do they emit SARIF? Is Java/Spring the main stack? Do teams use in-house auth/sanitising
   libraries that generic scanners don't recognise? How are security exceptions approved and tracked today?
9. Is a real GitHub Actions run in our repo acceptable as the E2E demo (with a local script as the fallback)?

**Feature filter for the night (05 §1):** a feature is built only if it has a named user and moment, moves a scored
criterion, has a test plus a demo beat or doc line, and can be finished in its slot. Otherwise it isn't built.

## 8. Behavioural rules for the night
- Every member must be able to **explain the code and design to the jury**. AI-written code must be understood.
- Never paste secrets/keys into AI tools. LLM keys only in `.env`.
- List every dependency + licence in the README.
- **Track AI usage for the deck's "AI Usage & Metrics" slide**: tools/models, % AI-assisted, token/credit consumption,
  task count, average iterations, **with usage-page screenshots**. Nominate one person to screenshot usage pages at
  ~11 PM and ~4 AM.
- No real data, ever. All sample data must be obviously synthetic (fake names, `example.com`, keys like
  `AKIAEXAMPLE…`). Seeded "secrets" must be fake but still match scanner patterns. Note this in the README so it is
  not mistaken for a leak. ⚠️ GitHub push protection may block realistic-looking secret patterns. Use
  documented example values (e.g., `AKIAIOSFODNN7EXAMPLE`) or assemble them at runtime.
- **Build at the event only.** Today is for research, design and setup (tools installed, Docker working,
  ACCESS_CHECK pushed). We don't commit pre-written product code.
