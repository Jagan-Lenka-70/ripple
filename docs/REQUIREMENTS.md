# Problem statement and FAQ, line by line

Each line of the UC10 problem statement and of the FAQ, what Ripple does about it, and where to see it.
"Walkthrough" means `python -m ripple walkthrough --all`: each step runs the engine on the bundled sample and lists
the checks it made. The website (`http://localhost:8080`) runs the same engine on a sample or on an uploaded repository.

Status: **met**, **partly** (what is missing is stated), or **not done**.

## Mandatory scenarios

| Scenario | Status | What Ripple does | See it |
|---|---|---|---|
| A. Full-repository analysis: ingest a complete sample repository, prioritise seeded vulnerabilities, show evidence and context, give a remediation for at least one | met | Scans code, dependencies, configuration and infrastructure of the Atlas sample. 16 of 16 labelled conditions reported with the expected verdict. Each finding has a CVSS score, confidence, priority, evidence and a remediation | Walkthrough step 1 · `docs/EVALUATION.md` |
| B. Diff-based, context-aware analysis: start from changed lines, retrieve unchanged context, explain why, separate change-related from pre-existing | met | Reads 11 of 48 files for candidate B, with a reason for each item. Three findings are marked newly introduced with the changed line that caused them; pre-existing ones are listed apart and do not block | Walkthrough step 2 · Review screen |
| C. Reuse of a previous engineering decision: record a decision, detect a similar pattern later, show whether the decision applies, require confirmation, keep both decisions | met | Decisions D1 to D4 with owner (D5 stores a verified fix), rationale, validity and a machine-checked assumption. A later change brings D1 back as "likely applicable"; an engineer confirms; a new linked record is written and the original stays | Walkthrough step 4 · Decision memory screen |
| End-to-end workflow: submission, build-time scan, detection, feedback, remediation, deployment | met | Candidate B is blocked, the review comment and SARIF are produced, two fixes are verified and applied, the corrected change passes the gate, the corrected service starts and answers | Walkthrough step 5 · `scripts/e2e.sh` · `.github/workflows/ripple-pr.yml` |

## Core requirements

| # | Requirement | Status | What Ripple does | See it |
|---|---|---|---|---|
| 1 | Two analysis modes | met | `full_scan` and `diff_scan` in one engine | Walkthrough steps 1, 2 |
| 2 | Full mode covers code, dependencies, configuration, infrastructure | met | Python rules, API rules, dependency check (pip, Maven, Gradle, npm, system packages), Terraform, Dockerfile, compose | Walkthrough step 1 |
| 3 | Diff mode adapts its scope: enclosing functions, callers and callees, data flow, authorisation, dependencies, configuration, tests, API contracts, infrastructure | met | The context planner picks items of these kinds within a budget of 40 items and 3000 lines; each item has a reason and pruned items are listed | Walkthrough step 2 · `code/src/ripple/context.py` |
| 4 | Detect, validate, classify, prioritise with severity, confidence, exploitability, evidence | met | CVSS 3.1 from the formula, confidence from named factors, reachability and guards, priority P0 to P3 with a fix-by date | Walkthrough step 1 · finding drawer in the Review screen |
| 5 | Seven statuses | met | newly introduced, modified, exposed by the change, pre-existing relevant, pre-existing unrelated, resolved, likely non-actionable. 14 of 14 expected statuses on 7 patches | Walkthrough steps 2, 8 |
| 6 | Location, context, explanation, remediation or patch; one remediation verified | met | Fix verifier: re-scan, the repository's own tests, and a generated regression test that fails before and passes after | Walkthrough step 3 |
| 7 | Same analysis for developer-written and AI-assisted code | met | Provenance is recorded and never scored; the same 17 findings come out identical either way | Walkthrough step 7 |
| 8 | Minimise false positives | met | Findings are validated (reachable, input-controlled, already guarded). 3 of 3 false-alarm traps are kept, explained and marked non-actionable. Where the answer depends on deployment, Ripple asks one question | Walkthrough step 1 |
| 9 | Policy enforcement stops builds with critical or high findings | met | Two gates. The PR gate (modes observe, warn, block) blocks what the change caused and reports pre-existing findings. The release gate (`ripple scan --release`) checks the whole build and blocks promotion on any critical/high without a fix or an approved exception. Exit status 1 on BLOCK | Walkthrough step 1 (release check) and step 5 · `scripts/e2e.sh` step 5b · `code/src/ripple/policy_default.yaml` |
| 10 | Decision memory: dispositions, comments, evidence, scope, validity; raise again and compare; no automatic suppression; expired, conflicting or out-of-scope evidence to human review | met | Append-only, hash-chained records. The engineer can attach a ticket, link, test or control id. Drift suspends a decision when its assumption breaks. A conflicting match cannot be reused | Walkthrough step 4 · `code/schemas/decision-record.schema.json` |
| 11 | Traceability and reporting | met | Audit log with a verified hash chain; reports as review comment, SARIF 2.1.0, JSON and an assessment worksheet; CWE references on the findings | Audit screen · Walkthrough step 5 |
| 12 | Real-time feedback in the developer's workflow | met | The staged change is checked in about a second (0.5 s on a laptop, 1.4 s inside the container), after `git add` and before the commit exists; the VS Code extension shows the same check in the editor; the same check runs on the pull request | Walkthrough step 6 · `docs/PRECOMMIT.md` |

## Submission requirements

| # | Requirement | Status | Where |
|---|---|---|---|
| 13 | Working prototype with both modes | met | `docker run -p 8080:8080 ripple`: upload a repository or pick a sample, analyse it or a diff |
| 14 | Source code with structure, build, deployment and run instructions | met | `README.md`, section "How to run"; `Dockerfile` |
| 15 | Architecture diagram: components, data flow, context retrieval, analysis flow, security controls, how the modes differ | met | `artifacts/arch/architecture.png`, `artifacts/arch/ARCHITECTURE.md` |
| 16 | Technical documentation: problem, design decisions, context selection, finding correlation, remediation workflow, limitations, future enhancements | met | `README.md` (problem, limitations, future enhancements), `docs/DECISIONS.md` (design decisions; remediation workflow in 2.9), `artifacts/arch/ARCHITECTURE.md` (context retrieval, finding correlation, analysis flow) |
| 17 | Evaluation results for both scenarios: detected, expected, missed, non-actionable, time, remediation outcomes | met | `docs/EVALUATION.md`; public code Ripple had not seen: `docs/EXTERNAL_EVAL.md`; Walkthrough step 8 |
| 18 | A 5 to 10 minute demo | **not done** | The video is not recorded yet. The link goes in `artifacts/demo/DEMO.md`, which also holds the run-sheet |
| 19 | Business impact summary | met | `docs/BUSINESS_IMPACT.md` |
| 20 | Decision memory artifact: reusable schema or module | met | `code/schemas/decision-record.schema.json`, `code/src/ripple/memory.py`, `python -m ripple memory schema` |

## Constraints and guidelines

| Constraint | Status | How |
|---|---|---|
| Synthetic or sample data only | met | Bundled samples only, plus what a user uploads to their own instance. The API reads no other path, and it does not execute uploaded code |
| Open-source components; dependencies and licences documented | met | `README.md`, section "Tech stack" |
| No access to confidential repositories or production systems | met | No network call at scan time; tests run with the network off |
| Local or fallback demonstration path | met | Everything runs offline in one container or from the command line. The local model is optional and off by default |
| Intelligent context expansion, not diff-only and not an unrestricted full scan | met | Walkthrough step 2 shows files read against files changed and files in the repository |
| No automatic suppression on similarity or history | met | A finding with an earlier decision is still listed; reuse needs a named engineer and a comment |

## Appendix: required finding output

Vulnerability type, severity, confidence, file and line, supporting context, status, evidence and recommended
remediation are on every finding. Walkthrough step 1 counts them (17 of 17 on the sample).

## FAQ

| Question | Status | Answer in Ripple |
|---|---|---|
| Q1 core problem | met | Shift-left: the staged change, then the pull request |
| Q2 mandatory modes | met | Core requirements 1 and 2 |
| Q3 diff-only is not acceptable; explain why each piece of context was selected | met | Core requirement 3; every context item carries its reason |
| Q4 scenarios A, B, C and the end-to-end workflow | met | Mandatory scenarios above |
| Q5 classification and the seven statuses | met | Core requirements 4 and 5 |
| Q6 content of each finding | met | Appendix above |
| Q7 remediation, with the fix verified | met | Core requirement 6 |
| Q8 decision memory | met | Core requirement 10; original and later decisions are both kept |
| Q9 no automatic suppression; an engineer confirms; expired, conflicting or out-of-scope evidence to review | met | Core requirement 10 |
| Q10 AI-generated code treated the same | met | Core requirement 7 |
| Q11 policy enforcement is core; wider CI/CD is optional; real-time feedback is core | met | Gate and staged check are built and tested. The GitHub Actions workflow ran on pull request 5 of this repository (gate PASS, SARIF artifact); GitLab, Jenkins and Azure DevOps are examples in `docs/PIPELINES.md`: a test runs their scan commands in a local git repository (`code/test/test_pipeline_examples.py`); we have not run those platforms |
| Q12 data provided | met | The Atlas sample and its historical findings, which are imported as precedents: shown, never applied. Results from another scanner come in as SARIF |
| Q13 no real or confidential data | met | Constraints above |
| Q14 restricted internet or hosted models | met | Constraints above |
| Q15 open source, licences documented | met | Constraints above |
| Q16 what to submit | partly | Everything except the demo video (submission requirement 18) |
| Q17 scoring and bonus | partly | Decision memory and reachability analysis are built. Multi-language: Python has data flow and reachability; JavaScript, TypeScript, Java, Go and C# have statement rules plus routes, guards, request input and callers one call deep; dependency manifests for pip, Maven, Gradle and npm are read; any other language comes in through imported SARIF. The non-Python rules were tested on our own sample (`code/samples/polyglot`) and a reviewer's test files, not on public code |
| Q19 reference code | met | `code/samples/atlas` is the organisers' sample, unmodified |

## Optional enhancements

| Item | Status |
|---|---|
| CI/CD integration, pull-request comments, build gates, policy as code | run on GitHub Actions (pull request 5). For GitLab CI, Jenkins and Azure DevOps the scan commands of each example are run by a test in a local git repository; the platforms themselves were not run |
| Audit reporting, automated patch generation, security test generation, fix validation, multi-scanner correlation | built |
| IDE feedback | built: a VS Code extension that checks the staged change each time it is updated (`docs/IDE.md`). Run in VS Code 1.90.2 on macOS, loaded from source. A packaged `.vsix` is included and installs with `code --install-extension`; we did not get a window running from the installed copy |
| Dashboards, trend analysis | built: the Trends screen, from the scans saved on the instance (`/api/trends`) |

## What to keep in mind when reading "met"

- The labels behind the Atlas numbers are our own, and the rules were written while studying Atlas.
  `docs/EXTERNAL_EVAL.md` reports the runs on public code, including a first run where 24% of findings were true.
- Cross-site scripting is found only where request text is wrapped in `mark_safe()`/`Markup()`. There is no rule for XML external entities, CSRF, mass assignment, rate limits or
  business-logic errors (`README.md`, "Known limitations").
