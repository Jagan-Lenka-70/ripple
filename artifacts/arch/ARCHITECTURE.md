# Ripple architecture

![Ripple architecture](architecture.png)

Source for the diagram: [`architecture.svg`](architecture.svg). The repository layout is at the end of this file; commands are in the [`README`](../../README.md).

## Components and data flow
| Step | Module | What it does |
|---|---|---|
| Entry | `cli.py`, `api.py` + `web/`, `code/hooks/`, `.github/workflows/ripple-pr.yml` | One engine behind the command line, the pre-commit hook, the pull-request workflow and the UI |
| 1. Index | `index.py`, `packs/`, organisation pack | Files, functions, call graph, routes and their authorisation level; sinks and guards are YAML, not code |
| 2. Scope | `engine.py`, `diffmode.py`, `context.py` | Full scan, or a diff scan whose scope is chosen by the context planner |
| 3. Detect | `scanners/`, `correlate.py` | Ripple's rules, Bandit and imported SARIF produce candidates; duplicates are merged |
| 4. Judge | `validate.py`, `scoring.py`, `classify.py` | Reachability and guards; CVSS 3.1, confidence, priority; the seven statuses and what caused each |
| 5. Act | `remediate.py`, `memory.py` + `ledger.py`, `policy.py` | Verified fix; decision memory with drift; the gate |
| Output | `reports.py`, `review.py`, `store.py` | Review comment, SARIF, JSON, assessment worksheet, reviewer summary, saved scans |
| Learn loop | `learn.py`, `structure.py`, `.ripple/org.yaml` | Writes the repository's own guards, wrappers and library sinks to a profile that every scan loads |

## How the two modes differ
| | Full-repository scan | Diff scan |
|---|---|---|
| Input | A repository | A repository plus a patch, a staged change or two revisions |
| Scope | Every file | The changed lines plus the context the planner selects (budget: 40 items, 3,000 lines) |
| Output | Findings with evidence; cached as the baseline | Findings related to the change, each with one of seven statuses and the changed line that caused it |
| Unrelated findings | All listed | Taken from the cached baseline, not re-analysed |
| Gate | Reports | Blocks only what the change introduced, modified or exposed |

## The learn loop
A scanner usually misses a weakness because it does not know the repository's own names. `ripple learn` writes
those names to a profile, `.ripple/org.yaml`, which the index loads on every scan.

- A finding made late (a penetration test, another scanner, a review, given as SARIF or CSV) becomes a sink entry
  only if Ripple then reports that finding itself. The next commit with the same mistake is blocked.
- A guard, or a label from the optional local model, is written as proposed. It has no effect until a person
  approves it by name.

Walk-through with real output: [`docs/LEARN.md`](../../docs/LEARN.md).

## The optional local model
Off by default (`LLM_PROVIDER=none`). With a local OpenAI-compatible server (LM Studio or Ollama, for example
with a Qwen model) it is used in two places:

- **Triage of unsettled findings** (`model_review.py`; `POST /api/scans/{id}/model-review`, called by the UI after
  each analysis). The model is asked only when the detectors could not settle a finding: another detector
  reports it and Ripple judged it not exploitable (a disagreement), or neither can answer without deployment or
  design context, or an earlier decision no longer applies cleanly. At most six findings per run. The CVSS score
  decides who needs a person: 4.0 or higher always. The model can only add suspicion: below 4.0 a "likely real"
  answer sends the finding to a person, and a "not real" answer changes nothing. The model does not see Ripple's
  verdict or the comments in the code. The measurements behind these rules are in `docs/MODEL_EVAL.md`.
- **Sink labels** (`ripple learn --model`). It proposes labels for library calls that no list names. They are
  written as `proposed` and need approval by name.

It never scans the repository, its output is not stored, and it cannot change a status, a score, a decision or
the gate. The routing only says who has to look; the finding stays in the report either way. Without a model every result is the same. The automated tests use recorded replies. One live run, with
Qwen 3.5 9B in LM Studio, is described in `docs/LEARN.md`.

## Context-retrieval approach
The planner starts from the changed hunks and expands outwards only along relations that can change security impact:
the enclosing function, its callers up to the entry points, its callees, the authorisation guard and sibling routes,
configuration, API contracts, tests and requirement documents. Each selected item records why it was read; items it
considered and dropped are listed as pruned with the reason. A diff-only scan and an unrestricted full scan are both
avoided, and the evaluation compares the three strategies on the same patches (`docs/EVALUATION.md`).

## Languages
| Language | What Ripple reads |
|---|---|
| Python | Call graph and data flow: a finding says whether a request reaches it and with which value |
| JavaScript, TypeScript (Express-style routes), Java (Spring mappings), Go (net/http, gin, echo, chi), C# (controller attributes, minimal API) | Statement rules; routes and their guards; request values used in a handler; callers one call deep, by name. A route without the guard of its sibling routes is reported. No data flow across calls |
| Any other | Not analysed, and reported as such; findings come in through imported SARIF |

Everything after detection (status, score, gate, decision memory, reports) is the same for every language. Proposed
fixes with verification exist for Python only. The code is `scanners/pattern_rules.py`.

## Finding correlation
Ripple's own rules, Bandit and any imported SARIF file can report the same issue. Two results are treated as one
finding when they are in the same file and rule family and sit within three lines of each other or in the same
function. Ripple's own result stays the primary one because it carries the most evidence; the others add their
tool name and their evidence. A finding that two tools agree on gets a higher confidence. In diff mode a finding
is matched between the base and the changed code by a fingerprint that does not depend on line numbers, so moved
code is not reported as new.

## Analysis flow for one finding
1. A rule or an external scanner reports a candidate.
2. Validation checks whether an entry point reaches it, whether caller-controlled input gets there, and whether a
   guard (a lookup, an allow-list, a containment check) already makes it safe.
3. Scoring computes the CVSS 3.1 vector and score from that context, plus confidence and priority.
4. In diff mode the base and head results are compared to give the status and the cause.
5. Decision memory attaches earlier decisions and re-checks their assumptions; the gate decides; a fix can be verified.
   There are two gates: the change gate blocks what the change caused, and the release gate (`scan --release`) blocks
   any critical or high finding left in the build. A fix written by Ripple, a developer or an AI agent is proven the
   same way (`fix --candidate`).

## Security controls
- No network access at scan time or in tests; the advisory list is a bundled snapshot.
- Diff paths are checked so a patch cannot write outside the working copy; the API only opens the bundled samples
  and repositories uploaded to the instance, and never executes uploaded code.
- Fixes are applied to a temporary copy and verified; Ripple never changes the repository. A person commits.
- Decisions are append-only and hash-chained; waiving a critical or high finding needs a second approver.
- The container runs as a non-root user.
- The optional local model is off by default and advisory only.

## Repository layout
```
code/src/ripple/            the package (PYTHONPATH=code/src)
  models.py                 Pydantic contracts used everywhere (Finding, ScanResult, GateResult…)
  index.py                  RepoIndex: files, functions, call graph, routes + auth level (FastAPI, Starlette, Flask, Django, OpenAPI operationId)
  packs/                    fastapi.yaml, web.yaml (Flask/Django/request sources), python.yaml (sinks, cleaners), advisories.json (offline SCA snapshot)
  scanners/                 python_rules, api_rules (missing auth vs siblings/docs, missing authorisation vs neighbours), iac_rules,
                            sca (pip, Maven, Gradle, npm, system packages), external (Bandit, SARIF),
                            pattern_rules (JavaScript, TypeScript, Java: statements, routes, guards, callers one deep; Go, C#: statements)
  learn.py                  `ripple learn`: profile proposals, the ratchet from missed findings, approval, model labels
  structure.py              "does this code refuse a request?" (401/403/permission error/redirect to login), shared by learn and api_rules
  model_review.py           optional local-model reviewer notes (off by default)
  validate.py               reachability chains, taint stitching, lookup-guard mitigation
  scoring.py                CVSS 3.1, confidence, priority/SLA
  correlate.py              merge duplicate findings across tools
  context.py                diff-mode context planner
  classify.py               the seven statuses + caused_by + attack-surface summary
  diffmode.py               diff parsing/applying (path-escape checks), git export
  engine.py                 full_scan(), diff_scan(), cached baseline under $RIPPLE_HOME/cache
  memory.py, ledger.py      decision memory, drift, applicability, hash chain, audit log
  policy.py, policy_default.yaml   gate
  remediate.py              fix templates + regression-test templates (sqli, missing_auth, logging, path; one-line fixes for tls, debug, weak hash, yaml, token signature) + verify_fix()
  reports.py                PR-comment markdown, SARIF 2.1.0, JSON, assessment worksheet (organisers' template)
  store.py                  scans saved under $RIPPLE_HOME/scans
  trends.py                 the Trends screen: counts over the saved scans (`/api/trends`)
  cli.py / __main__.py      `python -m ripple …`
  api.py + web/             FastAPI app + vanilla JS UI (Analyse, Decision memory, Trends, Audit). Analyse takes a bundled sample or an uploaded zip, and a pasted diff; the result is laid out as the pipeline stages
  demo.py                   seeds Atlas decisions D1–D5 (used by UI button, eval, tests)
  evaluate.py               `ripple eval` → docs/EVALUATION.md
  walkthrough.py            `ripple walkthrough` (terminal only): each mandatory scenario, run live, with its checks
code/samples/atlas/         organisers' sample repo — NEVER EDIT
code/samples/org-packs/atlas.yaml   the ONLY place Atlas-specific names live (auth guards, sanitizers, destinations)
code/samples/patches/       our extra patches (candidate C, D, counter-case, memory cases 1 and 3)
code/samples/polyglot/      third sample (Node, Java, Go, C#) for the other-language rules; code/ide/vscode-extension is the VS Code extension (docs/IDE.md)
code/samples/flask-ledger/  second sample (Flask): in-house guard, SQL wrapper and library sink that no built-in list names
code/eval/ground_truth.yaml our labels (with reasons) for Atlas
code/test/                  pytest suite: 218 tests, offline (~45 s locally)
```
