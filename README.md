# Ripple: adaptive, context-aware vulnerability detection and remediation

UC10, Shift-Left Security. Ripple checks a change at staging: after `git add`, before the commit exists. That is
two steps earlier than a pipeline check such as GitHub Actions, which runs after the push. Ripple stops
high-severity issues there, explains each one with evidence, proves its fixes, and keeps engineering decisions
honest when the code changes. It runs on top of the scanners a bank already has.

Every line of the problem statement and the FAQ, with where it is met: [`docs/REQUIREMENTS.md`](docs/REQUIREMENTS.md).
The website analyses your own code: upload a repository as a zip archive, then analyse all of it or paste a diff.

## Table of Contents
- [Two steps to the left](#two-steps-to-the-left)
- [Problem](#problem)
- [Solution](#solution)
- [Architecture](#architecture)
- [How to run](#how-to-run)
- [Results](#results)
- [Tech stack](#tech-stack)
- [Security](#security)
- [Known limitations](#known-limitations)
- [Future enhancements](#future-enhancements)
- [Team](#team)

## Two steps to the left
A change passes four points on its way to production. Most security checks sit at the third or the fourth.

| Point | What usually checks the change there | Ripple |
|---|---|---|
| 1. `git add` (staging) | Nothing | **Checks the staged change here**: commit hook and VS Code extension |
| 2. `git commit` | Nothing | The hook refuses the commit when the change is blocked |
| 3. `git push`, pull request | Pipeline scanners, for example GitHub Actions | The same check runs again and cannot be skipped |
| 4. After deployment | Enterprise-wide scans, where the problem statement says findings arrive today | Findings made this late are fed back with `ripple learn` |

Moving the check from the push to staging is a shift left by two steps.

- **Why staging.** It is the earliest point where a change exists as one defined unit: the staged diff against
  the last commit. No commit exists yet, nothing has left the developer's machine, and the developer still has the
  change in mind. Any earlier, there is no stable change to compare with a base.
- **What runs.** The same engine as the pull-request check, on the staged diff with the repository as context. It
  blocks only what the change introduced, modified or exposed at critical or high severity; older findings are
  reported and do not block.
- **How fast.** 0.5 to 0.9 s from command to verdict on a laptop, three runs on the sample change; 1.4 s inside
  the container. Measured on the Atlas sample only.
- **What the developer sees.** In VS Code the line that caused a finding is underlined as soon as it is staged. On
  `git commit` the terminal names each blocking finding, the changed line that caused it and the command for a
  verified fix, and the commit is not created (exit status 1).
- **What it does not replace.** A developer can skip the hook with `git commit --no-verify`, so the pull-request
  check stays as the gate that cannot be skipped.

Set-up and settings: [`docs/PRECOMMIT.md`](docs/PRECOMMIT.md) for the hook, [`docs/IDE.md`](docs/IDE.md) for the editor.

## Problem
The use case is in [`USE_CASE.md`](USE_CASE.md); the official problem statement and FAQ are in [`docs/`](docs/).

Vulnerabilities are found after production by enterprise-wide scans. A high must be fixed in two days or it
escalates. The findings arrive without application, architecture or historical context, so engineers spend that
time working out which ones are real. A scanner that reads only a diff misses a weakness the change *exposes* in
code it never touched; a scanner that re-reads everything cannot tell a developer what *their* change caused.

Ripple is for the developer making a change, the AppSec reviewer who signs off exceptions, and the auditor who
later asks why a finding was accepted.

## Solution
Two analysis modes share one engine:

1. **Full-repository scan.** Code, dependencies, configuration and infrastructure definitions. The result is cached
   as the baseline.
2. **Diff scan with repository context.** Ripple starts at the changed lines and reads only the code that can change
   their security impact: callers, callees, authorisation, configuration, dependencies. Every item it reads is listed
   with the reason, and candidates it pruned are listed too.

For each finding Ripple then answers the questions an engineer would otherwise investigate by hand:

- **Is it real?** Reachability from an entry point, whether caller-controlled input gets there, and whether a guard
  already makes it safe. Likely false alarms are kept, explained and marked non-actionable.
- **How bad?** CVSS 3.1 score with its vector, a confidence level, a P0-P3 priority and a fix-by date.
- **Did this change cause it?** One of seven statuses (newly introduced, modified, exposed by the change,
  pre-existing but relevant, pre-existing and unrelated, resolved, likely non-actionable), with the changed line
  that caused it and an attack-surface summary.
- **How do I fix it, and does the fix work?** A patch that is re-scanned, run against the repository's own tests,
  and checked with a generated regression test that fails before the fix and passes after.
- **Have we decided this before?** Decision memory stores the reasoning and the assumption a decision rests on.
  The assumption is re-checked on every scan; if a change breaks it, the decision is suspended (drift). Waiving a
  critical or high finding needs a second approver. Records are hash-chained. Nothing is suppressed automatically.
- **Does it know this repository's own names?** `ripple learn` writes the repository's guards, wrappers and
  library sinks to a profile that every scan loads. A finding another tool or a review made later becomes a
  profile entry only if Ripple then reports that finding itself, so the same mistake is stopped before the next
  commit. A guard, or a label from a local model, is written as proposed and has no effect until a person
  approves it by name. Walk-through: [`docs/LEARN.md`](docs/LEARN.md).

What the built-in rules check:

| Layer | Checks |
|---|---|
| Code (Python) | SQL, command, code and template injection; unsafe deserialisation; path traversal; request forgery to an unrestricted destination; sensitive data in logs; hard-coded credentials; weak hashes; TLS or token-signature verification turned off; debug mode |
| API | a route with no authentication where its siblings or a requirement document have it (CWE-306); a handler that skips the access check its neighbours call (CWE-862); routes read from FastAPI, Starlette, Flask, Django and OpenAPI `operationId` files |
| Dependencies | versions in pip, Maven, Gradle and npm manifests, and system packages in build files, against a bundled advisory snapshot (for example Log4Shell, CVE-2021-44228), with whether the vulnerable symbol is used |
| Configuration and infrastructure | Terraform wildcard policies and open ingress; Dockerfile and compose (root user, ports on all interfaces, health check) |
| Other scanners | Bandit and any SARIF 2.1.0 file, merged with Ripple's own findings |

A policy gate (observe, warn, block) blocks only what the change introduced, modified or exposed at critical or
high severity. Each result also carries a reviewer summary: what was checked, what could not be checked, and who
needs to act.

Core user flow: stage or push a change, see what it caused and why, apply the verified fix, confirm or record
decisions, and the gate lets the build through.

## Architecture
Diagram: [`artifacts/arch/architecture.png`](artifacts/arch/architecture.png) ·
design notes: [`artifacts/arch/ARCHITECTURE.md`](artifacts/arch/ARCHITECTURE.md) ·
presentation: [`docs/CodeItOn_LT_Demo_UC10_Team49_2026.pptx`](docs/CodeItOn_LT_Demo_UC10_Team49_2026.pptx).
The repository layout is at the end of the design notes.

A repository index (files, functions, call graph, routes and their authorisation level) is built from the code and
from knowledge packs. A full scan analyses everything; a diff scan applies the change in a working copy, lets the
context planner choose a bounded scope, and analyses that scope on the base and the head. Ripple's own rules, the
Bandit adapter and any imported SARIF produce candidates, which are merged, validated, scored and classified.
Findings then flow to decision memory, the policy gate, the fix verifier and the reports. State is plain files under
`RIPPLE_HOME`; there is no server to run.

## How to run
```bash
git clone https://github.com/ewfx/codeiton26-uc10-t49.git
cd codeiton26-uc10-t49

# Docker (expected path)
docker build -t ripple .
docker run --rm --env-file .env.example -p 8080:8080 ripple        # UI and API at http://localhost:8080
docker run --rm --env-file .env.example -p 8080:8080 -v ripple-data:/tmp/ripple ripple   # the same, keeping scans and decisions between runs
docker run --rm --network=none -e HOME=/tmp ripple python -m pytest -q -p no:cacheprovider   # tests, offline
```

Without Docker (Python 3.14):
```bash
python3.14 -m venv .venv && .venv/bin/pip install -r code/requirements.txt
export PYTHONPATH=code/src
.venv/bin/python -m pytest -q -p no:cacheprovider                  # 220 tests, offline
APP_PORT=8080 .venv/bin/python -m ripple.api                       # UI at http://localhost:8080
```

Optional local model (off by default; results, statuses and the gate never depend on it). It drafts reasoning for the
findings the detectors could not settle, shown under "Model and manual check". Any OpenAI-compatible local server
works (LM Studio, Ollama). With LM Studio and Qwen 3.5 9B (about 6 GB):
```bash
lms get qwen/qwen3.5-9b && lms load qwen/qwen3.5-9b -c 8192 && lms server start
docker run --rm --env-file .env.example -e LLM_PROVIDER=local -e LLM_BASE_URL=http://host.docker.internal:1234/v1 \
  -e LLM_MODEL=qwen/qwen3.5-9b -p 8080:8080 ripple
```
Without a model Ripple runs the same and the section says "no model configured"; a model that cannot be reached is
ignored. Measured run and limits: [`docs/MODEL_EVAL.md`](docs/MODEL_EVAL.md).

Command line, on the organisers' sample (`code/samples/atlas`):
```bash
ORG=code/samples/org-packs/atlas.yaml
python -m ripple scan code/samples/atlas --org-pack $ORG --release                                     # release gate: whole build, legacy highs block promotion
python -m ripple scan code/samples/atlas --org-pack $ORG                                               # full scan
python -m ripple scan code/samples/atlas --patch code/samples/atlas/exercises/candidate-b.patch --org-pack $ORG   # diff scan: BLOCK
python -m ripple scan . --staged                                   # the staged change, before it is committed
python -m ripple scan . --base origin/main --head HEAD             # a branch, in CI
python -m ripple fix F-xxxx --scan S-xxxx --repo code/samples/atlas --patch code/samples/atlas/exercises/candidate-b.patch --org-pack $ORG --verify   # patch plus proof; ids come from the scan above
python -m ripple fix F-xxxx --scan S-xxxx --candidate their.patch  # prove a fix a developer or an AI agent wrote
python -m ripple learn . --from findings.sarif                     # write the repository profile; learn from a missed finding
python -m ripple learn . --approve staff_only --by "A. Reviewer"   # a person approves a proposed entry by name
python -m ripple eval -o docs/EVALUATION.md --verify-fixes         # the evaluation
python -m ripple walkthrough --all                                 # every mandatory scenario, with each check listed
scripts/e2e.sh                                                     # the whole flow, from a checkout (the script is not in the image)
```
Exit status: 0 = PASS or WARN, 1 = BLOCK, 2 = usage or runtime error.

Where it runs in a developer's day:

| When | How | Doc |
|---|---|---|
| After `git add`, before the commit exists | `code/hooks/install-pre-commit.sh` | [`docs/PRECOMMIT.md`](docs/PRECOMMIT.md) |
| On a pull request | `.github/workflows/ripple-pr.yml`: one comment, SARIF, failed check on BLOCK. Run on pull request 5 of this repository | [`docs/PIPELINES.md`](docs/PIPELINES.md) |
| In the editor | VS Code extension (`code/ide/vscode-extension`): the staged change is checked each time it is updated; underlines, Problems list, gate in the status bar | [`docs/IDE.md`](docs/IDE.md) |
| In the browser | Upload a repository or pick a sample, analyse it or a diff; Decision memory, Trends and Audit screens | `http://localhost:8080` |

In the UI, upload a repository as a zip archive or choose a bundled sample, then analyse the whole repository or a
change (paste a diff or choose a diff file). The result is laid out as the pipeline of the architecture: Index,
Scope, Detect, Judge, then the model and the manual check, then Act. Each stage shows what it did on that run.

The local model is asked only about findings the detectors could not settle: Ripple and another detector
disagree, or neither can answer without deployment context. The CVSS score decides who needs a person: 4.0 or
higher always. The model can only add suspicion: below 4.0, a "likely real" answer sends the finding to a person,
and a "not real" answer changes nothing. It never changes a status, a score or the gate. We measured why:
one comment in the code made the model call a real SQL injection "not real" 3 times of 3
([`docs/MODEL_EVAL.md`](docs/MODEL_EVAL.md)).

Uploaded code is analysed statically. Its tests are not executed when a fix is checked, unless the operator sets
`RIPPLE_RUN_UPLOADED_CODE=1`. For the Atlas sample, `candidate-a.patch` passes and `candidate-b.patch` is blocked.
`python -m ripple walkthrough --all` runs every mandatory scenario from a terminal and lists each check.
Demo run-sheet: [`artifacts/demo/DEMO.md`](artifacts/demo/DEMO.md).

## Results
Measured on the organisers' Atlas sample with our own labels; the organisers' answer key is not available.
Full tables: [`docs/EVALUATION.md`](docs/EVALUATION.md).

| Scenario | Result |
|---|---|
| A. Full repository | 16 of 16 labelled conditions reported with the expected verdict, including 3 false-positive traps explained as non-actionable |
| B. Diff, 7 patches, 14 expected statuses | Adaptive context 14/14; changed files only 13/14; naive full scan plus diff 11/14. Gate correct on 7 of 7 |
| C. Decision memory | Drift suspends two decisions when a change breaks their assumption; a harmless edit leaves the decision in force |
| Remediation | 6 of 6 fixes verified: finding gone, repository tests pass, regression test fails before and passes after |
| Second sample (`code/samples/flask-ledger`, Flask, conventions in none of the built-in lists) | Before `learn`: 1 of 3 seeded weaknesses found and a repeated mistake passes the gate. After `learn` with one imported finding and one approval: 3 of 3 found and the repeated mistake is blocked. Steps and output: [`docs/LEARN.md`](docs/LEARN.md) |
| Public repositories Ripple had never seen (4 repositories; every finding in Python code read and labelled, method in the linked document) | First run: 20 of 84 findings true (24%). After general fixes, none of which names a repository: 26 of 30 (87%). Atlas results unchanged |
| Holdout repository, scanned once with the code frozen | 0 findings and 0 of 14 routes read; 3 weaknesses that Ripple has rules for were missed. After fixing the causes: 7 findings, 4 true and 3 false |
| Full-scan time on larger Python code (four open-source packages from our own environment, Bandit off, one run each) | 7,100 lines in 0.4 s; 24,900 in 0.7 s; 47,000 in 2.4 s; 255,400 in 10.4 s. This is timing only: we did not read the findings those scans produced |
| Held-out labelled corpus (8 small apps: Flask, FastAPI, Django, aiohttp, Tornado, Express), written for this test | First run: 27 of 30 and 11 of 12 weaknesses found, 0 of 14 safe twins flagged. The second set was written after the general fixes and never tuned: 12 of 12 |

We wrote the rules while studying Atlas, so the Atlas scores show fit to that repository, not accuracy on unseen
code. The last four rows are the test on unseen code, with the first run and the misses reported as they were:
[`docs/EXTERNAL_EVAL.md`](docs/EXTERNAL_EVAL.md). `code/test/test_unseen_code.py` holds a regression test for
every error that run showed.

## Tech stack
- **Frontend:** HTML, CSS and JavaScript served by the API; no framework and no build step.
- **Backend:** Python 3.14, FastAPI, Uvicorn, Pydantic. Rules for sinks, guards and authorisation are YAML packs.
- **Database:** none. Scans, the baseline cache and the hash-chained decision ledger are files under `RIPPLE_HOME`.
- **Other:** Bandit as a second detector; SARIF 2.1.0 import and export; an optional local model
  (OpenAI-compatible endpoint, for example LM Studio or Ollama) that drafts reviewer reasoning. It is off by
  default (`LLM_PROVIDER=none`), advisory only, and cannot change a status, a score, a decision or the gate.

Dependencies (all open source, pinned in [`code/requirements.txt`](code/requirements.txt)):

| Package | Used for | Licence |
|---|---|---|
| FastAPI, Uvicorn | HTTP API and UI server | MIT, BSD-3-Clause |
| Pydantic, pydantic-settings | data contracts | MIT |
| PyYAML | knowledge packs and policy | MIT |
| packaging | dependency version comparison | Apache-2.0 / BSD-2-Clause |
| Bandit | second detector, runs offline | Apache-2.0 |
| pytest, pytest-cov, httpx | tests, and running a target repository's tests to verify a fix | MIT, MIT, BSD-3-Clause |
| SQLAlchemy, email-validator | needed only to run the Atlas sample's own tests inside the fix verifier | MIT, Unlicense |

## Security
- **Secrets and configuration** come from environment variables listed in [`.env.example`](.env.example). Nothing
  secret is committed. Credential-looking strings under `code/samples/atlas*` are the organisers' documented
  fictional values, kept for the scanner to find.
- **Data.** Only the organisers' synthetic sample and our own synthetic patches. No PII, no production data, no
  confidential code.
- **Offline.** No network call at scan time or in tests. The advisory list is a bundled snapshot.
- **Inputs.** The API opens only the bundled samples and repositories a user uploads to it as a zip archive.
  An archive with a path that leaves its folder, or one that is too large, is refused; links are not unpacked.
  Diff paths are checked so a patch cannot write outside the working copy.
- **Actions.** Ripple never changes a repository. A fix is applied to a copy, verified, and offered; a person
  commits it. Waiving a critical or high finding needs a second approver.
- **Running a repository's tests** to verify a fix executes that repository's code. The server does this for the
  bundled samples only. For uploaded code and pasted diffs the fix is checked by re-scan alone, unless the
  operator sets `RIPPLE_RUN_UPLOADED_CODE=1`.
- The container runs as a non-root user. The API has no authentication of its own: run it behind the
  organisation's access controls.

## Known limitations
- Data flow and the call graph are implemented for Python. Routes are read for FastAPI, Starlette, Flask, Django
  and OpenAPI files that bind handlers by `operationId`; other frameworks are named in the `learn` report as not
  read. Infrastructure checks cover Terraform, Dockerfile and compose.
- Other languages are read less deeply than Python. JavaScript and TypeScript (Express-style routes), Java
  (Spring mappings), Go (net/http, gin, echo, chi) and C# (controller attributes, minimal API): statement rules
  for SQL, commands, file paths, outbound requests, digests, TLS and secrets, plus the routes, their guards, the
  request values a handler uses, and callers one call deep by name; a route without the guard of its sibling
  routes is reported. Guards set in a security configuration class or in middleware files are not read, and
  there is no data flow across calls. We tested this on one small sample we wrote (`code/samples/polyglot`) and
  on a reviewer's test files, not on public code. Proposed fixes with verification exist for Python only. Files in
  any other language are counted as not analysed in every report, and their findings come in through imported SARIF.
- The Trends screen counts the scans saved on that instance. It has no history from other tools.
- The VS Code extension was run loaded from source (a packaged `.vsix` is included and installs, but we did not
  get a window running from the installed copy), reacts when the staged change is updated (not on each keystroke),
  and was run on one VS Code version on macOS ([`docs/IDE.md`](docs/IDE.md)).
- Cross-site scripting is found only where request text is wrapped in `mark_safe()`/`Markup()`. There is no rule for XML external entities, CSRF, mass assignment, rate limits or
  business-logic errors. Missing authorisation is reported only where neighbouring handlers show a convention.
- On public teaching applications about one finding in eight was false or debatable after our fixes, and recall
  was not measured ([`docs/EXTERNAL_EVAL.md`](docs/EXTERNAL_EVAL.md)).
- The advisory list is a bundled snapshot of 12 advisories, enough to show the mechanism. A deployment would
  load a full feed.
- `learn` teaches sinks from findings. It does not yet teach sources, sanitisers or new route styles.
- Calls are resolved by name and import; dynamic dispatch and library internals are not followed. Each scan's
  coverage section states what was not analysed.
- A PASS means none of the implemented checks fired on the selected scope. It is not proof that code is secure.
- The optional local model (finding review, and sink labels in `learn`) was run live once, with Qwen 3.5 9B in
  LM Studio on a 16 GB laptop: 6 of 6 review questions answered in 48 s, and one sink label proposed in 4 s. Two
  of the six review notes misstated a fact from the evidence they were given, which is why the notes stay
  advisory. After the prompt was changed to code only, the same six took 97 s and all came back "likely real".
  These were single runs; the measurements are in [`docs/MODEL_EVAL.md`](docs/MODEL_EVAL.md) and [`docs/LEARN.md`](docs/LEARN.md).
- Decisions, trade-offs and the questions we asked the problem owners: [`docs/DECISIONS.md`](docs/DECISIONS.md).
  Business impact and pilot plan: [`docs/BUSINESS_IMPACT.md`](docs/BUSINESS_IMPACT.md).

## Future enhancements
- Full data flow for JavaScript, TypeScript, Java, Go and C#. Verified fixes for those languages.
- Rules for template cross-site scripting, XML external entities, CSRF, mass assignment and missing rate limits.
- A full advisory feed in place of the 12-advisory snapshot.
- `learn` for input sources, sanitisers and new route styles, not only sinks and guards.
- The VS Code extension packaged for the Marketplace, and a check on save for the unstaged change.
- A pilot on one team's repository in observe mode, to measure precision and recall with labels made by that team.
- An evaluation of the local model's notes against labelled answers. So far there is one live run.

## Team
Team T49. Members are in [`submission.yaml`](submission.yaml).
- [saksham-seth](https://github.com/saksham-seth): integrator; engine, decision memory, fix verifier, evaluation
- [SM-247](https://github.com/SM-247): pipeline; pull-request workflow and the red-to-green demo
- [divyanshkhurana06](https://github.com/divyanshkhurana06): reviewer summary, CVSS 3.1 breakdown, staged pre-commit check, repository profile (`learn`), Flask and Django reading, optional model review, documentation
- [Tummala-Dinesh](https://github.com/Tummala-Dinesh): real-world evaluation, demo and presentation materials
- [Jagan-Lenka-70](https://github.com/Jagan-Lenka-70): real-world evaluation, demo and presentation materials
