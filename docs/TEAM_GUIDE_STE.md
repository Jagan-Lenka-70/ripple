# Ripple: team guide (ASD-STE100 Simplified Technical English)

This guide uses ASD-STE100 rules. Sentences are short. Each instruction gives one action. The verbs are in the active voice.
Words in `code font` are technical names. Do not change them.

---

## 1. The problem

1. Banks find many security problems after they deploy the code.
2. The bank must repair a "high" problem in 2 days.
3. Scanners find many problems. Many of these problems are not real in that code.
4. Engineers make decisions about problems. Later, other engineers do not know about these decisions.
5. The problem statement (UC10) asks for a tool that makes these problems smaller.

## 2. What Ripple does

Ripple examines a code change before the merge. Ripple does these six tasks:

1. **It finds the important code.** Ripple starts at the changed lines. Then it follows the code that connects to them:
   callers, called functions, login checks, related routes, tests and requirement documents. It does not read all of the repository.
   For each item that it reads, it records the reason.
2. **It gives each problem a status.** The status tells you the relation between the problem and the change:

   | Status | Meaning |
   |---|---|
   | `newly_introduced` | The change adds this problem. |
   | `modified` | The problem was there before. The change edits the bad code, and the problem stays. |
   | `exposed_by_change` | The problem was there before, but it was safe. The change removes the protection. |
   | `pre_existing_relevant` | The problem was there before. It is near the change. The change does not cause it. |
   | `pre_existing_unrelated` | The problem was there before. It is not near the change. |
   | `resolved` | The change removes the problem. |
   | `likely_non_actionable` | The problem is probably not real here (for example, test code). Ripple gives the reason. |

3. **It shows the cause.** For each new problem, Ripple shows the changed line that causes it (`caused_by`).
4. **It calculates the risk.** Ripple calculates a CVSS 3.1 score. It also gives a confidence level and a priority (P0 to P3).
5. **It decides about the merge.** The gate gives one of three results: PASS, WARN or BLOCK.
   The gate stops the merge only for a new critical or high problem. Old problems do not stop the merge.
6. **It keeps decisions.** Engineers record decisions in the decision memory. Section 4 tells you more.

Ripple also repairs some problems. It applies the repair to a copy of the code. Then it does three checks:

1. It scans the code again. The problem must go away.
2. It runs the tests of the repository. All tests must pass.
3. It writes a new security test. This test must fail on the old code and pass on the repaired code.

If all three checks are correct, the result is VERIFIED.

## 3. Important rules for the tool

1. Ripple does not use an AI model to make a decision. The results are the same each time.
2. Ripple operates without an internet connection.
3. A decision never hides a problem. Ripple always shows the problem and the decision together.
4. Names that are special to the sample application (Atlas) are only in `code/samples/org-packs/atlas.yaml`.
   Do not put these names in the analysis code.

## 4. The decision memory

1. An engineer records a decision about a problem. Example: "This is not a real problem."
2. Each decision has an owner, a reason and an end date. The maximum validity is 90 days.
3. Each decision has assumptions. Ripple can check most assumptions automatically.
   Example: "Only `DocumentService.read` calls `DocumentStore.read_by_name`."
4. For a high or critical risk acceptance, a second person must approve. The owner cannot approve their own decision.
5. When a change makes an assumption false, Ripple stops the decision ("drift"). The decision goes back to the review queue.
6. Old findings from other systems (the CSV file) are only examples. Ripple shows them, but it never applies them.
7. Ripple writes all records in a chain of hashes. If a person changes an old record, Ripple finds the change.

## 5. The demonstration

Do these steps in the web interface (`http://localhost:8080`):

1. Select `candidate-a.patch`. Click **Run review**. The result is PASS.
2. Select `candidate-b.patch`. Click **Run review**. The result is BLOCK.
3. Look at the two new problems: an SQL injection and a route without a login check.
4. Click the SQL injection. Click **Propose fix and verify**. The result is VERIFIED.
5. Go to **Decision memory**. Click **Seed demo memory**.
6. Go back to **Review a change**. Select `candidate-c-document-preview.patch`. Click **Run review**.
7. Look at "Decision memory re-checks". Ripple stops decision D2. The new route goes around the protection.
8. Click **PR comment (Markdown)** and **Assessment worksheets** to show the reports.

## 6. How to run the tool

Use these commands from the root folder of the repository.

1. Run the tests:
   `PYTHONPATH=code/src .venv/bin/python -m pytest -q -p no:cacheprovider`
2. Start the web interface:
   `PYTHONPATH=code/src APP_PORT=8080 .venv/bin/python -m ripple.api`
3. Scan a change from the command line:
   `PYTHONPATH=code/src .venv/bin/python -m ripple scan code/samples/atlas --patch code/samples/atlas/exercises/candidate-b.patch --org-pack code/samples/org-packs/atlas.yaml`
4. Build and test the container:
   `docker build -t ripple .`
   `docker run --rm --network=none -e HOME=/tmp ripple python -m pytest -q -p no:cacheprovider`

The command gives an exit code. 0 = PASS or WARN. 1 = BLOCK. 2 = error.

## 7. The results that we measured

| Test | Result |
|---|---|
| Atlas, full scan: labelled problems found with the correct verdict | 16 of 16 |
| False alarms that Ripple explains correctly | 3 of 3 |
| Change reviews: correct status | 14 of 14 (changed files only: 13; plain scanner with a diff: 11) |
| Correct gate result | 7 of 7 patches |
| Decision memory checks | 6 of 6 |
| Repairs that Ripple proves (VERIFIED) | 5 of 5 |
| Time for one change review | approximately 1.5 seconds |

**Caution:** We made the rules with the Atlas sample. These numbers show that the design operates on Atlas.
They do not prove the same accuracy on other code. Tell the judges this fact.

## 8. Rules for the team

1. The code freeze is at 06:00 on 6 December. Only the `main` branch counts.
2. Do not edit `submission.yaml`, `docs/Use case/`, `docs/Data and FAQs/` or `docs/Presentation template/`.
3. Do not edit `code/samples/atlas/`.
4. Do not put passwords, keys or a `.env` file in the repository.
5. Run all tests before you push. The tests must pass without an internet connection.
6. Add a feature only if it has a user, a test and a line in the demonstration.

## 9. Work that is not complete

1. The README file is still the template. Write it before the freeze.
2. There is no GitHub Actions workflow for pull requests.
3. The presentation and the demonstration video are not ready.
4. The optional AI layer is not built.
