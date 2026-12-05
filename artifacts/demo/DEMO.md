<!--
Put your demo video link here. Recommended: an UNLISTED YouTube link or a
Loom link (Google Drive links have caused access problems for reviewers in
past years; avoid them if possible). Keep the video short: 2-3 minutes.

HARD FREEZE: the repo becomes read-only at 06:00 sharp, with no grace period.
Commit this link well before 06:00. Anything not pushed by then, including
this link, is not evaluated.
-->

Demo video: <PASTE-YOUR-LINK-HERE>

## Show the prototype

```bash
docker build -t ripple .
docker run --rm --env-file .env.example -p 8080:8080 ripple
```

Open `http://localhost:8080`. No internet is needed after the image is built.

The **Requirement walkthrough** tab is the fastest way to show that everything works. "Run all steps" runs the
engine on the bundled sample, about 30 seconds in all, and lists every check with its result:

| Step | What it shows | Problem statement |
|---|---|---|
| 1 | Full-repository scan: 47 files, findings in code, dependencies and infrastructure, prioritised, with evidence | Scenario A |
| 2 | Diff scan: candidate A passes, candidate B is blocked; the changed line behind each finding; 11 of 48 files read, each with a reason | Scenario B |
| 3 | A fix that is re-scanned, run against the repository's tests and checked with a new regression test | Remediation |
| 4 | An earlier decision returns for a similar pattern; the engineer confirms; nothing is suppressed | Scenario C |
| 5 | Blocked submission, feedback, verified fixes, gate passes, the corrected service starts | End-to-end workflow |
| 6 | The staged change is checked after `git add`; `git commit` is refused | Shift left |
| 7 | Same result for AI-assisted code; no model and no network needed | Constraints |
| 8 | Scores against the labelled sample, next to two simpler approaches | Evaluation |

Each step has "Open in Review" buttons that show the same result in the Review screen, with the evidence, the
context table and the fix for every finding.

The same from a terminal, with no browser: `python -m ripple walkthrough --all` (exit status 0 when every check passes).

## Run-sheet for the video (about 5 minutes)

| Time | Screen | Say |
|---|---|---|
| 0:00 | Deck, slides 1 and 2 | Findings reach developers after deployment. Ripple checks the staged change, before the commit exists. |
| 0:30 | Terminal: `git add`, then `git commit` on candidate B (`docs/PRECOMMIT.md`) | The commit is refused in under a second, and the message names the changed lines. |
| 1:10 | UI, Requirement walkthrough, "Run all steps" | Every mandatory scenario runs now, on the sample. Nothing here is recorded. |
| 1:50 | Step 2, then "Open candidate B in Review" | Both patches pass their tests. One adds an unauthenticated SQL injection. Ripple read 11 of 48 files and says why it read each one. |
| 2:40 | A finding in the Review screen: evidence, CVSS, "Propose fix and verify" | The fix is proven: re-scan, the repository's tests, a new regression test. |
| 3:20 | Step 4, then the Decision memory screen | An earlier decision comes back as context. An engineer must confirm it. A decision is suspended when the code it relied on changes. |
| 4:10 | Step 5 | From a blocked submission to a running corrected service. |
| 4:40 | Deck, slide 4 | The measured numbers, the caveat, and the ask: a four-week pilot. |

## Optional: the local model

Ripple's results do not need a model. To show the optional reviewer notes, start a local model first. With
LM Studio and Qwen 3.5 9B (about 6 GB):

```bash
lms get qwen/qwen3.5-9b --mlx -y
lms load qwen/qwen3.5-9b -c 8192
lms server start
docker run --rm --env-file .env.example -e LLM_PROVIDER=local -e LLM_BASE_URL=http://host.docker.internal:1234/v1 -e LLM_MODEL=qwen/qwen3.5-9b -p 8080:8080 ripple
```

In the Review screen, run the full repository scan of Atlas and press "Ask the local model about the open
questions". The model drafts a note for each finding that needs a person's judgement, about 8 seconds per finding
on a 16 GB laptop. The gate, the statuses and the scores stay the same. Say on camera that the notes are a draft:
in our live run two of six misstated a fact (`docs/LEARN.md`).
