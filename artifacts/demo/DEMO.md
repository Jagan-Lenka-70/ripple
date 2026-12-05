<!--
Put your demo video link here. Recommended: an UNLISTED YouTube link or a
Loom link (Google Drive links have caused access problems for reviewers in
past years; avoid them if possible). Keep the video short: 2-3 minutes.

HARD FREEZE: the repo becomes read-only at 06:00 sharp, with no grace period.
Commit this link well before 06:00. Anything not pushed by then, including
this link, is not evaluated.
-->

Demo video: https://youtu.be/qGqnynwZaOA

## Show the prototype

```bash
docker build -t ripple .
docker run --rm --env-file .env.example -p 8080:8080 ripple
```

Open `http://localhost:8080`. No internet is needed after the image is built.

The site works on your own code, not only on the sample:

1. **Upload a repository (.zip)**, or choose a bundled sample.
2. Choose **Repository** (Scenario A: the whole repository) or **Change** (Scenario B: a diff) and pick a sample change, paste the output of `git diff` or choose a diff file. **Release** runs the release gate on the whole build.
3. Press **Analyse**. The result follows the pipeline of the architecture, and each stage shows what it did:

| Stage | What you see |
|---|---|
| 1 Index | Files, routes and how many have authentication, calls resolved |
| 2 Scope | For a change: the files and context items read, each with its reason, and what was pruned |
| 3 Detect | What each detector did, and how many findings two detectors agree on |
| 4 Judge | Each finding with its status, CVSS score, confidence and the changed line that caused it; the gate |
| Model | Asked only when the detectors disagree or neither can answer |
| Manual check | Which of those findings need a person, decided by the CVSS score. The model can add a finding to this list, never remove one |
| 5 Act | Open a finding to propose and verify a fix or record a decision; reports |

The **Trends** tab counts the scans saved on the instance: changes checked, changes blocked, open critical and high findings per full scan.
The `polyglot` sample (Node, Java, Go, C#) shows the rules for the other languages; it has its own sample change under **Change**.
In VS Code: `code --extensionDevelopmentPath="$PWD/code/ide/vscode-extension" <repository>`, then `git add` a change and watch the line get underlined (`docs/IDE.md`).

To check every mandatory scenario from a terminal: `python -m ripple walkthrough --all` (exit status 0 when every check passes).

## Run-sheet for the video (about 5 minutes)

| Time | Screen | Say |
|---|---|---|
| 0:00 | Deck, slides 1 and 2 | Findings reach developers after deployment. Ripple checks the staged change, before the commit exists. |
| 0:30 | Terminal: `git add`, then `git commit` on candidate B (`docs/PRECOMMIT.md`) | The commit is refused in under a second, and the message names the changed lines. |
| 1:10 | UI: upload a repository zip, "Repository" (Scenario A), Analyse | This is our own code, not a recording. The page follows the architecture: Index, Scope, Detect, Judge, Act. |
| 1:50 | UI: Atlas sample, "Change" (Scenario B), sample change candidate B | Both patches pass their tests. One adds an unauthenticated SQL injection. Ripple read 11 of 48 files and says why it read each one. |
| 2:40 | Open a finding: evidence, CVSS, "Propose fix and verify" | The fix is proven: re-scan, the repository's tests, a new regression test. |
| 3:20 | "Model and manual check", then the Decision memory screen | The model is asked only where the detectors could not settle a finding; the CVSS score decides who needs a person. An earlier decision comes back as context. An engineer must confirm it. A decision is suspended when the code it relied on changes. |
| 4:10 | Terminal: `scripts/e2e.sh` | From a blocked submission to a running corrected service. |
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

Analyse the Atlas sample. Under "Model and manual check" the model is asked, without a click, about each finding
the detectors could not settle, 10 to 16 seconds per finding on a 16 GB laptop. The table shows its answer and
whether the finding goes to a person. The gate, the statuses and the scores stay the same. Say on camera that the notes are a draft:
in our live run two of six misstated a fact (`docs/LEARN.md`).
