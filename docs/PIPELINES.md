# Running Ripple in a pipeline

Ripple is one step: scan the change, write the feedback, and return an exit status the pipeline acts on.

| Exit status | Meaning | What the pipeline does |
|---|---|---|
| 0 | PASS or WARN | Continue |
| 1 | BLOCK: the change introduces, modifies or exposes a critical or high finding | Fail the job |
| 2 | The scan could not run | Fail the job, so a broken check is never read as a pass |

The step is the same everywhere:

```bash
python -m ripple scan <service-root> --base <target-branch> --head HEAD --org-pack <org-pack.yaml> --format md -o ripple.md
python -m ripple scan <service-root> --base <target-branch> --head HEAD --org-pack <org-pack.yaml> --format sarif -o ripple.sarif
```

## Where it runs
| Point | How | Status |
|---|---|---|
| After staging, before the commit | `code/hooks/install-pre-commit.sh`, or `.pre-commit-hooks.yaml` with the pre-commit framework | Built and tested (`code/test/test_pipeline_precommit.py`); see `docs/PRECOMMIT.md` |
| Pull request on GitHub | `.github/workflows/ripple-pr.yml`: one review comment, SARIF artifact, failed check on BLOCK | Run on pull request 5 of this repository: gate PASS on the corrected change in 28 s, SARIF artifact uploaded |
| Locally, end to end | `scripts/e2e.sh`: blocked, feedback, verified fix, passed, corrected build answers its health route | Runs on a fresh clone |
| GitLab CI, Jenkins, Azure DevOps | The step above in a job; examples below | The scan commands of each example are run as written by `code/test/test_pipeline_examples.py` in a local git repository carrying candidate B: the gate step exits 1 and the SARIF file is written. The platforms themselves were not run |

## Examples for other platforms
GitLab CI:
```yaml
ripple:
  image: python:3.14-slim
  rules: [{ if: '$CI_PIPELINE_SOURCE == "merge_request_event"' }]
  variables: { PYTHONPATH: code/src, GIT_DEPTH: "0" }
  before_script:
    - apt-get update && apt-get install -y --no-install-recommends git
    - pip install -r code/requirements.txt
  script:
    - python -m ripple scan . --base "origin/$CI_MERGE_REQUEST_TARGET_BRANCH_NAME" --head HEAD --format sarif -o ripple.sarif || true
    - python -m ripple scan . --base "origin/$CI_MERGE_REQUEST_TARGET_BRANCH_NAME" --head HEAD
  artifacts: { when: always, paths: [ripple.sarif] }
```

Jenkins:
```groovy
stage('Ripple') {
  environment { PYTHONPATH = 'code/src' }
  steps {
    sh 'pip install -r code/requirements.txt'
    sh 'python -m ripple scan . --base origin/main --head HEAD --format sarif -o ripple.sarif || true'
    sh 'python -m ripple scan . --base origin/main --head HEAD'
  }
  post { always { archiveArtifacts artifacts: 'ripple.sarif', allowEmptyArchive: true } }
}
```

Azure DevOps:
```yaml
- script: |
    pip install -r code/requirements.txt
    python -m ripple scan . --base "origin/$(System.PullRequest.TargetBranchName)" --head HEAD
  displayName: Ripple
  env: { PYTHONPATH: code/src }
```

## Rolling it out
The policy has a mode per stage of adoption (`policy_default.yaml`): `observe` reports only, `warn` reports and
never fails the job, `block` fails the job for change-related critical and high findings. Legacy findings are
reported and never block. A team can start in `observe`, move to `warn`, and switch to `block` once the confirmed-real
rate is acceptable.

## Scale notes
- A diff scan analyses a bounded context (40 items, 3,000 lines), and the full scan is cached as the baseline and
  reused. Building the repository index still reads every source file: about 0.6 s for a public repository of 451
  files, 1.5 s for a pull-request scan of Atlas. We have not measured a monorepo.
- No server is required: scans and the decision ledger are files, so the step runs in any runner.
- Existing scanners stay: Bandit runs alongside, and any tool that writes SARIF can be imported with `--import-sarif`.
