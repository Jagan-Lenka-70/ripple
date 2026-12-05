# Findings in the editor

Ripple can print one line per finding in the form editors read:

```
web/server.js:16:1: error: SQL Injection: SQL statement built from a variable (template literal or string concatenation) [RIPPLE-JS-SQLI]
```

```bash
python -m ripple scan . --staged --format editor      # the staged change
python -m ripple scan . --format editor               # the whole repository
```

## VS Code

Copy `code/ide/vscode/tasks.json` to `.vscode/tasks.json` in your repository. Then run **Tasks: Run Task** and
choose "Ripple: check staged changes". Findings appear in the Problems list and as underlines on the line.
Critical and high findings are errors, medium ones are warnings, the rest are information. Findings that Ripple
judged not actionable are left out.

The task needs `ripple` importable by the interpreter VS Code uses (`pip install -e .` from this repository, or
set `PYTHONPATH` to `code/src`).

## Other editors

Any editor that reads compiler-style lines (`file:line:column: severity: message`) can use the same output:
JetBrains "File Watchers", Vim `errorformat`, Emacs `compile`. Any SARIF viewer can open the SARIF report
(`--format sarif`).

## What we checked

The output format and the pattern in `tasks.json` are tested against each other (`code/test/test_more_surfaces.py`).
We did not run the task inside VS Code. There is no editor extension: nothing runs while you type. The check runs
when you start the task, when you commit (`docs/PRECOMMIT.md`) and on the pull request (`docs/PIPELINES.md`).
