# Check a change after staging, before it is committed

Ripple can run at the earliest point a change exists: after `git add`, before `git commit` creates the commit.

```bash
code/hooks/install-pre-commit.sh         # once per clone
git add <files>
git commit -m "..."                      # Ripple scans the staged change; a blocked change is not committed
```

What happens on `git commit`:

1. The hook takes the staged diff and the last commit as the base.
2. Ripple reads the changed lines plus the related code it needs (callers, callees, authorisation, configuration).
3. It prints the gate result, the attack-surface change and any blocking finding, with the command that shows a verified fix.
4. Exit status 1 refuses the commit. If the scan itself cannot run, the commit is also refused, so a broken check is never read as a pass.

| Setting | Effect |
|---|---|
| `RIPPLE_PYTHON` | Interpreter that has Ripple installed (default `python`) |
| `RIPPLE_ORG_PACK` | Organisation pack; defaults to `.ripple/org.yaml` in the repository if present |
| `RIPPLE_HOOK_MODE=warn` | Report only; never refuse the commit (for a team's first weeks) |
| `git commit --no-verify` | Skip once, deliberately |

The hook is the fast check on the developer's machine and can be skipped. The pull-request check
(`.github/workflows/ripple-pr.yml`) is the one that cannot. Teams using the `pre-commit` framework can use
`.pre-commit-hooks.yaml` instead of the installer.
