# Findings in the editor

## VS Code extension: the staged change, checked as you stage it

`code/ide/vscode-extension` is a VS Code extension. It runs the same check as the pre-commit hook
(`ripple scan --staged`) and shows the result in the editor:

- a finding that the staged change caused is underlined as an error (critical, high) or a warning (medium);
- the Problems list gives its status, severity, CVSS score, the route that reaches it, the fix, and the changed
  line that caused it;
- a finding that was already there and that the change touches is shown as information;
- the status bar shows the gate: PASS, WARN or BLOCK, with the reasons on hover.

It checks again each time the staged change is updated: `git add`, `git reset`, or the Source Control view.
Nothing is staged: it says so and clears the list.

![Ripple in VS Code: the staged line is underlined, the Problems list names the change that caused it, the status bar shows BLOCK](../artifacts/demo/vscode-extension.jpg)

### Run it

```bash
code --extensionDevelopmentPath="$PWD/code/ide/vscode-extension" /path/to/your/repository
```

Then set two settings (user settings, or the folder's `.vscode/settings.json`):

| Setting | Value |
|---|---|
| `ripple.python` | a Python 3.11+ interpreter that has Ripple's requirements installed |
| `ripple.sourcePath` | the full path to this repository's `code/src` (not needed if Ripple is installed in that interpreter) |

Commands (Command Palette): **Ripple: Check staged changes**, **Ripple: Check the whole repository**,
**Ripple: Clear findings**. Other settings: `ripple.orgPack`, `ripple.checkWhenStagingChanges`,
`ripple.showPreExisting`.

In a folder you have not marked as trusted, the extension reads `ripple.python`, `ripple.sourcePath` and
`ripple.orgPack` from your user settings only, so a repository cannot make it run a program of its choosing.

### What we checked

- Run in VS Code 1.90.2 on macOS on a repository with a staged change: the added line was underlined, the
  Problems list and status bar showed BLOCK, and after `git reset` the list cleared within a few seconds. The
  screenshot above is from that run.
- `code/test/test_more_surfaces.py` runs the extension's own code against a stub of the editor API on a
  repository with a staged change (needs Node and git; skipped where they are missing, as in the container).

### Limits

- A packaged copy is in the repository: `code --install-extension code/ide/vscode-extension/ripple-security-0.1.0.vsix`
  (rebuild it with `python code/ide/vscode-extension/build_vsix.py`). VS Code 1.90.2 installed and listed it. We ran the
  extension loaded from source; we did not get a window running from the installed copy. It is not on the Marketplace.
- It reacts when the staged change is updated, not on each keystroke or save.
- In a workspace with several folders it checks the first one.
- Tested on one VS Code version and one operating system.

## Without the extension

Ripple can print one line per finding in the form editors read:

```
web/server.js:16:1: error: SQL Injection: SQL statement built from a variable (template literal or string concatenation) [RIPPLE-JS-SQLI]
```

```bash
python -m ripple scan . --staged --format editor      # the staged change
python -m ripple scan . --format editor               # the whole repository
```

`code/ide/vscode/tasks.json` is a VS Code task with a problem matcher for these lines (copy it to
`.vscode/tasks.json`). The same lines work with JetBrains File Watchers, Vim `errorformat` and Emacs `compile`.
Any SARIF viewer can open the SARIF report (`--format sarif`). The line format is tested against the task's
pattern; we did not run the task itself in an editor.
