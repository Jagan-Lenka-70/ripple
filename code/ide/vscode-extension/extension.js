// Ripple in VS Code: runs `ripple scan --staged` when the staged change is updated and shows the findings
// as underlines, in the Problems list and in the status bar. It runs the same check as the pre-commit hook.
"use strict";

const vscode = require("vscode");
const cp = require("child_process");
const fs = require("fs");
const path = require("path");
const core = require("./core");

let collection, bar, log, timer, running = false, again = false;
const watched = [];

function root() {
  const folder = (vscode.workspace.workspaceFolders || [])[0];
  return folder ? folder.uri.fsPath : null;
}

function run(args, cwd, home) {
  const cfg = vscode.workspace.getConfiguration("ripple");
  const env = { ...process.env, RIPPLE_HOME: home };
  if (cfg.get("sourcePath")) env.PYTHONPATH = [cfg.get("sourcePath"), process.env.PYTHONPATH].filter(Boolean).join(path.delimiter);
  const full = ["-m", "ripple", "scan", cwd, ...args, "--format", "json", "--no-bandit"];
  if (cfg.get("orgPack")) full.push("--org-pack", cfg.get("orgPack"));
  return new Promise((resolve) => {
    cp.execFile(cfg.get("python") || "python3", full, { cwd, env, maxBuffer: 64 * 1024 * 1024, timeout: 120000 }, (error, stdout, stderr) => {
      resolve({ code: error ? (typeof error.code === "number" ? error.code : 2) : 0, stdout, stderr: stderr || (error && error.message) || "" });
    });
  });
}

function show(scan, cwd) {
  const cfg = vscode.workspace.getConfiguration("ripple");
  const level = { error: vscode.DiagnosticSeverity.Error, warning: vscode.DiagnosticSeverity.Warning, information: vscode.DiagnosticSeverity.Information };
  const byFile = new Map();
  for (const d of core.diagnostics(scan, { showPreExisting: cfg.get("showPreExisting") })) {
    const uri = vscode.Uri.file(path.join(cwd, d.file));
    const item = new vscode.Diagnostic(new vscode.Range(d.line - 1, 0, d.endLine - 1, 400), d.message, level[d.severity]);
    item.source = "ripple";
    item.code = d.code;
    item.relatedInformation = d.related.map((r) =>
      new vscode.DiagnosticRelatedInformation(new vscode.Location(vscode.Uri.file(path.join(cwd, r.file)), new vscode.Position(Math.max(0, r.line - 1), 0)), r.message));
    if (!byFile.has(uri.toString())) byFile.set(uri.toString(), [uri, []]);
    byFile.get(uri.toString())[1].push(item);
  }
  collection.clear();
  for (const [uri, items] of byFile.values()) collection.set(uri, items);
  const s = core.status(scan);
  bar.text = s.text;
  bar.tooltip = `${scan.mode === "full" ? "Whole repository" : "Staged change"}\n${s.tooltip}`;
  bar.backgroundColor = s.gate === "BLOCK" ? new vscode.ThemeColor("statusBarItem.errorBackground") : s.gate === "WARN" ? new vscode.ThemeColor("statusBarItem.warningBackground") : undefined;
  log.appendLine(`[${new Date().toLocaleTimeString()}] ${scan.mode} scan: gate ${s.gate}; ${(scan.findings || []).length} finding(s); ${Math.round(scan.duration_ms || 0)} ms`);
  for (const reason of (scan.gate || {}).reasons || []) log.appendLine(`  ${reason}`);
}

async function check(staged, home, announce) {
  const cwd = root();
  if (!cwd) { if (announce) vscode.window.showInformationMessage("Ripple: open a folder first."); return; }
  if (running) { again = true; return; }
  running = true;
  bar.text = "$(sync~spin) Ripple";
  try {
    const r = await run(staged ? ["--staged"] : [], cwd, home);
    if (r.code >= 2 || (r.code !== 0 && !r.stdout.trim())) {
      bar.text = "$(alert) Ripple: could not run";
      bar.tooltip = r.stderr.trim().split("\n").slice(-3).join("\n");
      bar.backgroundColor = undefined;
      log.appendLine(`Ripple could not run (exit ${r.code}).\n${r.stderr}`);
      if (announce) vscode.window.showErrorMessage("Ripple could not run. See the Ripple output for the reason; set ripple.python and ripple.sourcePath if Ripple is not installed.");
      return;
    }
    if (!r.stdout.trim()) {                       // exit 0 and no report: nothing is staged
      collection.clear();
      bar.text = "$(shield) Ripple: nothing staged";
      bar.tooltip = "Stage a change (git add) and Ripple checks it.";
      bar.backgroundColor = undefined;
      return;
    }
    show(JSON.parse(r.stdout), cwd);
  } catch (e) {
    bar.text = "$(alert) Ripple: could not read the result";
    log.appendLine(String(e && e.stack || e));
  } finally {
    running = false;
    if (again) { again = false; check(staged, home, false); }
  }
}

function watchIndex(home) {
  const cwd = root();
  if (!cwd) return;
  const index = path.join(cwd, ".git", "index");
  if (!fs.existsSync(index)) return;
  const listener = () => {
    if (!vscode.workspace.getConfiguration("ripple").get("checkWhenStagingChanges")) return;
    clearTimeout(timer);
    timer = setTimeout(() => check(true, home, false), 300);
  };
  fs.watchFile(index, { interval: 700 }, listener);      // git replaces the file on every update, so poll its stat
  watched.push([index, listener]);
}

function activate(context) {
  const home = context.globalStorageUri.fsPath;
  fs.mkdirSync(home, { recursive: true });
  collection = vscode.languages.createDiagnosticCollection("ripple");
  log = vscode.window.createOutputChannel("Ripple");
  bar = vscode.window.createStatusBarItem(vscode.StatusBarAlignment.Left, 50);
  bar.command = "workbench.actions.view.problems";
  bar.text = "$(shield) Ripple";
  bar.show();
  context.subscriptions.push(collection, log, bar,
    vscode.commands.registerCommand("ripple.checkStaged", () => check(true, home, true)),
    vscode.commands.registerCommand("ripple.checkRepository", () => check(false, home, true)),
    vscode.commands.registerCommand("ripple.clear", () => { collection.clear(); bar.text = "$(shield) Ripple"; bar.backgroundColor = undefined; }));
  watchIndex(home);
  return check(true, home, false);
}

function deactivate() {
  clearTimeout(timer);
  for (const [file, listener] of watched) fs.unwatchFile(file, listener);
}

module.exports = { activate, deactivate };
