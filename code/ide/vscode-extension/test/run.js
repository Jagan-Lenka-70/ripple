// Runs the extension against a stub of the editor API and prints what it would show.
// Usage: node run.js <repository> <python> <ripple source path> <scratch directory>
"use strict";
const Module = require("module");
const path = require("path");
const [repo, python, sourcePath, scratch] = process.argv.slice(2);
const shown = {}; const bar = { show() {} }; const lines = [];
class Diagnostic { constructor(range, message, severity) { Object.assign(this, { range, message, severity }); } }
const vscode = {
  DiagnosticSeverity: { Error: "error", Warning: "warning", Information: "information" },
  StatusBarAlignment: { Left: 1 },
  Diagnostic, Range: class { constructor(a, b, c, d) { this.start = { line: a, character: b }; this.end = { line: c, character: d }; } },
  Position: class { constructor(line, character) { Object.assign(this, { line, character }); } },
  Location: class { constructor(uri, position) { Object.assign(this, { uri, position }); } },
  DiagnosticRelatedInformation: class { constructor(location, message) { Object.assign(this, { location, message }); } },
  ThemeColor: class { constructor(id) { this.id = id; } },
  Uri: { file: (p) => ({ fsPath: p, toString: () => p }) },
  workspace: { workspaceFolders: [{ uri: { fsPath: repo } }],
               getConfiguration: () => ({ get: (k) => ({ python, sourcePath, orgPack: "", checkWhenStagingChanges: false, showPreExisting: true }[k]) }) },
  languages: { createDiagnosticCollection: () => ({ clear() { for (const k of Object.keys(shown)) delete shown[k]; }, set(uri, items) { shown[path.relative(repo, uri.fsPath)] = items; }, dispose() {} }) },
  window: { createOutputChannel: () => ({ appendLine: (s) => lines.push(s), dispose() {} }), createStatusBarItem: () => bar, showErrorMessage() {}, showInformationMessage() {} },
  commands: { registerCommand: () => ({ dispose() {} }) },
};
const load = Module._load;
Module._load = (request, ...rest) => (request === "vscode" ? vscode : load(request, ...rest));
const extension = require("../extension.js");
extension.activate({ globalStorageUri: { fsPath: scratch }, subscriptions: [] }).then(() => {
  extension.deactivate();
  console.log(JSON.stringify({ bar: bar.text, background: bar.backgroundColor ? bar.backgroundColor.id : null, log: lines,
    shown: Object.fromEntries(Object.entries(shown).map(([file, items]) => [file, items.map((d) => ({ line: d.range.start.line + 1, severity: d.severity, code: d.code, message: d.message, related: d.relatedInformation.length }))])) }));
});
