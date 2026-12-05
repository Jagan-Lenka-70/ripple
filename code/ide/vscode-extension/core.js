// What to show for a scan result. No editor API here, so it can be tested with plain Node.
"use strict";

const CAUSED = new Set(["newly_introduced", "modified", "exposed_by_change"]);
const LEVEL = { critical: "error", high: "error", medium: "warning", low: "information", info: "information" };
const words = (s) => String(s || "").replace(/_/g, " ");

function diagnostics(scan, options = {}) {
  const showPreExisting = options.showPreExisting !== false;
  const out = [];
  for (const f of scan.findings || []) {
    if (f.change_status === "resolved" || (f.actionability && f.actionability.verdict === "likely_non_actionable")) continue;
    const caused = CAUSED.has(f.change_status);
    const full = scan.mode === "full";
    if (!full && !caused && (!showPreExisting || f.change_status !== "pre_existing_relevant")) continue;
    const sev = f.severity || {};
    const parts = [`${f.vuln_type}: ${f.message}.`];
    if (!full) parts.push(caused ? `Status: ${words(f.change_status)}.` : "Status: already there before this change; the change touches it.");
    parts.push(`Severity ${sev.level}${sev.cvss_score != null ? ` (CVSS ${Number(sev.cvss_score).toFixed(1)})` : ""}, confidence ${(f.confidence || {}).level}.`);
    const path = ((f.exploitability || {}).attack_path || []).join(" → ");
    if (path) parts.push(`Reached through: ${path}.`);
    if (f.remediation && f.remediation.summary) parts.push(`Fix: ${f.remediation.summary}`);
    out.push({
      file: f.location.file,
      line: Math.max(1, f.location.start_line),
      endLine: Math.max(f.location.start_line, f.location.end_line || f.location.start_line),
      severity: full || caused ? LEVEL[sev.level] || "information" : "information",
      message: parts.join(" "),
      code: f.rule_id,
      related: (f.caused_by || []).map((c) => ({ file: c.file, line: c.line, message: `Changed line that caused it: ${c.fact}` })),
    });
  }
  return out;
}

function status(scan) {
  const gate = (scan.gate || {}).verdict || "n/a";
  const shown = diagnostics(scan).filter((d) => d.severity !== "information").length;
  const icon = { BLOCK: "$(error)", WARN: "$(warning)", PASS: "$(pass)" }[gate] || "$(shield)";
  return { gate, text: `${icon} Ripple: ${gate}${shown ? ` (${shown})` : ""}`, tooltip: ((scan.gate || {}).reasons || []).join("\n") || "No reason given" };
}

module.exports = { diagnostics, status };
