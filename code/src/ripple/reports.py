"""Report renderers: PR comment (markdown), SARIF 2.1.0, JSON and the
assessment worksheet in the problem owners' own format.

All renderers read the same ``ScanResult``. Facts (code, evidence) and
inferences (classification, confidence) are kept in separate fields so a
reviewer can tell which is which.
"""

from __future__ import annotations

import json
from datetime import date

from . import __version__
from .models import ChangeStatus, Finding, ScanResult

STATUS_ORDER = [
    ChangeStatus.INTRODUCED, ChangeStatus.EXPOSED, ChangeStatus.MODIFIED, ChangeStatus.PRE_EXISTING_RELEVANT,
    ChangeStatus.RESOLVED, ChangeStatus.PRE_EXISTING_UNRELATED, ChangeStatus.BASELINE,
]
STATUS_TITLE = {
    ChangeStatus.INTRODUCED: "Newly introduced by this change",
    ChangeStatus.EXPOSED: "Pre-existing, now exposed by this change",
    ChangeStatus.MODIFIED: "Pre-existing, modified by this change",
    ChangeStatus.PRE_EXISTING_RELEVANT: "Pre-existing, relevant to this change (not caused by it)",
    ChangeStatus.RESOLVED: "Resolved by this change",
    ChangeStatus.PRE_EXISTING_UNRELATED: "Pre-existing, unrelated (legacy backlog)",
    ChangeStatus.BASELINE: "Findings (full-repository scan)",
}
SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
BADGE = {"PASS": "✅ PASS", "WARN": "⚠️ WARN", "BLOCK": "⛔ BLOCK"}
KIND_LABEL = {
    "enclosing_fn": "enclosing function", "caller": "caller", "callee": "callee", "auth": "authorisation", "sibling_route": "sibling route",
    "api_contract": "API contract", "config": "configuration", "dependency": "dependency", "test": "test", "requirement_doc": "requirement",
    "iac": "infrastructure", "guard_dependents": "code behind the same guard", "decision_anchor": "decision evidence",
}
CONTEXT_ROWS = 25


def _sorted(fs: list[Finding]) -> list[Finding]:
    return sorted(fs, key=lambda f: (f.actionability.verdict == "likely_non_actionable", SEV_ORDER[f.severity.level], -f.risk_score))


def _sev(f: Finding) -> str:
    if f.severity.cvss_score is None:
        return f.severity.level.upper()
    if f.severity.level == "info":
        return f"INFO (base CVSS {f.severity.cvss_score:.1f}, discounted: non-actionable)"
    return f"{f.severity.level.upper()} {f.severity.cvss_score:.1f}"


# ---------------------------------------------------------------- PR comment
def to_markdown(r: ScanResult, show_unrelated: bool = False) -> str:
    out: list[str] = []
    title = f"Ripple security review — {r.patch or r.revision or r.repo}"
    out.append(f"## {title}")
    if r.gate:
        g = r.gate
        out.append(f"**Gate: {BADGE[g.verdict]}** (mode `{g.mode}`{', would block' if g.mode == 'observe' and g.would_block else ''})  ")
        out.extend(f"- {reason}" for reason in g.reasons)
        for b in g.blocking:
            out.append(f"- ⛔ {b}")
    if r.attack_surface:
        a = r.attack_surface
        out.append(f"\n### Attack-surface change\n**{a.verdict}**")
        for label, items in [("Routes added", a.routes_added), ("Routes removed", a.routes_removed), ("Auth changes", a.auth_changes),
                             ("API contract changes", a.contract_changes), ("Newly reachable sinks", a.newly_reachable_sinks),
                             ("Exposure changes", a.exposure_changes), ("Dependency changes", a.dependency_changes)]:
            if items:
                out.append(f"- {label}: " + "; ".join(f"`{i}`" if len(i) < 80 else i for i in items))
    if r.invalidated_decisions:
        out.append("\n### Decision memory: re-checked decisions")
        for d in r.invalidated_decisions:
            icon = "🔴 suspended" if d.effect == "suspended" else "🟢 still valid"
            out.append(f"- **{d.decision_id}** ({d.anchor}) {icon}: {d.detail}")
    counts = {s: len(r.by_status(s)) for s in STATUS_ORDER}
    summary = ", ".join(f"{n} {s.value}" for s, n in counts.items() if n)
    out.append(f"\n### Findings ({summary or 'none'})")
    for status in STATUS_ORDER:
        fs = _sorted(r.by_status(status))
        if not fs:
            continue
        if status == ChangeStatus.PRE_EXISTING_UNRELATED and not show_unrelated:
            out.append(f"\n<details><summary>{STATUS_TITLE[status]}: {len(fs)} finding(s), from the cached baseline, not re-scanned</summary>\n")
            out.extend(f"- {f.id} {_sev(f)} {f.vuln_type} — `{f.location.file}:{f.location.start_line}`" for f in fs)
            out.append("\n</details>")
            continue
        out.append(f"\n#### {STATUS_TITLE[status]}")
        for f in fs:
            out.extend(_finding_md(f))
    out.extend(_context_md(r))
    out.append("\n---")
    out.append(_coverage_line(r))
    return "\n".join(out) + "\n"


def _context_md(r: ScanResult) -> list[str]:
    """Diff mode: the unchanged code that was read, and the reason for each item (problem statement, scenario B)."""
    s = r.context_stats
    if s is None:
        return []
    items = [c for c in r.context_items if c.kind != "changed_hunk"]
    hunks = len(r.context_items) - len(items)
    out = ["\n### Context read, and why",
           f"Started from {hunks} changed hunk(s) in {len(r.changed_files)} file(s) and read {len(items)} unchanged item(s): "
           f"{s.files_in_scope} of {s.files_total} files, {s.loc_in_scope} of {s.loc_total} lines (scope `{s.scope_mode}`)."]
    if items:
        items.sort(key=lambda c: (not c.used_by_findings, c.depth))
        out += ["", "| Unchanged code | Kind | Why it was read | Used by |", "|---|---|---|---|"]
        for c in items[:CONTEXT_ROWS]:
            where = f"`{c.file}:{c.start_line}`" + (f" `{c.symbol}`" if c.symbol else "")
            why = c.rationale.replace("|", "/")
            out.append(f"| {where} | {KIND_LABEL.get(c.kind, c.kind)} | {why} | {', '.join(c.used_by_findings) or '-'} |")
        if len(items) > CONTEXT_ROWS:
            out.append(f"\n{len(items) - CONTEXT_ROWS} more item(s) are in the JSON report (`context_items`).")
    if r.pruned:
        out.append(f"\nLeft out to stay inside the budget: {len(r.pruned)} item(s), for example "
                   + "; ".join(f"`{p.file}` ({p.reason})" for p in r.pruned[:3]) + ".")
    out.extend(f"\nScope note: {e}" for e in s.escalations)
    return out


def _conf(f: Finding) -> str:
    """A non-actionable observation is reported with the confidence in that verdict, as the organisers' examples do."""
    if f.actionability.verdict == "likely_non_actionable":
        grounded = bool(f.actionability.assumptions) or any(e.kind in {"sanitizer", "pack", "config", "dependency", "auth"} for e in f.evidence)
        return f"confidence in this verdict {'high' if grounded else 'medium'}"
    return f"confidence {f.confidence.level} ({f.confidence.score:.2f})"


def _finding_md(f: Finding) -> list[str]:
    na = " · _likely non-actionable_" if f.actionability.verdict == "likely_non_actionable" else ""
    nc = " · _needs context_" if f.actionability.verdict == "needs_context" else ""
    lines = [f"\n**{f.id} · {_sev(f)} · {f.priority} · {f.vuln_type}**{na}{nc}  ",
             f"`{f.location.file}:{f.location.start_line}` in `{f.location.symbol or '<module>'}` · {f.cwe or ''} {f.owasp_2025 or ''} · "
             f"{_conf(f)} · tools: {', '.join(f.tools)}  "]
    if f.caused_by:
        lines.append("Caused by: " + "; ".join(f"`{c.file}:{c.line}` {c.fact}" for c in f.caused_by[:3]) + "  ")
    if f.change_rationale:
        lines.append(f"Why this status: {f.change_rationale}  ")
    if f.exploitability.entry_points:
        auth = {True: "authenticated", False: "unauthenticated", None: "auth unknown"}[f.exploitability.authenticated]
        lines.append(f"Reachable from: {', '.join(f.exploitability.entry_points[:3])} ({auth})  ")
    if f.actionability.reasons and f.actionability.verdict != "actionable":
        lines.append("Context: " + "; ".join(f.actionability.reasons[:2]) + "  ")
    if f.actionability.confirmation_question:
        lines.append(f"❓ Engineer confirmation needed: {f.actionability.confirmation_question}  ")
    for m in f.memory_matches[:2]:
        lines.append(f"🧠 Memory {m.decision_id} ({m.disposition}): **{m.applicability}** — {'; '.join(m.reasons[:2])}  ")
    fixes = [p for p in f.precedents if p.fix_summary]
    if fixes:
        p = fixes[0]
        lines.append(f"📚 Precedent {p.id} ({p.system}): {p.fix_summary}{' (verified)' if p.verified else ''}  ")
    live = f.actionability.verdict != "likely_non_actionable" and f.change_status != ChangeStatus.RESOLVED
    if f.impact and live:
        lines.append(f"Impact: {f.impact}  ")
    lines.append(f"Fix: {f.remediation.summary}")
    if f.sla_due and f.actionability.verdict == "actionable" and f.change_status != ChangeStatus.RESOLVED:
        lines[-1] += f" · due {f.sla_due.isoformat()}"
    lines[-1] += "  "
    if f.remediation.standard_ref and live:
        lines.append(f"Standard: {f.remediation.standard_ref}  ")
    if f.remediation.verify_step and live:
        lines.append(f"Verify: {f.remediation.verify_step}  ")
    evidence = [e for e in f.evidence if e.detail][:4]
    if evidence:
        lines.append("Evidence:")
        lines += [f"- `{e.file}:{e.line}` {e.detail}" if e.file and e.line else f"- {e.detail}" for e in evidence]
    return lines


def _coverage_line(r: ScanResult) -> str:
    c = r.coverage
    parts = [f"Coverage: {c.files_analysed}/{c.files_total} files", f"{c.routes} routes ({c.routes_with_auth} with auth)",
             f"call edges {c.edges_resolved} resolved / {c.edges_unresolved} unresolved"]
    if c.not_analysed:
        parts.insert(1, "⚠️ not analysed (no rules): " + ", ".join(f"{lang} {n}" for lang, n in sorted(c.not_analysed.items())))
    if r.context_stats:
        s = r.context_stats
        parts.append(f"context {s.items} items, {s.files_in_scope}/{s.files_total} files, {s.loc_in_scope}/{s.loc_total} LOC (scope `{s.scope_mode}`)")
    parts.append("scanners: " + ", ".join(f"{k}={v}" for k, v in c.scanners.items()))
    if c.scanner_errors:
        parts.append(f"⚠️ {len(c.scanner_errors)} scanner error(s)")
    if c.unknown_decorators:
        parts.append(f"{len(c.unknown_decorators)} unknown decorator(s)")
    parts.append(f"model review: {c.model_review}")
    parts.append(f"{r.duration_ms:.0f} ms · Ripple {__version__}")
    return "<sub>" + " · ".join(parts) + "</sub>"


# ---------------------------------------------------------------- SARIF
SARIF_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}


def to_sarif(r: ScanResult) -> dict:
    rules: dict[str, dict] = {}
    results = []
    for f in r.findings:
        if f.change_status == ChangeStatus.RESOLVED:
            continue
        rules.setdefault(f.rule_id, {
            "id": f.rule_id, "name": f.rule_family, "shortDescription": {"text": f.vuln_type},
            "helpUri": f"https://cwe.mitre.org/data/definitions/{f.cwe.split('-')[1]}.html" if f.cwe and "-" in f.cwe else None,
            "properties": {"tags": [t for t in [f.cwe, f.owasp_2025, *f.compliance] if t], "security-severity": str(f.severity.cvss_score or 0.0)},
        })
        res = {
            "ruleId": f.rule_id, "level": SARIF_LEVEL[f.severity.level],
            "message": {"text": f"{f.message} [{f.status_label}]"},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": f.location.file},
                                                 "region": {"startLine": f.location.start_line, "endLine": f.location.end_line}},
                           "logicalLocations": [{"name": f.location.symbol}] if f.location.symbol else []}],
            "partialFingerprints": {"ripple/v1": f.fingerprint},
            "properties": {
                "change_status": f.change_status.value, "actionability": f.actionability.verdict, "disposition": f.disposition,
                "confidence": f.confidence.level, "priority": f.priority, "cvss_vector": f.severity.cvss_vector,
                "caused_by": [c.model_dump() for c in f.caused_by], "tools": f.tools,
                "impact": f.impact, "verify": f.remediation.verify_step, "standard": f.remediation.standard_ref,
            },
        }
        if f.actionability.verdict == "likely_non_actionable":
            res["suppressions"] = [{"kind": "external", "status": "underReview", "justification": "; ".join(f.actionability.reasons)[:500]}]
        results.append(res)
    for rule in rules.values():
        if rule["helpUri"] is None:
            del rule["helpUri"]
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
        "runs": [{"tool": {"driver": {"name": "Ripple", "version": __version__, "informationUri": "https://github.com/ewfx/codeiton26-uc10-t49",
                                      "rules": list(rules.values())}},
                  "results": results,
                  "properties": {"mode": r.mode, "gate": r.gate.verdict if r.gate else None, "scan_id": r.scan_id}}],
    }


def to_json(r: ScanResult) -> str:
    return r.model_dump_json(indent=2)


# ---------------------------------------------------------------- assessment worksheet
def to_assessment(r: ScanResult, reviewer: str = "Ripple (automated; engineer to confirm)", include_unrelated: bool = False) -> str:
    out = [f"# Assessment — {r.patch or r.revision or r.repo}", "",
           f"Generated by Ripple {__version__} on {date.today().isoformat()}. One worksheet per reportable item, following "
           "`participant_reference/assessment_template.md`. Facts (code, evidence) and inferences (classification, confidence) are labelled.", ""]
    items = [f for f in _sorted(r.findings) if include_unrelated or f.change_status != ChangeStatus.PRE_EXISTING_UNRELATED]
    ctx = [c for c in r.context_items if c.kind not in {"changed_hunk"}]
    for n, f in enumerate(items, 1):
        changed = ", ".join(f"{c.file}:{c.line}" for c in f.caused_by) or (", ".join(r.changed_files) if r.changed_files else "full repository (no diff)")
        related = [c for c in ctx if f.id in c.used_by_findings][:6]
        ev_lines = [f"{e.file}:{e.line} — {e.detail}" for e in f.evidence[:5]]
        out += [
            "```text",
            f"Assessment ID: {f.id}",
            f"Reviewed revision or patch: {r.patch or r.revision or 'working tree'}",
            f"Reviewer: {reviewer}",
            f"Date: {date.today().isoformat()}",
            "",
            "1. Scope",
            f"   - Changed files and lines: {changed}",
            "   - Relevant unchanged context: " + ("; ".join(f"{c.file}:{c.start_line} ({c.kind}: {c.rationale})" for c in related) or "none needed beyond the enclosing function"),
            "   - External assumptions: " + ("; ".join(f.actionability.assumptions) or "none"),
            "",
            "2. Observation",
            f"   - [fact] {f.message}",
            "   - [fact] Entry points: " + (", ".join(f.exploitability.entry_points) or "none found (reachability not determined)")
            + f"; authenticated: {f.exploitability.authenticated}",
            "",
            "3. Classification",
            f"   - Category and standard mapping: {f.vuln_type}; {f.cwe or '-'}; {f.owasp_2025 or '-'}; " + "; ".join(f.compliance),
            f"   - Rule or policy basis: {f.remediation.standard_ref or 'no secure coding standard document found in this repository'}",
            f"   - Severity: [inference] {_sev(f)} {f.severity.cvss_vector or ''}",
            f"   - Confidence: [inference] {_conf(f)} — " + "; ".join(x.name for x in f.confidence.factors[:5]),
            f"   - Disposition: {f.disposition}   (change status: {f.status_label})",
            "",
            "4. Evidence",
            f"   - File, symbol, and line or patch hunk: {f.location.file}:{f.location.start_line} {f.location.symbol or ''}",
            *[f"     [fact] {e}" for e in ev_lines],
            "   - Request or test sequence: " + (f"generated regression test in the fix verifier ({f.remediation.verification.verdict})"
                                                 if f.remediation.verification else "run `ripple fix " + f.id + " --verify` to generate and run one"),
            f"   - Expected versus observed result: expected {_expected(f)}; observed {f.message}",
            "",
            "5. Impact and recommendation",
            "   - Affected asset or boundary: " + (", ".join(f.exploitability.entry_points[:2]) or f.location.file),
            f"   - Impact: [inference] {f.impact or '-'}",
            f"   - Proposed engineering outcome: {f.remediation.summary}",
            f"   - Verification step: {f.remediation.verify_step or 'the finding is gone on rescan'} "
            "Proof: `ripple fix --verify` (rescan, repository tests, generated regression test)",
            "   - Engineer confirmation needed: " + (f.actionability.confirmation_question or "no"),
            "```",
            "",
        ]
        if n == len(items):
            break
    if not items:
        out.append("No reportable items in scope.")
    return "\n".join(out) + "\n"


def _expected(f: Finding) -> str:
    return {
        "sqli": "request values bound as query parameters", "missing_auth": "the route requires the same authentication as its siblings",
        "missing_authz": "the handler makes the same access check as its neighbours before using the identifier",
        "path_traversal": "the resolved path stays inside the storage root", "ssrf": "outbound destinations checked against an approved list",
        "sensitive_logging": "credentials and tokens never written to logs", "error_echo": "error responses omit submitted sensitive values",
    }.get(f.rule_family, "the secure-coding standard is met")


def render(r: ScanResult, fmt: str) -> str:
    if fmt == "md":
        return to_markdown(r)
    if fmt == "sarif":
        return json.dumps(to_sarif(r), indent=2)
    if fmt == "json":
        return to_json(r)
    if fmt == "assessment":
        return to_assessment(r)
    if fmt == "editor":
        return to_editor(r)
    raise ValueError(f"unknown format {fmt!r}; use md|sarif|json|assessment|editor")


def to_editor(r: ScanResult) -> str:
    """One line per finding, ``file:line:column: severity: message [rule]``: the form an editor's problem matcher
    reads, so findings show in the Problems list and as underlines (code/ide/vscode/tasks.json)."""
    level = {"critical": "error", "high": "error", "medium": "warning"}
    lines = []
    for f in r.findings:
        if f.change_status.value == "resolved" or f.actionability.verdict == "likely_non_actionable":
            continue
        status = "" if r.mode == "full" else f" ({f.change_status.value.replace('_', ' ')})"
        text = " ".join(f"{f.vuln_type}: {f.message}{status}".split())
        lines.append(f"{f.location.file}:{f.location.start_line}:1: {level.get(f.severity.level, 'info')}: {text} [{f.rule_id}]")
    return "\n".join(lines) + ("\n" if lines else "")
