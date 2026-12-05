"""Reviewer summary: on one result, what Ripple checked, what it could not check, and who needs to act.

It is derived only from the scan result, so it says nothing the findings, gate and coverage do not already
contain. Its purpose is to stop a PASS being read as "secure" and to make the next step obvious for each role.
"""
from __future__ import annotations

from typing import Any

from .models import ScanResult


def review_summary(scan: ScanResult) -> dict[str, Any]:
    c = scan.coverage
    checked = [
        f"{c.files_analysed} of {c.files_total} files analysed",
        f"{c.routes} route(s), {c.routes_with_auth} with an authorisation control",
        f"{c.edges_resolved} call edge(s) followed inside the repository",
    ]
    if c.packs_matched:
        checked.append("knowledge packs: " + ", ".join(c.packs_matched))
    checked += [f"scanner {name}: {state}" for name, state in sorted(c.scanners.items())]

    not_checked = []
    gaps = getattr(c, "not_analysed", {}) or {}
    if gaps:
        not_checked.append("no rules for " + ", ".join(f"{lang} ({n} file(s))" for lang, n in sorted(gaps.items()))
                           + ": these files were not analysed")
    outside = c.files_total - c.files_analysed - sum(gaps.values())
    if outside > 0:
        not_checked.append(f"{outside} file(s) outside the selected scope were not read in this run")
    if c.edges_unresolved:
        not_checked.append(f"{c.edges_unresolved} call(s) could not be resolved to code in this repository "
                           "(libraries, dynamic dispatch) and were not followed")
    if c.skipped_files:
        not_checked.append(f"{len(c.skipped_files)} file(s) skipped: " + ", ".join(c.skipped_files[:3])
                           + (" ..." if len(c.skipped_files) > 3 else ""))
    if c.unknown_decorators:
        not_checked.append("decorators Ripple does not recognise (they may be authorisation controls): "
                           + ", ".join(c.unknown_decorators[:4]))
    not_checked += [f"scanner error: {e}" for e in c.scanner_errors]
    not_checked.append(f"model review: {c.model_review}")

    # gate.blocking entries start with the finding id, followed by a description
    blocking = {b.split()[0] for b in scan.gate.blocking if b.strip()} if scan.gate else set()
    by_id = {f.id: f for f in scan.findings}
    needs_context = [f for f in scan.findings if f.actionability.verdict == "needs_context"]
    # applicability is likely_applicable[...] or needs_review_<reason> (memory.py)
    confirm = [f for f in scan.findings if f.memory_matches and f.memory_matches[0].applicability.startswith("likely_applicable")]
    revisit = [f for f in scan.findings if f.memory_matches and not f.memory_matches[0].applicability.startswith("likely_applicable")]
    drift = [d for d in getattr(scan, "invalidated_decisions", []) or [] if d.effect == "suspended"]

    def where(f) -> str:
        return f"{f.vuln_type} at {f.location.file}:{f.location.start_line}"

    actions = []
    if blocking:
        actions.append({"who": "Developer", "what": f"Fix {len(blocking)} blocking finding(s) before merge",
                        "items": [where(by_id[i]) for i in sorted(blocking) if i in by_id][:5]})
    if needs_context:
        actions.append({"who": "Deployment or service owner", "what": f"Answer {len(needs_context)} question(s) that need deployment context",
                        "items": [where(f) for f in needs_context][:5]})
    if revisit or drift:
        items = [f"{f.memory_matches[0].decision_id} ({f.memory_matches[0].applicability}) on {where(f)}" for f in revisit][:5]
        items += [f"{d.decision_id} suspended: {d.detail}" for d in drift][:5]
        actions.append({"who": "AppSec reviewer", "what": f"Revisit {len(revisit) + len(drift)} earlier decision(s) that no longer apply as recorded",
                        "items": items})
    if confirm:
        actions.append({"who": "Reviewer", "what": f"Confirm {len(confirm)} earlier decision(s) still apply",
                        "items": [f"{f.memory_matches[0].decision_id} on {where(f)}" for f in confirm][:5]})
    if gaps:
        actions.append({"who": "AppSec reviewer", "what": "Run a scanner that covers " + ", ".join(sorted(gaps)) + " and import its SARIF",
                        "items": (getattr(c, "not_analysed_files", []) or [])[:5]})
    if not actions:
        actions.append({"who": "Nobody", "what": "No action is required for this result", "items": []})

    verdict = scan.gate.verdict if scan.gate else "n/a"
    caveat = ("PASS means none of the checks listed under 'Checked' fired on the selected scope. It is not a statement that the code is secure."
              if verdict == "PASS" else "The gate result covers only what is listed under 'Checked'.")
    return {"gate": verdict, "checked": checked, "not_checked": not_checked, "actions": actions, "caveat": caveat}


CVSS_METRICS = {
    "AV": ("Attack vector", {"N": "network", "A": "adjacent network", "L": "local", "P": "physical"}),
    "AC": ("Attack complexity", {"L": "low", "H": "high"}),
    "PR": ("Privileges required", {"N": "none", "L": "low (an authenticated user)", "H": "high"}),
    "UI": ("User interaction", {"N": "none", "R": "required"}),
    "S": ("Scope", {"U": "unchanged", "C": "changed"}),
    "C": ("Confidentiality impact", {"H": "high", "L": "low", "N": "none"}),
    "I": ("Integrity impact", {"H": "high", "L": "low", "N": "none"}),
    "A": ("Availability impact", {"H": "high", "L": "low", "N": "none"}),
}


def cvss_breakdown(vector: str | None) -> list[dict[str, str]]:
    """Spell out a CVSS 3.1 base vector, metric by metric, so the score can be checked by a reviewer."""
    out = []
    for part in (vector or "").split("/"):
        key, _, value = part.partition(":")
        if key in CVSS_METRICS:
            name, values = CVSS_METRICS[key]
            out.append({"metric": key, "name": name, "value": value, "meaning": values.get(value, value)})
    return out
