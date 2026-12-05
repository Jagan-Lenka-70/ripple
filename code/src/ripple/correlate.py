"""Correlation: merge the same issue reported by several tools into one finding.

Two results are the same issue when they share a file and rule family and
either sit within a few lines of each other or in the same enclosing symbol.
The built-in finding (richest evidence) stays primary; the others contribute
their tool name and evidence. Corroboration later raises confidence.
"""

from __future__ import annotations

from .models import Finding

LINE_WINDOW = 3


def correlate(findings: list[Finding]) -> list[Finding]:
    ordered = sorted(findings, key=lambda f: (f.origin != "builtin", "ripple" not in f.tools))
    merged: list[Finding] = []
    for f in ordered:
        target = next((m for m in merged if _same(m, f)), None)
        if target is None:
            merged.append(f)
            continue
        for tool in f.tools:
            if tool not in target.tools:
                target.tools.append(tool)
        target.evidence.extend(e for e in f.evidence if e.kind == "scanner" and e not in target.evidence)
    return merged


def _same(a: Finding, b: Finding) -> bool:
    if a.location.file != b.location.file:
        return False
    if "ripple" in a.tools and "ripple" in b.tools:
        # Two findings from Ripple's own rules are separate sinks by construction (two vulnerable packages on
        # adjacent lines, two queries in one function). Only results from different tools are merged.
        return a.fingerprint == b.fingerprint
    fam_a, fam_b = a.rule_family, b.rule_family
    if fam_a != fam_b and "external" not in {fam_a, fam_b}:
        return False
    if fam_a != fam_b and (a.cwe and b.cwe and a.cwe != b.cwe):
        return False
    close = abs(a.location.start_line - b.location.start_line) <= LINE_WINDOW or (
        a.location.start_line <= b.location.start_line <= a.location.end_line
    )
    same_symbol = a.location.symbol is not None and a.location.symbol == b.location.symbol and fam_a == fam_b
    return close or same_symbol
