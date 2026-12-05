"""Contextual severity (CVSS 3.1 base), evidence-based confidence and priority.

The CVSS vector is derived from evidence (route reachability sets AV, the auth
guard sets PR); the catalogue supplies per-family impact defaults. The vector
and the reason for each metric are stored on the finding.
"""

from __future__ import annotations

import re

import math
from datetime import date, timedelta
from typing import Any

from .catalog import CATALOG, VERIFY, impact_for
from .models import CHANGE_RELATED, ConfidenceFactor, Finding
from .validate import NO_PATH_FOUND

AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
AC = {"L": 0.77, "H": 0.44}
PR_U = {"N": 0.85, "L": 0.62, "H": 0.27}
UI = {"N": 0.85, "R": 0.62}
CIA = {"H": 0.56, "L": 0.22, "N": 0.0}
ROUTE_CONTEXT = {"xss", "sqli", "cmdi", "code_injection", "deserialization", "path_traversal", "ssrf", "missing_auth", "missing_authz", "probe_exposure", "weak_hash", "tls_verify_off", "signature_check_off"}


def roundup(value: float) -> float:
    as_int = round(value * 100000)
    if as_int % 10000 == 0:
        return as_int / 100000.0
    return (math.floor(as_int / 10000) + 1) / 10.0


def cvss31(av: str, ac: str, pr: str, ui: str, c: str, i: str, a: str) -> float:
    iss = 1 - (1 - CIA[c]) * (1 - CIA[i]) * (1 - CIA[a])
    impact = 6.42 * iss
    exploit = 8.22 * AV[av] * AC[ac] * PR_U[pr] * UI[ui]
    if impact <= 0:
        return 0.0
    return roundup(min(impact + exploit, 10))


def level_for(score: float) -> str:
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    if score > 0:
        return "low"
    return "info"


def score(f: Finding, policy: dict[str, Any], today: date | None = None) -> None:
    meta = CATALOG[f.rule_family]
    exp = f.exploitability
    av, pr = meta.default_av, meta.default_pr
    rationale: list[str] = []
    if f.rule_family in ROUTE_CONTEXT and exp.reachable:
        av = "N"
        rationale.append(f"AV:N reachable from HTTP entry point(s) {', '.join(exp.entry_points[:3])}")
        if exp.authenticated is False:
            pr = "N"
            rationale.append("PR:N at least one entry point has no authentication guard")
        elif any("role:" in step for step in exp.attack_path[:1]):
            pr = "H"
            rationale.append("PR:H entry point requires a privileged role")
        else:
            pr = "L"
            rationale.append("PR:L every entry point requires an authenticated principal")
    else:
        rationale.append(f"AV:{av} PR:{pr} family default ({meta.vuln_type}; no HTTP entry-point context applies)")
    if f.rule_family == "missing_auth":
        pr = "N"
    c, i, a = meta.c, meta.i, meta.a
    if f.rule_family == "vulnerable_dependency" and any("Advisory severity=critical" in (e.detail or "") for e in f.evidence):
        c = i = a = "H"   # the advisory itself is rated critical (remote code execution): do not score it with the family default
    vector = f"CVSS:3.1/AV:{av}/AC:{meta.ac}/PR:{pr}/UI:{meta.ui}/S:U/C:{c}/I:{i}/A:{a}"
    base = cvss31(av, meta.ac, pr, meta.ui, c, i, a)
    rationale.append(f"C:{c}/I:{i}/A:{a} " + ("from the advisory's critical rating" if (c, i, a) != (meta.c, meta.i, meta.a) else f"impact defaults for {f.cwe or meta.vuln_type}"))
    level = level_for(base)
    if f.rule_family == "external":
        level = _cap_to_tool_severity(f, level, rationale)
    if f.actionability.verdict == "likely_non_actionable":
        rationale.append("Shown as info: validated as likely non-actionable (" + "; ".join(f.actionability.reasons)[:140] + ")")
        level = "info"
    f.severity.level = level  # type: ignore[assignment]
    f.severity.cvss_vector = vector
    f.severity.cvss_score = base
    f.severity.rationale = rationale
    f.impact = impact_for(f.rule_family, exp.reachable, exp.authenticated)
    f.remediation.verify_step = VERIFY.get(f.rule_family)
    _confidence(f)
    _priority(f, policy, today or date.today())


TOOL_LEVEL = {"low": "low", "note": "low", "medium": "medium", "warning": "medium", "high": "high", "error": "high"}
ORDER = ["info", "low", "medium", "high", "critical"]


def _cap_to_tool_severity(f: Finding, level: str, rationale: list[str]) -> str:
    """Ripple has no rule (and no CVSS knowledge) for an unmapped external result: never rate it above the reporting tool."""
    for e in f.evidence:
        m = re.search(r"(?:severity=|level )(low|medium|high|note|warning|error)\b", e.detail or "", re.I)
        if m:
            cap = TOOL_LEVEL[m.group(1).lower()]
            if ORDER.index(cap) < ORDER.index(level):
                rationale.append(f"Capped at {cap}: the reporting tool rated it {m.group(1).lower()} and Ripple has no rule for this pattern")
                return cap
            return level
    return level


def _confidence(f: Finding) -> None:
    meta = CATALOG[f.rule_family]
    factors = [ConfidenceFactor(name="rule_prior", delta=meta.prior, evidence=f"{f.rule_id} prior")]
    exp = f.exploitability
    if len(set(f.tools)) >= 2:
        factors.append(ConfidenceFactor(name="corroborated", delta=0.1, evidence=f"reported by {', '.join(sorted(set(f.tools)))}"))
    if exp.user_controlled_input:
        factors.append(ConfidenceFactor(name="taint_to_request_input", delta=0.2, evidence="request input reaches the sink (stitched across calls)"))
    if exp.reachable and f.rule_family in ROUTE_CONTEXT:
        factors.append(ConfidenceFactor(name="reachable", delta=0.1, evidence=f"entry point(s): {', '.join(exp.entry_points[:3])}"))
    if f.rule_family in ROUTE_CONTEXT and (exp.reachable is False or any(e.detail.startswith(NO_PATH_FOUND) for e in f.evidence)):
        factors.append(ConfidenceFactor(name="no_entry_path_found", delta=-0.2, evidence="no call path from an entry point was found"))
    if f.rule_family == "missing_auth":
        if any(e.kind == "doc" for e in f.evidence):
            factors.append(ConfidenceFactor(name="requirement_says_auth", delta=0.15, evidence="a requirement document names this route with authentication"))
        if any("sibling routes" in e.detail for e in f.evidence):
            factors.append(ConfidenceFactor(name="sibling_consistency", delta=0.15, evidence="sibling routes are authenticated"))
    if f.rule_family == "missing_authz":
        factors.append(ConfidenceFactor(name="convention_inferred", delta=0.0, evidence="the access check is inferred from what neighbouring handlers call; "
                                        "name it under authorization_checks in the profile to make it explicit"))
    if f.actionability.verdict == "likely_non_actionable":
        factors.append(ConfidenceFactor(name="validated_non_actionable", delta=-0.4, evidence="; ".join(f.actionability.reasons)[:160]))
    if any(e.kind == "pack" and "heuristic" in e.detail for e in f.evidence):
        factors.append(ConfidenceFactor(name="heuristic_auth", delta=-0.05, evidence="auth recognised by name heuristic only"))
    total = max(0.05, min(0.99, sum(x.delta for x in factors)))
    f.confidence.score = round(total, 2)
    f.confidence.level = "high" if total >= 0.75 else "medium" if total >= 0.45 else "low"  # type: ignore[assignment]
    f.confidence.factors = factors


def _priority(f: Finding, policy: dict[str, Any], today: date) -> None:
    risk = (f.severity.cvss_score or 0) * f.confidence.score * (1.2 if f.change_status in CHANGE_RELATED else 1.0)
    if f.actionability.verdict == "likely_non_actionable":
        risk = min(risk, 1.0)
    f.risk_score = round(risk, 2)
    f.priority = "P0" if risk >= 7 else "P1" if risk >= 4.5 else "P2" if risk >= 2 else "P3"  # type: ignore[assignment]
    days = policy.get("sla_days", {}).get(f.severity.level)
    f.sla_due = today + timedelta(days=int(days)) if days and f.actionability.verdict == "actionable" else None
