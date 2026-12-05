"""Policy gate (policy-as-code).

Blocks promotion only on change-related critical/high findings with at least
medium confidence that no valid approved exception covers. Rollout modes:
``observe`` (record "would have blocked"), ``warn`` (report, exit 0) and
``block``. Scanner errors follow ``on_error`` and are always stated.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml

from .models import CHANGE_RELATED, ChangeStatus, Finding, GateResult

DEFAULT_POLICY = Path(__file__).with_name("policy_default.yaml")
CONF_RANK = {"low": 0, "medium": 1, "high": 2}


def load_policy(path: str | Path | None = None, repo: Path | None = None) -> dict[str, Any]:
    candidate = Path(path) if path else None
    if candidate is None and repo is not None and (repo / ".ripple" / "policy.yaml").is_file():
        candidate = repo / ".ripple" / "policy.yaml"
    data = yaml.safe_load((candidate or DEFAULT_POLICY).read_text(encoding="utf-8")) or {}
    if data.get("mode") not in {"observe", "warn", "block"}:
        raise ValueError(f"policy mode must be observe|warn|block, got {data.get('mode')!r}")
    data["_source"] = str(candidate or "built-in default")
    return data


def _matches(rule: dict[str, Any], f: Finding, full_mode: bool) -> bool:
    status = f.change_status.value
    if full_mode and status == ChangeStatus.BASELINE.value:
        status = "baseline"
    if f.severity.level not in rule.get("severity", []):
        return False
    if status not in rule.get("change_status", []):
        return False
    if CONF_RANK[f.confidence.level] < CONF_RANK[rule.get("min_confidence", "low")]:
        return False
    return f.actionability.verdict != "likely_non_actionable"


def evaluate(
    findings: list[Finding], policy: dict[str, Any], *, full_mode: bool, errors: list[str], exceptions: dict[str, str] | None = None,
    not_analysed: dict[str, int] | None = None,
) -> GateResult:
    """``exceptions`` maps finding fingerprint -> decision id of a valid approved accepted-risk decision.
    ``not_analysed`` maps language -> number of files in scope that no rule can read."""
    exceptions = exceptions or {}
    on_gap = policy.get("on_unanalysed", "warn")
    gaps = {} if on_gap == "ignore" else {k: v for k, v in (not_analysed or {}).items() if k not in set(policy.get("unanalysed_ignore", []))}
    mode = policy["mode"]
    blocking, warnings, reasons = [], [], []
    legacy = 0
    block_rules = list(policy.get("block_when", []))
    if full_mode and policy.get("block_on_baseline"):
        block_rules.append({"severity": ["critical", "high"], "change_status": ["baseline"], "min_confidence": "medium"})
    for f in findings:
        if f.change_status == ChangeStatus.RESOLVED:
            continue
        label = f"{f.id} {f.severity.level} {f.vuln_type} @ {f.location.file}:{f.location.start_line} [{f.change_status.value}]"
        if any(_matches(r, f, full_mode) for r in block_rules):
            if f.fingerprint in exceptions:
                warnings.append(f"{label}: covered by approved exception {exceptions[f.fingerprint]}")
                continue
            blocking.append(label)
        elif any(_matches(r, f, full_mode) for r in policy.get("warn_when", [])):
            warnings.append(label)
            if not full_mode and f.change_status not in CHANGE_RELATED:
                legacy += 1
    would_block = bool(blocking) or (bool(errors) and policy.get("on_error") == "block") or (bool(gaps) and on_gap == "block")
    if errors:
        reasons.append(f"{len(errors)} scanner error(s); on_error={policy.get('on_error')}: " + "; ".join(errors))
    if mode == "block" and would_block:
        verdict = "BLOCK"
    elif blocking or errors or gaps or len(warnings) > legacy:
        verdict = "WARN"
    else:
        verdict = "PASS"
    if blocking:
        reasons.append(f"{len(blocking)} critical/high finding(s) in the build with confidence ≥ medium and no approved exception: "
                       "promotion is blocked until each is fixed or covered by an approved, time-limited exception"
                       if full_mode and policy.get("block_on_baseline") else
                       f"{len(blocking)} change-related critical/high finding(s) with confidence ≥ medium and no approved exception")
    if policy.get("_release"):
        reasons.insert(0, "Release gate: the whole build is checked, including findings that existed before this change")
    if mode == "observe" and would_block:
        reasons.append("observe mode: this build WOULD have been blocked")
    if verdict == "WARN" and not blocking and len(warnings) > legacy:
        n = len(warnings) - legacy
        reasons.append(f"{n} critical/high finding(s) in the repository to review (a full scan reports; it blocks only when the policy "
                       "sets block_on_baseline)" if full_mode else
                       f"{n} change-related finding(s) to review before merge (below the block threshold: medium severity, "
                       "low confidence or needs context)")
    if legacy:
        reasons.append(f"{legacy} pre-existing critical/high finding(s) reported as legacy debt: not caused by this change, not blocking")
    if gaps:
        reasons.append(f"{sum(gaps.values())} file(s) in scope were NOT analysed: Ripple has no rules for "
                       + ", ".join(f"{lang} ({n})" for lang, n in sorted(gaps.items()))
                       + ". This result says nothing about them; import their scanner's results with --import-sarif")
    if verdict == "PASS":
        reasons.append("No critical/high finding in the analysed files; nothing blocks promotion" if full_mode else
                       "No change-related critical/high finding; nothing blocks promotion")
    return GateResult(verdict=verdict, mode=mode, would_block=would_block, blocking=blocking, warnings=warnings, errors=list(errors), reasons=reasons)  # type: ignore[arg-type]
