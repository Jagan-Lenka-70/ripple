"""Context comparison for one change: what Ripple says versus two simpler approaches a team might use instead.

1. Changed files only: the same engine, but it reads only the files the diff touches (no callers, guards or siblings).
2. Plain scanner + diff: scan the whole repository before and after, and call a finding "new" when its fingerprint
   is new. This is what most pipelines do today.

The purpose is to show, on the change the reviewer is looking at, where context changes the answer. When the change
is one of the labelled evaluation patches, the expected statuses are shown too, so the table is a measurement.
"""
from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml

from .engine import ScanOptions, diff_scan, full_scan
from .models import ChangeStatus, Finding, ScanResult

TRUTH = Path(__file__).resolve().parents[2] / "eval" / "ground_truth.yaml"
SERIOUS = {"critical", "high"}


def _key(f: Finding) -> str:
    return f"{f.rule_family}@{f.location.symbol}"


def _status(f: Finding) -> str:
    s = f.change_status.value
    return f"{s}+non_actionable" if f.actionability.verdict == "likely_non_actionable" and f.change_status != ChangeStatus.RESOLVED else s


def _plain_scanner_diff(repo: Path, patch_text: str, opts: ScanOptions) -> tuple[dict[str, str], str]:
    from .diffmode import apply_diff, parse_diff, workdir

    head = workdir() / "head"
    apply_diff(repo, parse_diff(patch_text), head)
    base = {f.fingerprint for f in full_scan(repo, opts).findings}
    head_findings = full_scan(head, opts).findings
    out: dict[str, str] = {}
    blocks = False
    for f in head_findings:
        new = f.fingerprint not in base
        out[_key(f)] = "newly_introduced" if new else "pre_existing"
        blocks |= new and f.severity.level in SERIOUS
    return out, "BLOCK" if blocks else "PASS"


def _expected(patch_name: str | None) -> dict[str, Any] | None:
    if not patch_name or not TRUTH.is_file():
        return None
    return (yaml.safe_load(TRUTH.read_text(encoding="utf-8")).get("scenario_b") or {}).get(patch_name)


def _matches(expected: str, got: str | None, plain: bool = False) -> bool:
    if got is None:
        return False
    if plain:  # the plain approach has only three labels
        expected = "pre_existing" if expected.startswith("pre_existing") else expected.split("+")[0]
    return got == expected


def compare(scan: ScanResult, repo: Path, patch_text: str, org_pack: str | None) -> dict[str, Any]:
    if scan.mode != "diff":
        raise ValueError("comparison needs a change (diff scan)")
    used_bandit = str(scan.coverage.scanners.get("bandit", "")).startswith("ran")
    opts = ScanOptions(org_pack=org_pack, use_bandit=used_bandit, scope="changed")
    changed = diff_scan(repo, patch_text=patch_text, opts=opts, patch_name=scan.patch)
    plain, plain_gate = _plain_scanner_diff(repo, patch_text, ScanOptions(org_pack=org_pack, use_bandit=used_bandit))

    ripple = {_key(f): f for f in scan.findings}
    changed_st = {_key(f): _status(f) for f in changed.findings}
    truth = _expected(scan.patch)
    expect: dict[str, str] = (truth or {}).get("expect") or {}

    rows = []
    keys = list(dict.fromkeys([*expect, *(k for k, f in ripple.items() if f.change_status.value not in ("pre_existing_unrelated",)
                                          or changed_st.get(k, "").startswith(("newly", "modified", "exposed")))]))
    for k in keys:
        f = ripple.get(k)
        r_st = _status(f) if f else None
        c_st = changed_st.get(k)
        p_st = plain.get(k)
        if not expect and r_st == c_st and (p_st or "").split("_")[0] == (r_st or "").split("_")[0]:
            continue  # all three agree; keep the table to the differences
        row = {"key": k, "what": f"{f.vuln_type} in {f.location.symbol}" if f else k, "ripple": r_st, "changed_only": c_st,
               "plain_scanner_diff": p_st, "expected": expect.get(k)}
        if k in expect:
            row["ok"] = {"ripple": _matches(expect[k], r_st), "changed_only": _matches(expect[k], c_st),
                         "plain_scanner_diff": _matches(expect[k], p_st, plain=True)}
        rows.append(row)

    def ctx(r: ScanResult) -> dict[str, Any]:
        s = r.context_stats
        return {"files": s.files_in_scope, "files_total": s.files_total, "loc": s.loc_in_scope, "loc_total": s.loc_total} if s else {}

    out: dict[str, Any] = {
        "patch": scan.patch, "rows": rows,
        "approaches": {
            "ripple": {"label": f"Ripple ({scan.context_stats.scope_mode if scan.context_stats else 'adaptive'} context)",
                       "gate": scan.gate.verdict if scan.gate else None, **ctx(scan)},
            "changed_only": {"label": "Changed files only", "gate": changed.gate.verdict if changed.gate else None, **ctx(changed)},
            "plain_scanner_diff": {"label": "Plain scanner + diff", "gate": plain_gate,
                                   "files": scan.coverage.files_total * 2, "files_total": scan.coverage.files_total,
                                   "note": "scans the whole repository twice; no reasons, no exposure"},
        },
        "labelled": bool(truth),
    }
    if truth:
        n = len(expect)
        for name in ("ripple", "changed_only", "plain_scanner_diff"):
            out["approaches"][name]["correct"] = sum(1 for r in rows if r.get("ok", {}).get(name))
            out["approaches"][name]["of"] = n
        out["expected_gate"] = truth.get("gate")
    return out
