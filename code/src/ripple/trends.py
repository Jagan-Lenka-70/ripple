"""Trends over the scans this instance has saved (``RIPPLE_HOME/scans``). Nothing here is sample data: an
instance that has run no scan shows nothing."""

from __future__ import annotations

from collections import Counter
from pathlib import Path
from statistics import median
from typing import Any

from .models import ScanResult
from .store import scans_dir

SEVERITIES = ["critical", "high", "medium", "low", "info"]
CAUSED = {"newly_introduced", "modified", "exposed_by_change"}


def _load(home: Path) -> list[ScanResult]:
    out = []
    for p in scans_dir(home).glob("*.json"):
        try:
            out.append(ScanResult.model_validate_json(p.read_text(encoding="utf-8")))
        except ValueError:
            continue
    return sorted(out, key=lambda r: r.started_at)


def summarise(scans: list[ScanResult], repo: str | None = None) -> dict[str, Any]:
    repos = sorted({r.repo for r in scans})
    if repo:
        scans = [r for r in scans if r.repo == repo]
    full, changes = [], []
    for r in scans:
        open_ = [f for f in r.findings if f.change_status.value != "resolved" and f.actionability.verdict != "likely_non_actionable"]
        sev = Counter(f.severity.level for f in open_)
        row: dict[str, Any] = {"scan_id": r.scan_id, "repo": r.repo, "started_at": r.started_at, "gate": r.gate.verdict if r.gate else None,
                               "duration_ms": round(r.duration_ms), "by_severity": {s: sev.get(s, 0) for s in SEVERITIES}}
        if r.mode == "full":
            full.append({**row, "open": len(open_), "critical_high": sev.get("critical", 0) + sev.get("high", 0)})
        else:
            caused = [f for f in r.findings if f.change_status.value in CAUSED]
            changes.append({**row, "change": r.patch, "caused": len(caused),
                            "caused_critical_high": sum(1 for f in caused if f.severity.level in {"critical", "high"}),
                            "resolved": sum(1 for f in r.findings if f.change_status.value == "resolved"),
                            "decisions_suspended": len(r.invalidated_decisions)})
    latest: dict[str, ScanResult] = {}
    for r in scans:
        if r.mode == "full":
            latest[r.repo] = r
    types = Counter(f.vuln_type for r in latest.values() for f in r.findings if f.actionability.verdict != "likely_non_actionable")
    blocked = [c for c in changes if c["gate"] == "BLOCK"]
    return {
        "repos": repos, "repo": repo,
        "totals": {"scans": len(scans), "full_scans": len(full), "changes": len(changes), "changes_blocked": len(blocked),
                   "critical_high_stopped": sum(c["caused_critical_high"] for c in blocked),
                   "findings_resolved_by_changes": sum(c["resolved"] for c in changes),
                   "median_scan_ms": round(median(r.duration_ms for r in scans)) if scans else None},
        "full_scans": full[-30:], "changes": changes[-30:],
        "types": [{"vuln_type": t, "count": n} for t, n in types.most_common(8)],
    }


def trends(home: Path, repo: str | None = None) -> dict[str, Any]:
    return summarise(_load(home), repo)
