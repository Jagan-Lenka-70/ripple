"""Scan results on disk (``RIPPLE_HOME/scans``) so the CLI, API and UI read the same records."""

from __future__ import annotations

import re
from pathlib import Path

from .models import Finding, ScanResult

_ID = re.compile(r"^[A-Za-z0-9_-]{1,64}$")


def scans_dir(home: Path) -> Path:
    d = home / "scans"
    d.mkdir(parents=True, exist_ok=True)
    return d


def save_scan(home: Path, r: ScanResult) -> Path:
    p = scans_dir(home) / f"{r.scan_id}.json"
    p.write_text(r.model_dump_json(), encoding="utf-8")
    (scans_dir(home) / "latest").write_text(r.scan_id, encoding="utf-8")
    return p


def save_patch(home: Path, scan_id: str, text: str) -> None:
    """Keep the diff a user pasted or uploaded for this scan."""
    if _ID.match(scan_id):
        (scans_dir(home) / f"{scan_id}.patch").write_text(text, encoding="utf-8")


def load_patch(home: Path, scan_id: str) -> str | None:
    p = scans_dir(home) / f"{scan_id}.patch"
    return p.read_text(encoding="utf-8") if _ID.match(scan_id) and p.is_file() else None


def load_scan(home: Path, scan_id: str = "latest") -> ScanResult:
    d = scans_dir(home)
    if scan_id == "latest":
        latest = d / "latest"
        if not latest.is_file():
            raise FileNotFoundError("no scan recorded yet; run `ripple scan` first")
        scan_id = latest.read_text(encoding="utf-8").strip()
    if not _ID.match(scan_id):
        raise ValueError(f"invalid scan id {scan_id!r}")
    p = d / f"{scan_id}.json"
    if not p.is_file():
        raise FileNotFoundError(f"unknown scan {scan_id}")
    return ScanResult.model_validate_json(p.read_text(encoding="utf-8"))


def list_scans(home: Path) -> list[dict]:
    out = []
    for p in sorted(scans_dir(home).glob("*.json"), key=lambda x: x.stat().st_mtime, reverse=True):
        try:
            r = ScanResult.model_validate_json(p.read_text(encoding="utf-8"))
        except ValueError:
            continue
        out.append({"scan_id": r.scan_id, "mode": r.mode, "repo": r.repo, "patch": r.patch, "started_at": r.started_at,
                    "gate": r.gate.verdict if r.gate else None, "findings": len(r.findings), "duration_ms": round(r.duration_ms)})
    return out


def find_finding(r: ScanResult, finding_id: str) -> Finding:
    for f in r.findings:
        if f.id == finding_id or f.fingerprint == finding_id:
            return f
    raise KeyError(f"finding {finding_id} not in scan {r.scan_id}")
