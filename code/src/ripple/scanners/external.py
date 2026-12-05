"""External scanners: run Bandit when installed, and import SARIF 2.1.0 from any tool.

Imported results become ordinary findings and go through the same correlation,
validation, classification, memory and gate as built-in ones. Malformed input
is rejected with a reason, never guessed.
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

from ..catalog import BANDIT_FAMILY, CWE_FAMILY
from ..findings import make_finding
from ..index import RepoIndex
from ..models import EvidenceItem, Finding

CWE_RX = re.compile(r"CWE[-_ ]?(\d+)", re.I)
BANDIT_TIMEOUT_S = 120


def run_bandit(index: RepoIndex, files: set[str] | None, errors: list[str]) -> tuple[list[Finding], str]:
    """Run Bandit on the selected Python files. Returns (findings, status)."""
    targets = [f for f, info in index.files.items() if info.language == "python" and not info.is_test and (files is None or f in files)]
    if not targets:
        return [], "skipped (no python files in scope)"
    if shutil.which("bandit") is None and not _module_available("bandit"):
        return [], "not installed"
    cmd = [sys.executable, "-m", "bandit", "-q", "-f", "json", *targets]
    try:
        proc = subprocess.run(cmd, cwd=index.root, capture_output=True, text=True, timeout=BANDIT_TIMEOUT_S, check=False)
        data = json.loads(proc.stdout or "{}")
    except subprocess.TimeoutExpired:
        errors.append(f"bandit timed out after {BANDIT_TIMEOUT_S}s")
        return [], "timeout"
    except json.JSONDecodeError:
        errors.append("bandit produced unreadable output")
        return [], "error"
    out = []
    for r in data.get("results", []):
        family = BANDIT_FAMILY.get(r.get("test_id", ""), "external")
        rel = Path(r["filename"]).as_posix()
        fn = index.function_at(rel, r["line_number"])
        f = make_finding(
            family=family, rule_id=f"bandit.{r['test_id']}", file=rel, start=r["line_number"], symbol=fn.short if fn else None,
            snippet=index.line(rel, r["line_number"]), message=f"Bandit {r['test_id']}: {r['issue_text']}", tools=["bandit"],
            cwe=f"CWE-{r['issue_cwe']['id']}" if r.get("issue_cwe") else None,
            evidence=[EvidenceItem(kind="scanner", file=rel, line=r["line_number"], detail=f"bandit {r['test_id']} severity={r['issue_severity']} confidence={r['issue_confidence']}")],
        )
        line_text = index.line(rel, r["line_number"]) or ""
        if re.search(r"#\s*(nosec|noqa:\s*S\d+)", line_text):  # the team already reviewed and suppressed this line
            f.actionability.verdict = "likely_non_actionable"
            f.disposition = "non_actionable"
            f.actionability.reasons.append("Suppressed in code by the team (" + re.search(r"#\s*(nosec|noqa:\s*S\d+)", line_text).group(0)
                                           + "); shown so the suppression itself can be reviewed")
        elif r.get("test_id", "").startswith(("B40", "B41")):  # import-only advisories: the call itself is analysed by Ripple's rules
            f.actionability.verdict = "likely_non_actionable"
            f.disposition = "non_actionable"
            f.actionability.reasons.append("Bandit import advisory: importing a module is not a vulnerability; calls into it are analysed separately")
        out.append(f)
    version = data.get("generated_at", "")
    return out, f"ran on {len(targets)} file(s) {version}".strip()


def _module_available(name: str) -> bool:
    try:
        __import__(name)
    except ImportError:
        return False
    return True


def import_sarif(path: Path, index: RepoIndex, errors: list[str]) -> list[Finding]:
    """Convert a SARIF 2.1.0 log into findings (origin = imported_sarif)."""
    try:
        log = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        errors.append(f"SARIF {path.name} rejected: {exc}")
        return []
    if not isinstance(log, dict) or not str(log.get("version", "")).startswith("2.1") or not isinstance(log.get("runs"), list):
        errors.append(f"SARIF {path.name} rejected: not a SARIF 2.1.x log (version/runs missing)")
        return []
    out: list[Finding] = []
    for run in log["runs"]:
        driver = run.get("tool", {}).get("driver", {})
        tool = str(driver.get("name", "sarif-import")).lower()
        rules = {r.get("id"): r for r in driver.get("rules", []) if isinstance(r, dict)}
        for res in run.get("results", []):
            try:
                out.append(_sarif_result(res, rules, tool, index))
            except (KeyError, IndexError, TypeError, ValueError) as exc:
                errors.append(f"SARIF {path.name}: result skipped ({type(exc).__name__}: {exc})")
    return out


def _sarif_result(res: dict[str, Any], rules: dict[str, Any], tool: str, index: RepoIndex) -> Finding:
    loc = res["locations"][0]["physicalLocation"]
    uri = loc["artifactLocation"]["uri"].removeprefix("file://")
    rel = _relativise(uri, index)
    line = int(loc.get("region", {}).get("startLine", 1))
    rule_id = res.get("ruleId", "unknown")
    rule = rules.get(rule_id, {})
    cwe = _find_cwe(rule) or _find_cwe(res)
    family = CWE_FAMILY.get(cwe or "", BANDIT_FAMILY.get(rule_id, "external"))
    fn = index.function_at(rel, line) if rel in index.files else None
    msg = res.get("message", {}).get("text", rule_id)
    return make_finding(
        family=family, rule_id=f"{tool}.{rule_id}", file=rel, start=line, symbol=fn.short if fn else None,
        snippet=index.line(rel, line) if rel in index.files else msg, message=f"{tool}: {msg}", tools=[tool],
        origin="imported_sarif", cwe=cwe,
        evidence=[EvidenceItem(kind="scanner", file=rel, line=line, detail=f"Imported from SARIF ({tool} rule {rule_id}, level {res.get('level', 'n/a')}); CWE {cwe or 'unmapped'}")],
    )


def _find_cwe(obj: Any) -> str | None:
    match = CWE_RX.search(json.dumps(obj)) if obj else None
    return f"CWE-{match.group(1)}" if match else None


def _relativise(uri: str, index: RepoIndex) -> str:
    uri = uri.replace("\\", "/")
    if uri in index.files:
        return uri
    for rel in index.files:
        if uri.endswith("/" + rel) or rel.endswith("/" + uri.lstrip("./")) or rel == uri.lstrip("./"):
            return rel
    return uri.lstrip("./")
