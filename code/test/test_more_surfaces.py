"""JavaScript and Java statement rules, the trends summary, and the editor output."""

from __future__ import annotations

import json
import re
from pathlib import Path

from conftest import ATLAS, ORG
from fastapi.testclient import TestClient

from ripple.engine import ScanOptions, diff_scan, full_scan
from ripple.reports import render
from ripple.trends import summarise

ROOT = Path(__file__).resolve().parents[2]
POLYGLOT = ROOT / "code" / "samples" / "polyglot"
PATCH = ROOT / "code" / "samples" / "patches" / "polyglot-refund-lookup.patch"


def test_javascript_and_java_weaknesses_are_found_and_safe_code_is_left_alone() -> None:
    r = full_scan(POLYGLOT, ScanOptions(use_bandit=False))
    found = {(f.rule_id, f.location.file.split("/")[-1], f.location.start_line) for f in r.findings}
    assert found == {("RIPPLE-JS-SQLI", "server.js", 16), ("RIPPLE-JS-CMDI", "server.js", 26), ("RIPPLE-JS-TLS", "server.js", 8),
                     ("RIPPLE-JAVA-SQLI", "OrderDao.java", 17), ("RIPPLE-JAVA-WEAK-HASH", "OrderDao.java", 21),
                     ("RIPPLE-JAVA-DESERIALIZATION", "OrderDao.java", 25)}
    assert r.coverage.not_analysed == {}
    sqli = next(f for f in r.findings if f.rule_id == "RIPPLE-JS-SQLI")
    assert sqli.location.symbol == "GET /orders/search"
    assert any("no call graph or data flow" in e.detail for e in sqli.evidence)      # the limit is on the finding itself


def test_a_change_to_javascript_is_blocked_on_the_line_it_adds() -> None:
    r = diff_scan(POLYGLOT, patch_text=PATCH.read_text(encoding="utf-8"), opts=ScanOptions(use_bandit=False))
    new = [f for f in r.findings if f.change_status.value == "newly_introduced"]
    assert r.gate.verdict == "BLOCK" and [f.rule_id for f in new] == ["RIPPLE-JS-SQLI"]
    assert [c.line for c in new[0].caused_by] == [30]
    assert all(f.change_status.value.startswith("pre_existing") for f in r.findings if f not in new)


def test_comments_placeholders_and_bound_parameters_do_not_fire(tmp_path: Path) -> None:
    (tmp_path / "a.ts").write_text(
        "// db.query(`SELECT * FROM t WHERE id = ${id}`)\n"
        "const password = process.env.DB_PASSWORD;\nconst apiKey = \"<your-api-key>\";\n"
        "export const rows = (db: any, id: string) => db.query(\"SELECT * FROM t WHERE id = $1\", [id]);\n", encoding="utf-8")
    assert full_scan(tmp_path, ScanOptions(use_bandit=False)).findings == []


def test_atlas_is_unchanged_by_the_new_rules() -> None:
    assert len(full_scan(ATLAS, ScanOptions(use_bandit=False, org_pack=str(ORG))).findings) == 17


def test_trends_are_built_from_saved_scans_only() -> None:
    assert summarise([])["totals"]["scans"] == 0 and summarise([])["full_scans"] == []
    full = full_scan(POLYGLOT, ScanOptions(use_bandit=False))
    change = diff_scan(POLYGLOT, patch_text=PATCH.read_text(encoding="utf-8"), opts=ScanOptions(use_bandit=False))
    t = summarise([full, change])
    assert t["totals"] == {**t["totals"], "scans": 2, "full_scans": 1, "changes": 1, "changes_blocked": 1, "critical_high_stopped": 1}
    assert t["full_scans"][0]["critical_high"] == 5 and t["full_scans"][0]["by_severity"]["medium"] == 1
    assert t["changes"][0]["gate"] == "BLOCK" and t["changes"][0]["caused"] == 1
    assert t["types"][0] == {"vuln_type": "SQL Injection", "count": 2}
    assert summarise([full, change], repo="no-such-repo")["totals"]["scans"] == 0


def test_trends_api(tmp_path: Path, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    monkeypatch.setenv("RIPPLE_HOME", str(tmp_path))
    from ripple import api

    client = TestClient(api.app)
    assert client.get("/api/trends").json()["totals"]["scans"] == 0
    assert client.post("/api/scans", json={"repo": "polyglot", "patch": "polyglot-refund-lookup.patch", "use_bandit": False}).status_code == 200
    t = client.get("/api/trends", params={"repo": "polyglot"}).json()
    assert t["totals"]["changes_blocked"] == 1 and t["repos"] == ["polyglot"]


def test_editor_lines_match_the_vscode_problem_matcher() -> None:
    r = full_scan(POLYGLOT, ScanOptions(use_bandit=False))
    lines = render(r, "editor").splitlines()
    tasks = json.loads((ROOT / "code" / "ide" / "vscode" / "tasks.json").read_text(encoding="utf-8"))
    pattern = re.compile(tasks["tasks"][0]["problemMatcher"]["pattern"]["regexp"])
    assert len(lines) == 6 and all(pattern.match(line) for line in lines)
    m = pattern.match(next(line for line in lines if "RIPPLE-JS-SQLI" in line))
    assert m and (m.group(1), m.group(2), m.group(4), m.group(6)) == ("web/server.js", "16", "error", "RIPPLE-JS-SQLI")
