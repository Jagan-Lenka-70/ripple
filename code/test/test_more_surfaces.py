"""JavaScript and Java statement rules, the trends summary, and the editor output."""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
from conftest import ATLAS, ORG
from fastapi.testclient import TestClient

from ripple.engine import ScanOptions, diff_scan, full_scan
from ripple.reports import render
from ripple.trends import summarise

ROOT = Path(__file__).resolve().parents[2]
POLYGLOT = ROOT / "code" / "samples" / "polyglot"
PATCH = ROOT / "code" / "samples" / "patches" / "polyglot-refund-lookup.patch"


def _by_rule(r):  # type: ignore[no-untyped-def]
    return {f.rule_id: f for f in r.findings}


def test_five_languages_are_read_and_safe_code_is_left_alone() -> None:
    r = full_scan(POLYGLOT, ScanOptions(use_bandit=False))
    found = {(f.rule_id, f.location.file.split("/")[-1], f.location.start_line) for f in r.findings}
    assert found == {
        ("RIPPLE-JS-SQLI", "server.js", 16), ("RIPPLE-JS-CMDI", "server.js", 26), ("RIPPLE-JS-TLS", "server.js", 8), ("RIPPLE-JS-MISSING-AUTH", "admin.js", 18),
        ("RIPPLE-JAVA-SQLI", "OrderDao.java", 17), ("RIPPLE-JAVA-WEAK-HASH", "OrderDao.java", 21), ("RIPPLE-JAVA-DESERIALIZATION", "OrderDao.java", 25),
        ("RIPPLE-JAVA-MISSING-AUTH", "OrderController.java", 35),
        ("RIPPLE-GO-SQLI", "ledger.go", 12), ("RIPPLE-GO-WEAK-HASH", "ledger.go", 20), ("RIPPLE-GO-TLS", "ledger.go", 24),
        ("RIPPLE-GO-PATH", "server.go", 30),
        ("RIPPLE-CS-SQLI", "ReportsController.cs", 11), ("RIPPLE-CS-DESERIALIZATION", "ReportsController.cs", 24),
        ("RIPPLE-CS-SQLI", "StatementsController.cs", 18), ("RIPPLE-CS-PATH", "StatementsController.cs", 26)}
    assert r.coverage.not_analysed == {}


def test_a_javascript_finding_names_its_route_its_guard_and_the_request_value() -> None:
    f = _by_rule(full_scan(POLYGLOT, ScanOptions(use_bandit=False)))["RIPPLE-JS-SQLI"]
    e = f.exploitability
    assert f.location.symbol == "GET /orders/search" and e.reachable and e.authenticated and e.user_controlled_input
    assert e.attack_path == ["GET /orders/search (auth: requireUser)"] and "bound parameter" in f.remediation.summary


def test_a_java_finding_is_traced_to_the_one_route_that_calls_it() -> None:
    """Two classes have a method called findByCustomer. Only the route that calls the vulnerable class counts."""
    f = _by_rule(full_scan(POLYGLOT, ScanOptions(use_bandit=False)))["RIPPLE-JAVA-SQLI"]
    e = f.exploitability
    assert e.entry_points == ["GET /api/orders/search"] and e.authenticated and e.user_controlled_input and f.tainted_params == ["customer"]
    assert any("matched by name, one call deep" in x.detail for x in f.evidence) and "PreparedStatement" in f.remediation.summary


def test_a_route_without_the_guard_of_its_siblings_is_reported() -> None:
    found = _by_rule(full_scan(POLYGLOT, ScanOptions(use_bandit=False)))
    js, java = found["RIPPLE-JS-MISSING-AUTH"], found["RIPPLE-JAVA-MISSING-AUTH"]
    assert js.location.symbol == "GET /admin/export" and any("3 sibling routes in this file require requireUser" in e.detail for e in js.evidence)
    assert java.location.symbol == "GET /api/orders/recent" and java.exploitability.authenticated is False and java.severity.level == "high"


def test_go_and_csharp_findings_are_traced_to_their_routes() -> None:
    r = full_scan(POLYGLOT, ScanOptions(use_bandit=False))
    at = {(f.rule_id, f.location.file.split("/")[-1]): f.exploitability for f in r.findings}
    go = at["RIPPLE-GO-SQLI", "ledger.go"]                       # the handler of GET /entries calls Entries() with a query value, behind requireStaff
    assert go.entry_points == ["GET /entries"] and go.authenticated and go.user_controlled_input and go.attack_path[0] == "GET /entries (auth: requireStaff)"
    path = at["RIPPLE-GO-PATH", "server.go"]
    assert path.entry_points == ["GET /statements"] and path.authenticated is False and path.user_controlled_input
    cs = at["RIPPLE-CS-SQLI", "StatementsController.cs"]         # [Authorize] on the class, the route prefix from [Route("api/[controller]")]
    assert cs.entry_points == ["GET /api/statements/search"] and cs.authenticated and cs.user_controlled_input
    export = at["RIPPLE-CS-PATH", "StatementsController.cs"]     # [AllowAnonymous] on the method
    assert export.entry_points == ["GET /api/statements/export"] and export.authenticated is False
    alone = next(f for f in r.findings if f.rule_id == "RIPPLE-CS-SQLI" and f.location.file.endswith("ReportsController.cs"))
    assert alone.exploitability.reachable is None and any("No route in the" in e.detail for e in alone.evidence)      # no route calls it: said, not guessed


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
    assert t["full_scans"][0]["critical_high"] == 14 and t["full_scans"][0]["by_severity"]["medium"] == 2
    assert t["changes"][0]["gate"] == "BLOCK" and t["changes"][0]["caused"] == 1
    assert t["types"][0] == {"vuln_type": "SQL Injection", "count": 5}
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
    assert len(lines) == 16 and all(pattern.match(line) for line in lines)
    m = pattern.match(next(line for line in lines if "RIPPLE-JS-SQLI" in line))
    assert m and (m.group(1), m.group(2), m.group(4), m.group(6)) == ("web/server.js", "16", "error", "RIPPLE-JS-SQLI")


@pytest.mark.skipif(shutil.which("node") is None or shutil.which("git") is None, reason="needs node and git")
def test_vscode_extension_marks_the_staged_line(tmp_path: Path) -> None:
    """The extension itself, run against a stub of the editor API on a repository with a staged change."""
    repo = tmp_path / "repo"
    shutil.copytree(POLYGLOT, repo)
    git = ["git", "-C", str(repo), "-c", "user.name=test", "-c", "user.email=test@example.com"]
    for args in (["init", "-q"], ["add", "-A"], ["commit", "-q", "-m", "base"], ["apply", str(PATCH)], ["add", "-A"]):
        subprocess.run([*git, *args], check=True, capture_output=True)
    run = subprocess.run(["node", str(ROOT / "code" / "ide" / "vscode-extension" / "test" / "run.js"), str(repo), sys.executable, str(ROOT / "code" / "src"), str(tmp_path / "home")],
                         capture_output=True, text=True, check=True, timeout=120)
    out = json.loads(run.stdout)
    assert out["bar"] == "$(error) Ripple: BLOCK (1)" and out["background"] == "statusBarItem.errorBackground"
    marks = out["shown"]["web/server.js"]
    new = [m for m in marks if m["severity"] == "error"]
    assert [(m["line"], m["code"], m["related"]) for m in new] == [(30, "RIPPLE-JS-SQLI", 1)] and "Status: newly introduced" in new[0]["message"]
    assert all(m["severity"] == "information" for m in marks if m is not new[0])       # what was already there does not shout


def test_the_packaged_extension_holds_the_current_sources() -> None:
    import zipfile
    folder = ROOT / "code" / "ide" / "vscode-extension"
    if not (folder / "ripple-security-0.1.0.vsix").is_file():
        pytest.skip("the packaged extension is not in this copy")
    with zipfile.ZipFile(folder / "ripple-security-0.1.0.vsix") as z:
        assert {"extension.vsixmanifest", "[Content_Types].xml", "extension/package.json", "extension/extension.js", "extension/core.js"} <= set(z.namelist())
        for name in ("package.json", "extension.js", "core.js"):
            assert z.read(f"extension/{name}") == (folder / name).read_bytes(), f"{name} changed: run build_vsix.py"
