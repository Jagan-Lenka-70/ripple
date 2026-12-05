"""CLI exit codes and the HTTP API (the same engine behind both)."""

from __future__ import annotations

import pytest
from conftest import ATLAS, ORG, patch_path
from fastapi.testclient import TestClient

from ripple.api import app
from ripple.cli import main


def test_cli_exit_codes(capsys) -> None:
    assert main(["scan", str(ATLAS), "--patch", str(patch_path("candidate-a.patch")), "--org-pack", ORG, "--no-bandit"]) == 0
    assert main(["scan", str(ATLAS), "--patch", str(patch_path("candidate-b.patch")), "--org-pack", ORG, "--no-bandit"]) == 1
    assert main(["scan", "/definitely/not/here"]) == 2
    out = capsys.readouterr()
    assert "Gate:" in out.out and "error" in out.err


def test_cli_formats_and_report(tmp_path) -> None:
    out = tmp_path / "r.sarif"
    assert main(["scan", str(ATLAS), "--patch", str(patch_path("candidate-b.patch")), "--org-pack", ORG, "--no-bandit",
                 "--format", "sarif", "-o", str(out)]) == 1
    assert '"version": "2.1.0"' in out.read_text(encoding="utf-8")
    assert main(["report", "--format", "assessment", "-o", str(tmp_path / "a.md")]) == 0


def test_cli_memory_verify_and_self_approval(tmp_path, capsys) -> None:
    mem = str(tmp_path / "mem")
    assert main(["scan", str(ATLAS), "--org-pack", ORG, "--no-bandit", "--memory", mem]) in {0, 1}
    import json

    from ripple.engine import ripple_home
    from ripple.store import load_scan

    fid = next(f.id for f in load_scan(ripple_home()).findings if f.location.symbol == "catalog_search")
    assert main(["memory", "--memory", mem, "decide", fid, "--disposition", "accepted_risk", "--rationale", "WAF rule covers it",
                 "--actor", "alice"]) == 0
    did = [d for d in json.loads("[" + ",".join((tmp_path / "mem" / "decisions.jsonl").read_text().splitlines()) + "]")][-1]["decision_id"]
    assert main(["memory", "--memory", mem, "approve", did, "--actor", "alice"]) == 1
    assert main(["memory", "--memory", mem, "approve", did, "--actor", "bob"]) == 0
    assert main(["memory", "--memory", mem, "verify"]) == 0


@pytest.fixture(scope="module")
def client() -> TestClient:
    return TestClient(app)


def test_health_and_ui(client: TestClient) -> None:
    assert client.get("/health").json()["status"] == "ok"
    r = client.get("/")
    assert r.status_code == 200 and "Ripple" in r.text
    assert client.get("/static/app.js").status_code == 200


def test_api_scan_and_reports(client: TestClient) -> None:
    r = client.post("/api/scans", json={"repo": "atlas", "patch": "candidate-b.patch", "use_bandit": False})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["gate"]["verdict"] == "BLOCK"
    sid = body["scan_id"]
    assert client.get(f"/api/scans/{sid}").status_code == 200
    assert "Gate:" in client.get(f"/api/scans/{sid}/report?format=md").text
    assert client.get(f"/api/scans/{sid}/report?format=nope").status_code == 422


def test_api_rejects_paths_outside_the_samples(client: TestClient) -> None:
    assert client.post("/api/scans", json={"repo": "../../etc"}).status_code == 404
    assert client.post("/api/scans", json={"repo": "atlas", "patch": "../../../etc/passwd"}).status_code == 404
    assert client.get("/api/scans/..%2F..%2Fsecret").status_code == 404


def test_api_four_eyes(client: TestClient) -> None:
    sid = client.post("/api/scans", json={"repo": "atlas", "use_bandit": False}).json()["scan_id"]
    fid = next(f["id"] for f in client.get(f"/api/scans/{sid}").json()["findings"] if f["location"]["symbol"] == "catalog_search")
    d = client.post("/api/decisions", json={"scan_id": sid, "finding_id": fid, "disposition": "accepted_risk",
                                            "rationale": "temporary WAF rule", "actor": "alice"}).json()
    assert d["status"] == "pending_approval"
    assert client.post(f"/api/decisions/{d['decision_id']}/approve", json={"actor": "alice"}).status_code == 403
    assert client.post(f"/api/decisions/{d['decision_id']}/approve", json={"actor": "bob"}).json()["status"] == "active"
    audit = client.get("/api/audit").json()
    assert audit["decisions_chain"]["ok"] and audit["audit_chain"]["ok"]


def test_api_imports_existing_scanner_sarif(client: TestClient) -> None:
    assert "enterprise-sast-candidate-b.sarif" in client.get("/api/demo").json()["sarif"]
    r = client.post("/api/scans", json={"repo": "atlas", "patch": "candidate-b.patch", "use_bandit": False,
                                        "sarif": "enterprise-sast-candidate-b.sarif"}).json()
    sqli = next(f for f in r["findings"] if f["location"]["file"].endswith("services.py") and f["vuln_type"] == "SQL Injection")
    assert "enterprise-sast" in sqli["tools"] and sqli["change_status"] == "newly_introduced"
    assert r["gate"]["verdict"] == "BLOCK"
    assert client.post("/api/scans", json={"repo": "atlas", "sarif": "../patches/x.sarif"}).status_code == 404


def test_imported_result_without_a_ripple_rule_needs_context() -> None:
    from conftest import ATLAS, ORG, ROOT

    from ripple.engine import ScanOptions, full_scan

    r = full_scan(ATLAS, ScanOptions(org_pack=ORG, use_bandit=False, sarif=[ROOT / "code/samples/sarif/enterprise-sast-atlas-main.sarif"]))
    only = [f for f in r.findings if f.tools == ["enterprise-sast"]]
    assert only and all(f.actionability.verdict == "needs_context" for f in only)
    trap = next(f for f in r.findings if f.location.symbol == "filtered_products")
    assert "enterprise-sast" in trap.tools and trap.actionability.verdict == "likely_non_actionable"


def test_api_compare_shows_where_context_changes_the_answer(client: TestClient) -> None:
    sid = client.post("/api/scans", json={"repo": "atlas", "patch": "candidate-c-document-preview.patch", "use_bandit": False}).json()["scan_id"]
    c = client.get(f"/api/scans/{sid}/compare").json()
    a = c["approaches"]
    assert c["labelled"] and a["ripple"]["correct"] == a["ripple"]["of"]
    assert a["plain_scanner_diff"]["correct"] < a["changed_only"]["correct"] < a["ripple"]["correct"]
    row = next(r for r in c["rows"] if r["key"] == "path_traversal@DocumentStore.read_by_name")
    assert row["ripple"] == "exposed_by_change" and row["plain_scanner_diff"] == "pre_existing"
    full = client.post("/api/scans", json={"repo": "atlas", "use_bandit": False}).json()["scan_id"]
    assert client.get(f"/api/scans/{full}/compare").status_code == 422


def test_release_gate_blocks_a_legacy_high_the_pr_gate_does_not(tmp_path, monkeypatch) -> None:
    monkeypatch.setenv("RIPPLE_HOME", str(tmp_path))
    assert main(["scan", str(ATLAS), "--org-pack", ORG, "--no-bandit", "-o", str(tmp_path / "a.md")]) == 0
    assert main(["scan", str(ATLAS), "--org-pack", ORG, "--no-bandit", "--release", "-o", str(tmp_path / "b.md")]) == 1
    assert "Release gate" in (tmp_path / "b.md").read_text(encoding="utf-8")
    assert main(["scan", str(ATLAS), "--release", "--patch", str(patch_path("candidate-b.patch"))]) == 2
