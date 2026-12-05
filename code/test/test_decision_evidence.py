"""An engineer can attach supporting evidence (a ticket, link, test or control id) to a decision."""

from __future__ import annotations

import json

from conftest import ATLAS, ORG
from fastapi.testclient import TestClient

from ripple.api import app
from ripple.cli import main


def test_api_decision_keeps_the_engineers_evidence() -> None:
    client = TestClient(app)
    scan = client.post("/api/scans", json={"repo": "atlas", "use_bandit": False}).json()
    finding = next(f for f in scan["findings"] if f["location"]["symbol"] == "catalog_search")
    body = {"scan_id": scan["scan_id"], "finding_id": finding["id"], "disposition": "needs_context", "actor": "alice.appsec",
            "rationale": "Waiting for the gateway owner to confirm the WAF rule.", "evidence": [{"type": "ticket", "value": "SEC-1042"}]}
    decision = client.post("/api/decisions", json=body).json()
    kinds = {(e["type"], e["value"]) for e in decision["evidence"]}
    assert ("ticket", "SEC-1042") in kinds
    assert any(kind == "file_ref" for kind, _ in kinds)          # the code location is still anchored for drift checks
    stored = next(d for d in client.get("/api/decisions").json() if d["decision_id"] == decision["decision_id"])
    assert ("ticket", "SEC-1042") in {(e["type"], e["value"]) for e in stored["evidence"]}
    body["evidence"] = [{"type": "rumour", "value": "someone said so"}]
    assert client.post("/api/decisions", json=body).status_code == 422


def test_cli_decision_takes_evidence(tmp_path) -> None:
    mem = str(tmp_path / "mem")
    assert main(["scan", str(ATLAS), "--org-pack", ORG, "--no-bandit", "--memory", mem]) in {0, 1}
    from ripple.engine import ripple_home
    from ripple.store import load_scan

    fid = next(f.id for f in load_scan(ripple_home()).findings if f.location.symbol == "catalog_search")
    common = ["memory", "--memory", mem, "decide", fid, "--disposition", "needs_context", "--rationale", "Waiting for the gateway owner", "--actor", "alice"]
    assert main([*common, "--evidence", "ticket:SEC-1042", "--evidence", "link:https://wiki.example.invalid/waf"]) == 0
    record = json.loads((tmp_path / "mem" / "decisions.jsonl").read_text().splitlines()[-1])
    assert [(e["type"], e["value"]) for e in record["evidence"]] == [("ticket", "SEC-1042"), ("link", "https://wiki.example.invalid/waf")]
    assert main([*common, "--evidence", "rumour:someone said so"]) == 2
