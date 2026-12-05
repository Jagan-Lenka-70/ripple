"""Reviewer summary: what was checked, what could not be checked, who needs to act."""
from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from ripple.api import app


@pytest.fixture(scope="module")
def client() -> TestClient:
    return TestClient(app)


def _scan(client: TestClient, patch: str | None) -> dict:
    body = {"repo": "atlas", "use_bandit": False}
    if patch:
        body["patch"] = patch
    r = client.post("/api/scans", json=body)
    assert r.status_code == 200, r.text
    return r.json()


def test_blocked_change_names_the_developer_and_the_findings(client: TestClient) -> None:
    scan = _scan(client, "candidate-b.patch")
    s = scan["review_summary"]
    assert s["gate"] == "BLOCK"
    dev = next(a for a in s["actions"] if a["who"] == "Developer")
    assert str(len(scan["gate"]["blocking"])) in dev["what"] and dev["items"]
    assert any("files analysed" in c for c in s["checked"])
    assert any(n.startswith("model review:") for n in s["not_checked"])


def test_clean_change_says_pass_is_not_proof(client: TestClient) -> None:
    s = _scan(client, "candidate-a.patch")["review_summary"]
    assert s["gate"] == "PASS" and "not a statement that the code is secure" in s["caveat"]
    assert not any(a["who"] == "Developer" for a in s["actions"])


def test_summary_is_kept_when_a_scan_is_reloaded(client: TestClient) -> None:
    scan = _scan(client, None)
    again = client.get(f"/api/scans/{scan['scan_id']}").json()
    assert again["review_summary"] == scan["review_summary"]
    assert any(a["who"] != "Nobody" for a in again["review_summary"]["actions"])
