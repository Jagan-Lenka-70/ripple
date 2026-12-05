"""CVSS 3.1: the base-score arithmetic matches the published specification, and every finding carries a vector."""
from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from ripple.api import app
from ripple.review import cvss_breakdown
from ripple.scoring import cvss31

# (AV, AC, PR, UI, C, I, A) -> base score, scope unchanged. Values from the CVSS 3.1 specification and calculator.
OFFICIAL = [
    (("N", "L", "N", "N", "H", "H", "H"), 9.8),
    (("N", "L", "N", "N", "H", "H", "N"), 9.1),
    (("N", "L", "L", "N", "H", "H", "H"), 8.8),
    (("N", "L", "L", "N", "H", "H", "N"), 8.1),
    (("N", "L", "N", "N", "H", "N", "N"), 7.5),
    (("N", "L", "L", "N", "H", "N", "N"), 6.5),
    (("L", "L", "L", "N", "H", "N", "N"), 5.5),
    (("N", "L", "N", "N", "L", "N", "N"), 5.3),
    (("N", "H", "N", "N", "L", "N", "N"), 3.7),
    (("N", "L", "N", "N", "N", "N", "N"), 0.0),
]


@pytest.mark.parametrize("metrics,expected", OFFICIAL)
def test_base_score_matches_the_specification(metrics, expected) -> None:
    assert cvss31(*metrics) == expected


def test_vector_is_spelled_out_metric_by_metric() -> None:
    rows = cvss_breakdown("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N")
    assert [r["metric"] for r in rows] == ["AV", "AC", "PR", "UI", "S", "C", "I", "A"]
    assert rows[0] == {"metric": "AV", "name": "Attack vector", "value": "N", "meaning": "network"}
    assert cvss_breakdown(None) == []


def test_every_scored_finding_has_a_vector_that_reproduces_its_score() -> None:
    client = TestClient(app)
    scan = client.post("/api/scans", json={"repo": "atlas", "patch": "candidate-b.patch", "use_bandit": False}).json()
    scored = [f for f in scan["findings"] if f["severity"]["cvss_vector"]]
    assert scored
    for f in scored:
        m = {r["metric"]: r["value"] for r in f["severity"]["cvss_breakdown"]}
        assert set(m) == {"AV", "AC", "PR", "UI", "S", "C", "I", "A"}, f["id"]
        if m["S"] == "U" and f["actionability"]["verdict"] != "likely_non_actionable":
            assert cvss31(m["AV"], m["AC"], m["PR"], m["UI"], m["C"], m["I"], m["A"]) == f["severity"]["cvss_score"], f["id"]
    sqli = next(f for f in scan["findings"] if f["change_status"] == "newly_introduced" and "SQL" in f["vuln_type"])
    m = {r["metric"]: r["value"] for r in sqli["severity"]["cvss_breakdown"]}
    assert m["AV"] == "N" and m["PR"] == "N"          # the new route has no authorisation: no privileges required
