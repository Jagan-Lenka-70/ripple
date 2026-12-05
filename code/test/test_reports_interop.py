"""Report formats and scanner interoperability (SARIF in and out, Bandit correlation)."""

from __future__ import annotations

import json

from conftest import ATLAS, ORG, diff

from ripple.engine import ScanOptions, full_scan
from ripple.reports import render, to_sarif


def test_pr_comment_leads_with_gate_and_attack_surface_and_anchors_causes() -> None:
    md = render(diff("candidate-b.patch"), "md")
    assert md.index("Gate:") < md.index("Attack-surface change") < md.index("Findings")
    assert "Newly introduced by this change" in md
    assert "Caused by: `src/atlas_order_services/services.py:" in md
    assert "<details>" in md, "unrelated legacy findings are folded away"


def test_sarif_is_valid_2_1_0_with_change_status() -> None:
    s = to_sarif(diff("candidate-b.patch"))
    assert s["version"] == "2.1.0" and s["runs"][0]["tool"]["driver"]["name"] == "Ripple"
    res = s["runs"][0]["results"]
    assert res and all(r["locations"][0]["physicalLocation"]["region"]["startLine"] >= 1 for r in res)
    assert {r["properties"]["change_status"] for r in res} >= {"newly_introduced"}
    rule_ids = {r["id"] for r in s["runs"][0]["tool"]["driver"]["rules"]}
    assert all(r["ruleId"] in rule_ids for r in res)
    json.dumps(s)


def test_assessment_follows_the_organisers_template() -> None:
    text = render(diff("candidate-c-document-preview.patch"), "assessment")
    for heading in ("1. Scope", "2. Observation", "3. Classification", "4. Evidence", "5. Impact and recommendation",
                    "Engineer confirmation needed", "Disposition:"):
        assert heading in text
    assert "[fact]" in text and "[inference]" in text


def test_sarif_import_merges_and_corroborates(tmp_path) -> None:
    sarif = {"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "othertool", "rules": [{"id": "X1", "properties": {"tags": ["CWE-89"]}}]}},
             "results": [
                 {"ruleId": "X1", "level": "error", "message": {"text": "SQL built from input"},
                  "locations": [{"physicalLocation": {"artifactLocation": {"uri": "src/atlas_order_services/product_queries.py"}, "region": {"startLine": 11}}}]},
                 {"ruleId": "X1", "level": "warning", "message": {"text": "something elsewhere"},
                  "locations": [{"physicalLocation": {"artifactLocation": {"uri": "src/atlas_order_services/config.py"}, "region": {"startLine": 3}}}]},
             ]}]}
    p = tmp_path / "other.sarif"
    p.write_text(json.dumps(sarif), encoding="utf-8")
    r = full_scan(ATLAS, ScanOptions(org_pack=ORG, sarif=[p], use_bandit=False))
    g1 = next(f for f in r.findings if f.location.symbol == "catalog_search")
    assert "othertool" in g1.tools
    assert any(f.origin == "imported_sarif" and f.location.file.endswith("config.py") for f in r.findings)


def test_malformed_sarif_is_an_error_not_a_crash(tmp_path) -> None:
    p = tmp_path / "bad.sarif"
    p.write_text("{not json", encoding="utf-8")
    r = full_scan(ATLAS, ScanOptions(org_pack=ORG, sarif=[p], use_bandit=False))
    assert r.coverage.scanner_errors


def test_bandit_corroborates_g1_when_installed(atlas_full) -> None:
    import pytest

    if not atlas_full.coverage.scanners.get("bandit", "").startswith("ran"):
        pytest.skip("bandit not installed")
    g1 = next(f for f in atlas_full.findings if f.location.symbol == "catalog_search")
    g2 = next(f for f in atlas_full.findings if f.location.symbol == "filtered_products")
    assert "bandit" in g1.tools and "bandit" in g2.tools
    assert g2.actionability.verdict == "likely_non_actionable"


def test_provenance_is_recorded_but_never_scored() -> None:
    human = full_scan(ATLAS, ScanOptions(org_pack=ORG, use_bandit=False, provenance={"ai_assisted": False}))
    ai = full_scan(ATLAS, ScanOptions(org_pack=ORG, use_bandit=False, provenance={"ai_assisted": True}))
    sig = lambda r: sorted((f.fingerprint, f.severity.level, f.confidence.score, f.actionability.verdict) for f in r.findings)  # noqa: E731
    assert sig(human) == sig(ai)
    assert all(f.provenance["ai_assisted"] is True and f.provenance["used_in_scoring"] is False for f in ai.findings)
