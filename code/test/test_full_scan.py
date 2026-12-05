"""Scenario A: full-repository scan of Atlas against our labelled ground truth."""

from __future__ import annotations

import yaml
from conftest import TRUTH


def _labels():  # type: ignore[no-untyped-def]
    return yaml.safe_load(TRUTH.read_text(encoding="utf-8"))["scenario_a"]


def _match(findings, lab):  # type: ignore[no-untyped-def]
    return [f for f in findings if f.location.file == lab["file"] and f.rule_family == lab["family"]
            and (not lab.get("symbol") or f.location.symbol == lab["symbol"])]


def test_every_labelled_condition_detected_with_the_right_verdict(atlas_full) -> None:
    wrong = []
    for lab in _labels():
        m = _match(atlas_full.findings, lab)
        if not m or m[0].actionability.verdict != lab["verdict"]:
            wrong.append((lab["id"], m[0].actionability.verdict if m else "missing"))
    assert not wrong


def test_false_positive_traps_are_explained_not_dropped(atlas_full) -> None:
    for lab in [x for x in _labels() if x.get("trap")]:
        f = _match(atlas_full.findings, lab)[0]
        assert f.actionability.verdict == "likely_non_actionable"
        assert f.actionability.reasons, f"{lab['id']} needs a stated reason"
        assert f.severity.level == "info"


def test_g1_is_high_reachable_and_prioritised(atlas_full) -> None:
    g1 = next(f for f in atlas_full.findings if f.location.symbol == "catalog_search")
    assert g1.severity.level == "high" and g1.severity.cvss_vector.startswith("CVSS:3.1/AV:N")
    assert g1.exploitability.entry_points == ["GET /api/v1/products/search"]
    assert g1.exploitability.authenticated is True
    assert g1.priority == "P0" and g1.sla_due is not None
    assert g1.cwe == "CWE-89" and g1.owasp_2025


def test_needs_context_findings_ask_a_question(atlas_full) -> None:
    for f in atlas_full.findings:
        if f.actionability.verdict == "needs_context":
            assert f.actionability.confirmation_question, f.id


def test_g5_mitigation_records_its_assumption(atlas_full) -> None:
    g5 = next(f for f in atlas_full.findings if f.location.symbol == "DocumentStore.read_by_name")
    assert any("only_called_via" in a for a in g5.actionability.assumptions)


def test_full_scan_reports_coverage(atlas_full) -> None:
    c = atlas_full.coverage
    assert c.files_total > 40 and c.routes >= 18 and c.routes_with_auth >= 15
    assert c.edges_resolved > 50 and c.edges_unresolved <= 3
    assert atlas_full.gate.verdict in {"PASS", "WARN", "BLOCK"}
