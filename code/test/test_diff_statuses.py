"""Scenario B: the seven statuses and the gate on the official and our extra patches."""

from __future__ import annotations

import pytest
import yaml
from conftest import TRUTH, by_key, diff

from ripple.models import CHANGE_RELATED

CASES = yaml.safe_load(TRUTH.read_text(encoding="utf-8"))["scenario_b"]


def _status(f) -> str:  # type: ignore[no-untyped-def]
    s = f.change_status.value
    return f"{s}+non_actionable" if f.actionability.verdict == "likely_non_actionable" and s != "resolved" else s


@pytest.mark.parametrize("name", sorted(CASES))
def test_expected_statuses_and_gate(name: str) -> None:
    r = diff(name)
    got = {k: _status(f) for k, f in by_key(r).items()}
    for key, want in (CASES[name].get("expect") or {}).items():
        assert got.get(key) == want, f"{key}: expected {want}, got {got.get(key)}"
    assert r.gate.verdict == CASES[name]["gate"], r.gate.reasons


@pytest.mark.parametrize("name", sorted(CASES))
def test_no_unexpected_change_related_findings(name: str) -> None:
    expect = CASES[name].get("expect") or {}
    extra = [k for k, f in by_key(diff(name)).items()
             if f.change_status in CHANGE_RELATED and f.actionability.verdict != "likely_non_actionable" and k not in expect]
    assert not extra


def test_candidate_b_attack_surface_and_causes() -> None:
    r = diff("candidate-b.patch")
    a = r.attack_surface
    assert any("UNAUTHENTICATED" in x for x in a.routes_added)
    assert any("customer_id" in x and "int" in x for x in a.contract_changes)
    sqli = by_key(r)["sqli@CustomerService.summary"]
    assert sqli.severity.level == "critical"
    assert sqli.caused_by and all(c.file.endswith("services.py") for c in sqli.caused_by)
    auth = by_key(r)["missing_auth@get_customer_summary"]
    assert any(e.kind == "doc" for e in auth.evidence), "the feature request is evidence for the auth requirement"


def test_candidate_b_context_is_bounded_with_reasons() -> None:
    r = diff("candidate-b.patch")
    s = r.context_stats
    assert s.files_in_scope < s.files_total / 2 and s.loc_in_scope < s.loc_total / 5
    assert s.items <= 40
    assert all(i.rationale for i in r.context_items)
    kinds = {i.kind for i in r.context_items}
    assert {"changed_hunk", "sibling_route", "auth", "requirement_doc"} <= kinds


def test_exposed_status_needs_context_beyond_changed_files() -> None:
    """Changed-files-only review mislabels the exposed path traversal; the adaptive planner finds it."""
    narrow = by_key(diff("candidate-c-document-preview.patch", "changed"))
    adaptive = by_key(diff("candidate-c-document-preview.patch"))
    assert narrow["path_traversal@DocumentStore.read_by_name"].change_status.value != "exposed_by_change"
    exposed = adaptive["path_traversal@DocumentStore.read_by_name"]
    assert exposed.change_status.value == "exposed_by_change"
    assert any("preview" in c.fact for c in exposed.caused_by), "anchored on the new route/call, not the unchanged sink"


def test_unrelated_findings_come_from_the_baseline_not_a_rescan() -> None:
    r = diff("candidate-a.patch")
    assert "baseline" in r.coverage.scanners
    assert any(f.change_status.value == "pre_existing_unrelated" for f in r.findings)


def test_diff_scan_is_fast() -> None:
    r = diff("candidate-b.patch")
    assert r.duration_ms < 15000
