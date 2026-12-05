"""Scenario C: decision memory never suppresses on its own, detects drift and keeps four-eyes and expiry."""

from __future__ import annotations

import json
from datetime import date, timedelta

import pytest
from conftest import ATLAS, ORG, by_key

from ripple.index import RepoIndex
from ripple.memory import Assumption, MemoryStore
from ripple.packs import load_packs


def test_csv_precedents_imported_and_never_applicable(seeded_memory, memory_diff) -> None:
    store = MemoryStore(seeded_memory)
    precedents = [d for d in store.current().values() if d.kind == "precedent"]
    assert len(precedents) == 8
    for f in memory_diff("candidate-b.patch").findings:
        assert all(not p.applicable for p in f.precedents if p.source == "csv")
        assert all(not m.decision_id.startswith("HIST") for m in f.memory_matches)


def test_csv_rejects_malformed_rows(tmp_path) -> None:
    src = (ATLAS / "participant_reference" / "historical_findings.csv").read_text(encoding="utf-8").splitlines()
    header = src[0]
    bad = tmp_path / "bad.csv"
    bad.write_text("\n".join([header, src[1], src[2].replace("true_positive", "definitely").replace("false_positive", "definitely")]) + "\n", encoding="utf-8")
    n, rejected = MemoryStore(tmp_path / "m").import_csv(bad)
    assert n == 1 and len(rejected) == 1


def test_drift_suspends_decision_when_new_caller_bypasses_the_control(memory_diff) -> None:
    r = memory_diff("candidate-c-document-preview.patch")
    inv = {i.decision_id: i for i in r.invalidated_decisions}
    assert inv["D2"].effect == "suspended" and "preview_document" in inv["D2"].failing_assumption
    g5 = by_key(r)["path_traversal@DocumentStore.read_by_name"]
    assert g5.memory_matches[0].applicability == "needs_review_drift"


def test_drift_on_network_io_assumption(memory_diff) -> None:
    inv = {i.decision_id: i.effect for i in memory_diff("candidate-d-partner-live.patch").invalidated_decisions}
    assert inv["D3"] == "suspended"


def test_counter_case_harmless_edit_keeps_decision(memory_diff) -> None:
    r = memory_diff("counter-harmless-document-edit.patch")
    assert {i.decision_id: i.effect for i in r.invalidated_decisions}["D2"] == "rechecked_ok"
    assert r.gate.verdict == "PASS"


def test_pr_scan_drift_is_not_persisted(seeded_memory, memory_diff) -> None:
    memory_diff("candidate-c-document-preview.patch")
    assert MemoryStore(seeded_memory).get("D2").status == "active"


def test_applicable_and_conflict_cases(memory_diff) -> None:
    ok = by_key(memory_diff("memory-case1-allowlisted-sort.patch"))["sqli@sorted_products"]
    assert any(m.decision_id == "D1" and m.applicability == "likely_applicable" for m in ok.memory_matches)
    bad = by_key(memory_diff("memory-case3-raw-sort.patch"))["sqli@sorted_products"]
    m = next(m for m in bad.memory_matches if m.decision_id == "D1")
    assert m.applicability == "needs_review_conflict" and "assumption failed" in " ".join(m.reasons)
    assert bad.actionability.verdict == "actionable", "a matching decision never suppresses the finding"


def test_fix_memory_is_shown_for_the_same_pattern(memory_diff) -> None:
    f = by_key(memory_diff("candidate-b.patch"))["sqli@CustomerService.summary"]
    d5 = next(p for p in f.precedents if p.id == "D5")
    assert d5.verified and d5.fix_summary


def test_four_eyes_self_approval_rejected_and_logged(tmp_path, atlas_full) -> None:
    store = MemoryStore(tmp_path)
    g1 = next(f for f in atlas_full.findings if f.location.symbol == "catalog_search")
    d = store.record(g1, disposition="accepted_risk", rationale="compensating WAF rule in place", author="alice")
    assert d.status == "pending_approval"
    with pytest.raises(PermissionError):
        store.approve(d.decision_id, "alice")
    assert any(e["event"] == "decision.self_approval_rejected" for e in store.audit.records())
    assert store.approve(d.decision_id, "bob").status == "active"


def test_validity_is_capped_and_expiry_returns_to_queue(tmp_path, atlas_full) -> None:
    store = MemoryStore(tmp_path)
    f = next(f for f in atlas_full.findings if f.location.symbol == "health")
    with pytest.raises(ValueError):
        store.record(f, disposition="accepted_risk", rationale="x" * 12, author="a", valid_days=365)
    d = store.record(f, disposition="accepted_risk", rationale="gateway owns probes", author="a", valid_days=1)
    lines = (tmp_path / "decisions.jsonl").read_text(encoding="utf-8").splitlines()
    body = json.loads(lines[-1])
    assert body["valid_until"] == (date.today() + timedelta(days=1)).isoformat()
    # the record as it would read after its validity ran out
    store._write(d.model_copy(update={"version": d.version + 1, "valid_until": date.today() - timedelta(days=1)}), "test.redate", "t")
    assert store.current()[d.decision_id].status == "expired"
    assert d.decision_id in {x.decision_id for x in store.review_queue()}


def test_confirm_reuse_requires_applicability_and_comment(tmp_path, atlas_full) -> None:
    store = MemoryStore(tmp_path)
    f = next(f for f in atlas_full.findings if f.location.symbol == "filtered_products")
    d = store.record(f, disposition="false_positive", rationale="allow-listed column", author="a")
    with pytest.raises(PermissionError):
        store.confirm_reuse(d.decision_id, f, "b", "looks the same", "needs_review_conflict")
    with pytest.raises(ValueError):
        store.confirm_reuse(d.decision_id, f, "b", "  ", "likely_applicable")
    new = store.confirm_reuse(d.decision_id, f, "b", "same allow-list pattern", "likely_applicable")
    assert new.links_to == d.decision_id and new.decision_id != d.decision_id


def test_hash_chain_detects_tampering(tmp_path, atlas_full) -> None:
    store = MemoryStore(tmp_path)
    f = atlas_full.findings[0]
    store.record(f, disposition="false_positive", rationale="first decision", author="a")
    store.record(f, disposition="needs_context", rationale="second decision", author="b")
    assert store.ledger.verify()[0]
    path = tmp_path / "decisions.jsonl"
    lines = path.read_text(encoding="utf-8").splitlines()
    lines[0] = lines[0].replace("first decision", "edited later")
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    assert not store.ledger.verify()[0]


def test_assumption_checks_are_machine_evaluated() -> None:
    from ripple.memory import check_assumption

    idx = RepoIndex(ATLAS, load_packs(ATLAS, ORG))
    ok, _ = check_assumption(Assumption(id="a", description="", check={"type": "only_called_via",
                             "params": {"function": "DocumentStore.read_by_name", "callers": ["DocumentService.read"]}}), idx, None)
    assert ok is True
    ok, _ = check_assumption(Assumption(id="b", description="", check={"type": "no_network_io", "params": {"function": "PartnerClient.send_event"}}), idx, None)
    assert ok is True
    ok, _ = check_assumption(Assumption(id="c", description="", check={"type": "manual"}), idx, None)
    assert ok is None
