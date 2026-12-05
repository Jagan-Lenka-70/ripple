"""`ripple learn`: the repository profile, the ratchet from missed findings, and approval by a named person.

Run on `code/samples/flask-ledger`, a sample whose guard, SQL wrapper and shared library are in none of
Ripple's built-in lists.
"""

from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest
import yaml

from ripple import learn as learn_mod
from ripple.cli import main
from ripple.engine import ScanOptions, diff_scan, full_scan
from ripple.learn import learn, render_learn

SAMPLES = Path(__file__).resolve().parents[1] / "samples"
LEDGER = SAMPLES / "flask-ledger"
ATLAS = SAMPLES / "atlas"
ATLAS_PACK = SAMPLES / "org-packs" / "atlas.yaml"


@pytest.fixture()
def ledger(tmp_path: Path) -> Path:
    shutil.copytree(LEDGER, tmp_path / "ledger-repo")
    return tmp_path / "ledger-repo"


def _profile(repo: Path) -> dict:
    return yaml.safe_load((repo / ".ripple" / "org.yaml").read_text(encoding="utf-8"))


def _families(repo: Path) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for f in full_scan(repo, ScanOptions(use_bandit=False)).findings:
        out.setdefault(f.rule_family, []).append(f.location.symbol)
    return out


def _gate(repo: Path) -> str:
    patch = (repo / "changes" / "new-report.patch").read_text(encoding="utf-8")
    return diff_scan(repo, patch_text=patch, opts=ScanOptions(use_bandit=False), patch_name="new-report.patch").gate.verdict


def test_before_learning_the_guard_and_the_library_are_unknown(ledger: Path) -> None:
    result = full_scan(ledger, ScanOptions(use_bandit=False))
    assert result.coverage.routes == 5 and result.coverage.routes_with_auth == 0
    assert {f.rule_family: f.location.symbol for f in result.findings} == {"sqli": "search_accounts"}   # found through the wrapper
    assert _gate(ledger) == "PASS"                                   # the repeated mistake goes through


def test_learn_reads_the_code_and_proposes_the_guard_by_structure(ledger: Path) -> None:
    report = learn(ledger)
    assert report.frameworks == ["Flask"] and report.routes == 5
    assert [w["function"] for w in report.wrappers] == ["run_query"]
    guard = next(g for g in report.guards if g["name"] == "staff_only")
    assert guard["status"] == "proposed" and "answers 401" in guard["evidence"] and "ledger/access.py:17" in guard["evidence"]
    assert [g["name"] for g in report.not_guards] == ["audited"]     # on every route, never refuses: not a guard
    assert report.guard_effect == {"would_add": ["missing_auth at ledger/app.py:45 in statement()"], "would_remove": []}
    assert "warehouse.pull" in [u["call"] for u in report.unknown_calls]
    assert "no effect yet" in render_learn(report)


def test_a_proposed_entry_changes_no_scan_result(ledger: Path) -> None:
    before = _families(ledger)
    learn(ledger)
    assert _profile(ledger)["auth_guards"][0]["status"] == "proposed"
    result = full_scan(ledger, ScanOptions(use_bandit=False))
    assert _families(ledger) == before and result.coverage.routes_with_auth == 0
    assert any("proposed profile entry not in effect (guard staff_only)" in p for p in result.coverage.packs_matched)


def test_approval_needs_a_name_and_then_takes_effect(ledger: Path) -> None:
    learn(ledger)
    with pytest.raises(ValueError, match="--by"):
        learn(ledger, approvals=["staff_only"])
    with pytest.raises(ValueError, match="no proposed entry named nonesuch"):
        learn(ledger, approvals=["nonesuch"], by="A. Reviewer")
    report = learn(ledger, approvals=["staff_only"], by="A. Reviewer")
    assert report.approved == ["guard staff_only"] and report.routes_with_auth == 4
    entry = _profile(ledger)["auth_guards"][0]
    assert entry["status"] == "approved" and entry["approved_by"] == "A. Reviewer" and entry["approved_at"]
    assert _families(ledger)["missing_auth"] == ["statement"]


def test_ratchet_admits_a_sink_only_when_ripple_then_finds_the_finding(ledger: Path) -> None:
    report = learn(ledger, sources=[ledger / "findings" / "pentest.sarif"])
    learned, refused = report.ratchet
    assert learned["result"] == "learned (reproduced)" and learned["entry"] == "sqli sink `warehouse.pull`"
    assert refused["result"].startswith("not learned: CWE-327 is not a data-reaches-a-call weakness")
    entry = _profile(ledger)["sinks"]["sqli"][0]
    assert entry["function"] == "warehouse.pull" and entry["status"] == "reproduced" and entry["learned_from"] == "pentest.sarif"
    assert "quarterly-review.SQLI-01 at ledger/reports.py:7" in entry["evidence"]
    assert sorted(_families(ledger)["sqli"]) == ["branch_totals", "search_accounts"]
    assert "warehouse.pull" not in [u["call"] for u in report.unknown_calls]


def test_after_the_ratchet_the_repeated_mistake_is_blocked_with_its_origin(ledger: Path) -> None:
    assert _gate(ledger) == "PASS"
    learn(ledger, sources=[ledger / "findings" / "pentest.sarif"])
    patch = (ledger / "changes" / "new-report.patch").read_text(encoding="utf-8")
    result = diff_scan(ledger, patch_text=patch, opts=ScanOptions(use_bandit=False), patch_name="new-report.patch")
    assert result.gate.verdict == "BLOCK"
    new = next(f for f in result.findings if f.location.symbol == "holder_history")
    assert new.change_status.value == "newly_introduced" and new.exploitability.reachable
    assert any("sqli sink `warehouse.pull` (reproduced" in e.detail for e in new.evidence)


def test_ratchet_refuses_what_it_cannot_reproduce(ledger: Path, tmp_path: Path) -> None:
    claims = tmp_path / "claims.csv"
    claims.write_text("file,line,cwe,tool\nledger/reports.py,11,CWE-89,review\nledger/missing.py,3,CWE-89,review\nledger/app.py,25,CWE-89,review\n", encoding="utf-8")
    report = learn(ledger, sources=[claims])
    bound, absent, known = report.ratchet
    assert bound["result"].startswith("not learned: no call in daily_volume()") and "tried warehouse.pull" in bound["result"]
    assert absent["result"].startswith("not learned: Ripple does not read this file")
    assert known["result"] == "already found by Ripple; nothing to learn"
    assert "sinks" not in _profile(ledger)


def test_learn_is_repeatable_and_keeps_decisions(ledger: Path) -> None:
    learn(ledger, sources=[ledger / "findings" / "pentest.sarif"])
    learn(ledger, approvals=["staff_only"], by="A. Reviewer")
    first = _profile(ledger)
    report = learn(ledger, sources=[ledger / "findings" / "pentest.sarif"])
    assert _profile(ledger) == first                                   # nothing duplicated, the approval is kept
    assert report.ratchet[0]["result"] == "already found by Ripple; nothing to learn"


def test_model_labels_are_bound_to_real_calls_and_stay_proposed(ledger: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    reply = ('<think>pull runs SQL</think>{"labels": ['
             '{"call": "warehouse.pull", "family": "sqli", "why": "runs the statement it is given"},'
             '{"call": "os.remove", "family": "path_traversal", "why": "not in the list that was sent"},'
             '{"call": "warehouse.pull", "family": "telepathy", "why": "not a family"}]}')
    monkeypatch.setenv("LLM_PROVIDER", "local")
    monkeypatch.setenv("LLM_BASE_URL", "http://127.0.0.1:9/v1")
    monkeypatch.setenv("LLM_MODEL", "recorded-reply")
    monkeypatch.setattr(learn_mod, "_chat", lambda prompt: reply)
    before = _families(ledger)
    report = learn(ledger, use_model=True)
    assert [(row["call"], row["family"]) for row in report.model["labels"]] == [("warehouse.pull", "sqli")]
    entry = _profile(ledger)["sinks"]["sqli"][0]
    assert entry["status"] == "proposed" and "recorded-reply" in entry["evidence"] and "branch_totals" in entry["evidence"]
    assert _families(ledger) == before                                 # a model's label alone changes nothing
    learn(ledger, approvals=["warehouse.pull"], by="A. Reviewer")
    assert "branch_totals" in _families(ledger)["sqli"]


def test_without_a_model_learn_says_so_and_carries_on(ledger: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("LLM_PROVIDER", raising=False)
    report = learn(ledger, use_model=True)
    assert "no local model is configured" in report.model["note"] and "sinks" not in _profile(ledger)
    monkeypatch.setenv("LLM_PROVIDER", "local")
    monkeypatch.setenv("LLM_BASE_URL", "http://127.0.0.1:9/v1")
    monkeypatch.setenv("RIPPLE_HOME", str(ledger.parent / "home"))
    report = learn(ledger, use_model=True)                             # nothing listens on that port
    assert report.model["note"] == "the model did not answer; nothing was proposed"


def test_atlas_profile_is_confirmed_and_nothing_is_written(tmp_path: Path) -> None:
    report = learn(ATLAS, org_pack=str(ATLAS_PACK), dry_run=True)
    assert not report.written and not (ATLAS / ".ripple").exists()
    assert {g["name"]: g["status"] for g in report.guards} == {"current_principal": "in effect", "require_role": "in effect"}
    assert all("refuses the request" in g["evidence"] for g in report.guards)
    assert {g["name"] for g in report.not_guards} == {"get_session", "get_settings"}
    assert report.wrappers == [] and report.guard_effect == {}


def test_learn_cli_json(ledger: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["learn", str(ledger), "--from", str(ledger / "findings" / "pentest.sarif"), "--dry-run", "--format", "json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["written"] is False and data["ratchet"][0]["entry"] == "sqli sink `warehouse.pull`"
    assert not (ledger / ".ripple").exists()
    assert main(["learn", str(ledger), "--approve", "staff_only"]) == 2
