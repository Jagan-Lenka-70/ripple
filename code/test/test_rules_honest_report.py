"""A result must say what it did not analyse, why it read what it read, and what each finding rests on."""
from __future__ import annotations

import json
from pathlib import Path

from conftest import ATLAS, ORG, diff, patch_path

from ripple import cli
from ripple.diffmode import apply_diff, parse_diff
from ripple.engine import ScanOptions, full_scan
from ripple.models import MemoryMatch
from ripple.policy import evaluate, load_policy
from ripple.reports import to_markdown
from ripple.review import review_summary

JAVA = """public class Orders {
  public java.sql.ResultSet find(java.sql.Connection c, String id) throws Exception {
    return c.createStatement().executeQuery("SELECT * FROM orders WHERE id = '" + id + "'");
  }
}
"""


def test_a_language_without_rules_is_not_a_pass(tmp_path: Path) -> None:
    (tmp_path / "Orders.java").write_text(JAVA, encoding="utf-8")
    (tmp_path / "go.mod").write_text("module example.com/orders\n", encoding="utf-8")   # a manifest Ripple does not read
    r = full_scan(tmp_path, ScanOptions(use_bandit=False))
    assert r.gate.verdict == "WARN" and any("NOT analysed" in reason for reason in r.gate.reasons)
    assert r.coverage.not_analysed == {"java": 1, "dependency-manifest": 1} and r.coverage.files_analysed == 0
    summary = review_summary(r)
    assert any("no rules for" in line for line in summary["not_checked"])
    assert any(a["who"] == "AppSec reviewer" and "SARIF" in a["what"] for a in summary["actions"])
    assert "not analysed (no rules)" in to_markdown(r)


def test_unanalysed_files_can_block_or_be_ignored_by_policy(tmp_path: Path) -> None:
    policy = load_policy()
    assert evaluate([], {**policy, "on_unanalysed": "block"}, full_mode=True, errors=[], not_analysed={"java": 2}).verdict == "BLOCK"
    assert evaluate([], {**policy, "on_unanalysed": "ignore"}, full_mode=True, errors=[], not_analysed={"java": 2}).verdict == "PASS"
    assert evaluate([], policy, full_mode=True, errors=[], not_analysed={"shell": 1}).verdict == "PASS"


def test_low_confidence_high_caused_by_the_change_is_a_warning_not_a_pass() -> None:
    scan = diff("candidate-b.patch")
    sqli = next(f for f in scan.findings if f.rule_family == "sqli" and f.change_status.value == "newly_introduced").model_copy(deep=True)
    sqli.confidence.level = "low"
    gate = evaluate([sqli], load_policy(), full_mode=False, errors=[])
    assert gate.verdict == "WARN" and not gate.blocking and sqli.id in gate.warnings[0]


def test_comment_explains_context_and_evidence() -> None:
    md = to_markdown(diff("candidate-b.patch"))
    assert "### Context read, and why" in md and "| Unchanged code | Kind | Why it was read | Used by |" in md
    assert "what the new route skips" in md  # the sibling routes' guard, read because the new route has none
    for label in ("Impact: An unauthenticated caller", "Verify: An anonymous request to the route receives 401", "Evidence:"):
        assert label in md
    assert 'Standard: participant_reference/secure_coding_standard.md:15 "Bind values passed to database statements' in md


def test_non_actionable_observation_reports_confidence_in_the_verdict(atlas_full) -> None:  # type: ignore[no-untyped-def]
    assert any(f.actionability.verdict == "likely_non_actionable" for f in atlas_full.findings)
    assert "confidence in this verdict high" in to_markdown(atlas_full)


def test_full_scan_wording_does_not_talk_about_a_change(atlas_full) -> None:  # type: ignore[no-untyped-def]
    assert not any("change-related" in reason for reason in atlas_full.gate.reasons)


def test_review_summary_separates_decisions_that_still_apply(atlas_full) -> None:  # type: ignore[no-untyped-def]
    scan = atlas_full.model_copy(deep=True)
    for f, verdict in zip(scan.findings[:2], ["likely_applicable", "needs_review_drift"]):
        f.memory_matches = [MemoryMatch(decision_id="D9", applicability=verdict, similarity=0.9, disposition="false_positive", rationale="x")]
    actions = {a["who"]: a for a in review_summary(scan)["actions"]}
    assert "Confirm 1 earlier decision" in actions["Reviewer"]["what"]
    assert "Revisit 1 earlier decision" in actions["AppSec reviewer"]["what"]


def test_scan_and_fix_work_on_a_changed_copy_on_disk(tmp_path: Path) -> None:
    head = tmp_path / "head"
    apply_diff(ATLAS, parse_diff(patch_path("candidate-b.patch").read_text(encoding="utf-8")), head)
    report = tmp_path / "scan.json"
    assert cli.main(["scan", str(ATLAS), "--head-dir", str(head), "--org-pack", ORG, "--no-bandit", "--format", "json", "-o", str(report)]) == 1
    data = json.loads(report.read_text(encoding="utf-8"))
    out = tmp_path / "fix.patch"
    args = ["fix", data["gate"]["blocking"][0].split()[0], "--scan", data["scan_id"], "--repo", str(ATLAS), "--head-dir", str(head)]
    assert cli.main([*args, "--org-pack", ORG, "-o", str(out)]) == 0
    assert "+++ b/src/atlas_order_services/" in out.read_text(encoding="utf-8")
