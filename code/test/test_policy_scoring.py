"""Policy gate modes and the CVSS 3.1 calculator."""

from __future__ import annotations

import pytest
from conftest import diff

from ripple.policy import evaluate, load_policy
from ripple.scoring import cvss31, level_for


@pytest.mark.parametrize(("vector", "expected"), [
    (("N", "L", "N", "N", "H", "H", "H"), 9.8),
    (("N", "L", "L", "N", "H", "H", "N"), 8.1),
    (("N", "L", "N", "N", "H", "N", "N"), 7.5),
    (("N", "L", "L", "N", "H", "N", "N"), 6.5),
    (("L", "L", "L", "N", "N", "N", "N"), 0.0),
])
def test_cvss31_reference_values(vector, expected) -> None:  # type: ignore[no-untyped-def]
    assert cvss31(*vector) == expected


def test_level_bands() -> None:
    assert [level_for(s) for s in (9.0, 7.0, 4.0, 0.1, 0.0)] == ["critical", "high", "medium", "low", "info"]


def test_observe_mode_never_blocks_but_says_it_would() -> None:
    r = diff("candidate-b.patch")
    policy = {**load_policy(), "mode": "observe"}
    g = evaluate(r.findings, policy, full_mode=False, errors=[])
    assert g.verdict == "WARN" and g.would_block and g.exit_code == 0
    assert any("WOULD have been blocked" in x for x in g.reasons)


def test_block_mode_blocks_only_change_related() -> None:
    a = diff("candidate-a.patch")
    g = evaluate(a.findings, load_policy(), full_mode=False, errors=[])
    assert g.verdict == "PASS" and g.exit_code == 0
    assert any("legacy" in x for x in g.reasons), "pre-existing G1 is reported as debt, not blocking"


def test_approved_exception_downgrades_block() -> None:
    r = diff("candidate-b.patch")
    blocking = [f for f in r.findings if f.change_status.value == "newly_introduced" and f.severity.level in {"critical", "high"}]
    g = evaluate(r.findings, load_policy(), full_mode=False, errors=[], exceptions={f.fingerprint: "D-test" for f in blocking})
    assert g.verdict == "WARN"


def test_scanner_errors_follow_on_error() -> None:
    a = diff("candidate-a.patch")
    g = evaluate(a.findings, {**load_policy(), "on_error": "block"}, full_mode=False, errors=["bandit timed out"])
    assert g.verdict == "BLOCK" and g.errors
    g = evaluate(a.findings, {**load_policy(), "on_error": "warn"}, full_mode=False, errors=["bandit timed out"])
    assert g.verdict == "WARN"


def test_invalid_policy_mode_rejected(tmp_path) -> None:
    p = tmp_path / "p.yaml"
    p.write_text("mode: maybe\n", encoding="utf-8")
    with pytest.raises(ValueError):
        load_policy(p)
