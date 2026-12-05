"""Fix verifier: apply to a copy, rescan, run the repository's tests, prove a generated regression test."""

from __future__ import annotations

from conftest import ATLAS, ORG, by_key, diff, patch_path

from ripple.diffmode import apply_diff, parse_diff, workdir
from ripple.remediate import NoTemplate, propose_fix, verify_fix


def test_g1_fix_is_verified(atlas_full) -> None:
    g1 = next(f for f in atlas_full.findings if f.location.symbol == "catalog_search")
    fix = propose_fix(g1, ATLAS, ORG)
    assert ":phrase" in fix.patch or "bindparams" in fix.patch or "params" in fix.patch
    v = verify_fix(g1, ATLAS, fix, org_pack=ORG)
    assert v.verdict == "VERIFIED", v.notes
    assert v.finding_gone and v.tests_failed == 0 and v.coverage_percent >= 60
    assert v.regression_test_failed_before and v.regression_test_passed_after


def test_candidate_b_auth_fix_is_verified() -> None:
    patch = patch_path("candidate-b.patch").read_text(encoding="utf-8")
    f = by_key(diff("candidate-b.patch"))["missing_auth@get_customer_summary"]
    head = workdir() / "head"
    apply_diff(ATLAS, parse_diff(patch), head)
    fix = propose_fix(f, head, ORG)
    v = verify_fix(f, ATLAS, fix, org_pack=ORG, base_patch=patch)
    assert v.verdict == "VERIFIED", v.notes


def test_no_template_is_explicit(atlas_full) -> None:
    import pytest

    f = next(f for f in atlas_full.findings if f.rule_family == "container_root")
    with pytest.raises(NoTemplate):
        propose_fix(f, ATLAS, ORG)


def test_atlas_sample_is_never_modified() -> None:
    before = (ATLAS / "src" / "atlas_order_services" / "product_queries.py").read_text(encoding="utf-8")
    diff("candidate-c-document-preview.patch")
    assert (ATLAS / "src" / "atlas_order_services" / "product_queries.py").read_text(encoding="utf-8") == before
    assert not (ATLAS / "tests" / "test_preview.py").exists()


def test_logging_fix_is_verified_with_a_canary_test(atlas_full) -> None:
    g3 = next(f for f in atlas_full.findings if f.rule_family == "sensitive_logging")
    fix = propose_fix(g3, ATLAS, ORG)
    assert fix.regression_test and "ripple-canary-cookie" in fix.regression_test
    v = verify_fix(g3, ATLAS, fix, org_pack=ORG)
    assert v.verdict == "VERIFIED", v.notes


def test_exposed_path_traversal_fix_is_verified() -> None:
    patch = patch_path("candidate-c-document-preview.patch").read_text(encoding="utf-8")
    f = by_key(diff("candidate-c-document-preview.patch"))["path_traversal@DocumentStore.read_by_name"]
    head = workdir() / "head"
    apply_diff(ATLAS, parse_diff(patch), head)
    fix = propose_fix(f, head, ORG)
    assert fix.regression_path and fix.regression_path.endswith("_traversal.py")
    v = verify_fix(f, ATLAS, fix, org_pack=ORG, base_patch=patch)
    assert v.verdict == "VERIFIED", v.notes
