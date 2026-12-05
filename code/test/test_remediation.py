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


def test_a_fix_written_outside_ripple_is_proven_or_refused(atlas_full) -> None:
    """A developer's or AI agent's patch gets the same proof: a cosmetic fix that passes every existing test still fails."""
    from ripple.remediate import candidate_fix

    g1 = next(f for f in atlas_full.findings if f.location.symbol == "catalog_search")
    results = {}
    for name in ("fix-candidate-strip-comments", "fix-candidate-bound-parameter"):
        fix = candidate_fix(g1, ATLAS, patch_path(f"{name}.patch").read_text(encoding="utf-8"), ORG)
        results[name] = verify_fix(g1, ATLAS, fix, org_pack=ORG)
    bad, good = results["fix-candidate-strip-comments"], results["fix-candidate-bound-parameter"]
    assert bad.verdict == "FAILED" and not bad.finding_gone and bad.tests_failed == 0, bad.notes
    assert good.verdict == "VERIFIED", good.notes


def test_tests_that_time_out_or_never_run_are_not_proof(atlas_full, monkeypatch) -> None:
    import ripple.remediate as rem

    g1 = next(f for f in atlas_full.findings if f.location.symbol == "catalog_search")
    fix = propose_fix(g1, ATLAS, ORG)
    real = rem.run_tests
    monkeypatch.setattr(rem, "run_tests", lambda tree, extra=None: real(tree, extra) if extra else rem.SuiteRun(0, 0, 0, None, "timed out", timed_out=True))
    assert verify_fix(g1, ATLAS, fix, org_pack=ORG).verdict == "PARTIAL"
    monkeypatch.setattr(rem, "run_tests", lambda tree, extra=None: rem.SuiteRun(0, 0, 1, None, "ImportError") if extra else real(tree))
    v = verify_fix(g1, ATLAS, fix, org_pack=ORG)
    assert v.verdict != "VERIFIED" and v.regression_test_failed_before is None, v.notes
    # "17 passed" but pytest still exited non-zero (a coverage threshold, a plugin): not proof
    monkeypatch.setattr(rem, "run_tests", lambda tree, extra=None: real(tree, extra) if extra else rem.SuiteRun(17, 0, 0, 59.0, "FAIL Required test coverage of 90% not reached", exit_code=1))
    v = verify_fix(g1, ATLAS, fix, org_pack=ORG)
    assert v.verdict == "PARTIAL" and any("exited with code 1" in n for n in v.notes), v.notes


def _write(root, files: dict[str, str]):
    import textwrap
    for name, text in files.items():
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        (root / name).write_text(textwrap.dedent(text), encoding="utf-8")
    return root


def test_one_line_fixes_for_mechanical_weaknesses(tmp_path) -> None:
    from ripple.engine import ScanOptions, full_scan
    repo = _write(tmp_path, {"svc.py": '''
        import hashlib
        import requests
        import yaml
        from flask import Flask, request
        app = Flask(__name__)

        def digest(b):
            return hashlib.md5(b).hexdigest()

        def rates():
            return requests.get("https://rates.example", verify=False, timeout=3)

        @app.post("/cfg")
        def cfg():
            return yaml.load(request.data, Loader=yaml.Loader)

        if __name__ == "__main__":
            app.run(debug=True)
    '''})
    expected = {"weak_hash": "hashlib.sha256(b)", "tls_verify_off": "verify=True", "deserialization": "yaml.safe_load(request.data)", "debug_enabled": "debug=False"}
    found = {f.rule_family: f for f in full_scan(repo, ScanOptions(use_bandit=False)).findings if f.rule_family in expected}
    assert set(found) == set(expected)
    for fam, text in expected.items():
        fix = propose_fix(found[fam], repo)
        assert f"+{''}" in fix.patch and text in fix.patch, fam
        assert verify_fix(found[fam], repo, fix, run_code=False).finding_gone, fam


def test_auth_fix_copies_a_guard_written_as_a_default(tmp_path) -> None:
    from ripple.engine import ScanOptions, full_scan
    repo = _write(tmp_path, {"api.py": '''
        from fastapi import APIRouter, Depends, FastAPI
        from fastapi.security import OAuth2PasswordBearer
        oauth = OAuth2PasswordBearer(tokenUrl="token")
        app = FastAPI()
        r = APIRouter()

        def me(token: str = Depends(oauth)):
            return {"sub": token}

        @r.get("/orders/{oid}")
        def order(oid: int, user=Depends(me)):
            return {"id": oid}

        @r.get("/orders")
        def orders(user=Depends(me)):
            return []

        @r.post("/orders/{oid}/cancel")
        def cancel(oid: int):
            return {"cancelled": oid}

        app.include_router(r)
    '''})
    f = next(f for f in full_scan(repo, ScanOptions(use_bandit=False)).findings if f.rule_family == "missing_auth")
    fix = propose_fix(f, repo)
    assert "+def cancel(oid: int, user=Depends(me)):" in fix.patch
    assert verify_fix(f, repo, fix, run_code=False).finding_gone
