"""Missing authorisation (CWE-862): a handler that skips the policy helper its neighbours call.

The organisers' report example is this case: a new export accepts a record identifier and does not call the
tenant policy helper that adjacent operations use. No helper name is configured; the convention is read
from the neighbours.
"""

from __future__ import annotations

import textwrap
from pathlib import Path

import pytest

from ripple.engine import ScanOptions, diff_scan, full_scan

POLICY = textwrap.dedent('''
    from fastapi import HTTPException, status


    def require_tenant_access(principal, account) -> None:
        if account is None or account.tenant_id != principal.tenant_id:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Not your account")
''')

APP = textwrap.dedent('''
    from fastapi import APIRouter, Depends, Header, HTTPException

    from . import store
    from .policy import require_tenant_access

    router = APIRouter(prefix="/api/v1")


    def current_user(authorization: str = Header(...)):
        user = store.user_for(authorization)
        if user is None:
            raise HTTPException(status_code=401)
        return user


    @router.get("/accounts")
    def list_accounts(principal=Depends(current_user)):
        return store.accounts_of(principal.tenant_id)


    @router.get("/accounts/{account_id}")
    def get_account(account_id: int, principal=Depends(current_user)):
        account = store.account(account_id)
        require_tenant_access(principal, account)
        return account


    @router.put("/accounts/{account_id}/limit")
    def set_limit(account_id: int, limit: int, principal=Depends(current_user)):
        account = store.account(account_id)
        require_tenant_access(principal, account)
        return store.set_limit(account, limit)


    @router.get("/accounts/{account_id}/statements")
    def statements(account_id: int, principal=Depends(current_user)):
        return load_statements(account_id, principal)


    def load_statements(account_id, principal):
        account = store.account(account_id)
        require_tenant_access(principal, account)
        return store.statements(account)
''')

STORE = textwrap.dedent('''
    def user_for(token): ...
    def accounts_of(tenant_id): ...
    def account(account_id): ...
    def set_limit(account, limit): ...
    def statements(account): ...
    def export_rows(account_id): ...
''')

EXPORT_PATCH = '''--- a/bank/api.py
+++ b/bank/api.py
@@ -37,6 +37,11 @@ def statements(account_id: int, principal=Depends(current_user)):
     return load_statements(account_id, principal)
 
 
+@router.get("/accounts/{account_id}/export")
+def export_account(account_id: int, principal=Depends(current_user)):
+    return store.export_rows(account_id)
+
+
 def load_statements(account_id, principal):
     account = store.account(account_id)
     require_tenant_access(principal, account)
'''

CHECKED_PATCH = EXPORT_PATCH.replace("+    return store.export_rows(account_id)\n",
                                     "+    require_tenant_access(principal, store.account(account_id))\n+    return store.export_rows(account_id)\n").replace("+37,11", "+37,12")


@pytest.fixture()
def bank(tmp_path: Path) -> Path:
    pkg = tmp_path / "bank"
    pkg.mkdir()
    (pkg / "__init__.py").write_text("", encoding="utf-8")
    (pkg / "policy.py").write_text(POLICY, encoding="utf-8")
    (pkg / "api.py").write_text(APP, encoding="utf-8")
    (pkg / "store.py").write_text(STORE, encoding="utf-8")
    return tmp_path


def test_handlers_that_all_make_the_check_are_clean(bank: Path) -> None:
    result = full_scan(bank, ScanOptions(use_bandit=False))
    assert not [f for f in result.findings if f.rule_family == "missing_authz"]   # statements() checks one call down


def test_new_export_that_skips_the_policy_helper_is_blocked(bank: Path) -> None:
    result = diff_scan(bank, patch_text=EXPORT_PATCH, opts=ScanOptions(use_bandit=False), patch_name="export.patch")
    finding = next(f for f in result.findings if f.rule_family == "missing_authz")
    assert finding.cwe == "CWE-862" and finding.location.symbol == "export_account"
    assert finding.change_status.value == "newly_introduced" and finding.severity.level == "high"
    assert finding.exploitability.authenticated is True and finding.confidence.level in {"medium", "high"}
    text = " | ".join(e.detail for e in finding.evidence)
    assert "export_account() takes account_id and reaches no access check" in text
    assert "3 of 4 handlers on /accounts/{…} call require_tenant_access() before using the identifier" in text
    assert "require_tenant_access() is an access check: raises HTTPException(status_code=status.HTTP_403_FORBIDDEN" in text
    assert "another tenant" in finding.impact or "someone else" in finding.impact
    assert result.gate.verdict == "BLOCK"


def test_the_same_export_with_the_check_passes(bank: Path) -> None:
    result = diff_scan(bank, patch_text=CHECKED_PATCH, opts=ScanOptions(use_bandit=False), patch_name="export-checked.patch")
    assert not [f for f in result.findings if f.rule_family == "missing_authz"]
    assert result.gate.verdict == "PASS"


def test_no_convention_means_no_finding(bank: Path) -> None:
    api = bank / "bank" / "api.py"
    # get_account() and set_limit() lose the check; only statements() still makes it: one of three is not a convention
    api.write_text(api.read_text(encoding="utf-8").replace("    require_tenant_access(principal, account)\n", "", 2), encoding="utf-8")
    result = full_scan(bank, ScanOptions(use_bandit=False))
    assert not [f for f in result.findings if f.rule_family == "missing_authz"]
