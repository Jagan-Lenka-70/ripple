"""Patterns found by scanning public FastAPI repositories that the Atlas rules got wrong (now regression tests).

Each case is a minimal synthetic app with the same shape as the real code; no external repository is needed.
"""

from __future__ import annotations

import textwrap
from pathlib import Path

from ripple.engine import ScanOptions, full_scan
from ripple.index import RepoIndex
from ripple.packs import load_packs

DEPS = textwrap.dedent('''
    from typing import Annotated, Optional
    from fastapi import Depends, Header, HTTPException

    def get_current_user(authorization: str = Header(...)) -> str:
        return "u"

    def get_current_user_authorizer(*, required: bool = True):
        return get_current_user

    CurrentUser = Annotated[str, Depends(get_current_user)]

    def get_item_from_path(item_id: int, user: Optional[str] = Depends(get_current_user_authorizer(required=False))) -> dict:
        return {"id": item_id}

    def check_item_modification_permissions(item: dict = Depends(get_item_from_path),
                                            user: str = Depends(get_current_user_authorizer())) -> None:
        if not user:
            raise HTTPException(403)
''')

ROUTES = textwrap.dedent('''
    from fastapi import APIRouter, Depends
    from app.deps import CurrentUser, check_item_modification_permissions, get_item_from_path

    router = APIRouter(prefix="/items")
    HEADER_KEY = "Authorization"
    WRONG_TOKEN_PREFIX = "unsupported authorization type"  # noqa: S105

    @router.get("/mine")
    def mine(current_user: CurrentUser) -> list:
        return []

    @router.get("/{item_id}")
    def read_item(item: dict = Depends(get_item_from_path)) -> dict:
        return item

    @router.delete("/{item_id}", dependencies=[Depends(check_item_modification_permissions)])
    def delete_item(item: dict = Depends(get_item_from_path)) -> None:
        return None

    @router.post("/login/access-token")
    def login_access_token(username: str, password: str) -> dict:
        return {}

    @router.post("/password-recovery/{email}")
    def recover_password(email: str) -> dict:
        return {}

    @router.get("/utils/health-check/")
    def health_check() -> bool:
        return True
''')


def _app(tmp_path: Path) -> Path:
    (tmp_path / "app").mkdir()
    (tmp_path / "app" / "__init__.py").write_text("")
    (tmp_path / "app" / "deps.py").write_text(DEPS)
    (tmp_path / "app" / "routes.py").write_text(ROUTES)
    (tmp_path / "app" / "settings").mkdir()
    (tmp_path / "app" / "settings" / "test.py").write_text('class TestSettings:\n    secret_key: str = "test_secret_value"\n')
    return tmp_path


def test_auth_recognised_through_alias_route_dependencies_and_permission_checks(tmp_path) -> None:
    root = _app(tmp_path)
    routes = {r.key: r for r in RepoIndex(root, load_packs(root, None)).routes}
    assert routes["GET /items/mine"].auth_level == "authenticated"                # alias defined in another module
    assert routes["DELETE /items/{item_id}"].auth_level == "authenticated"        # dependencies=[...] → permission check → guard
    assert routes["GET /items/{item_id}"].auth_level == "optional"                # required=False is a deliberate public read
    assert not routes["GET /items/{item_id}"].requires_auth


def test_no_false_positives_on_public_flows_labels_and_test_settings(tmp_path) -> None:
    r = full_scan(_app(tmp_path), ScanOptions(use_bandit=False))
    actionable = [f for f in r.findings if f.actionability.verdict == "actionable"]
    assert not [f for f in actionable if f.rule_family == "missing_auth"], [f.message for f in actionable]
    assert not [f for f in actionable if f.rule_family == "hardcoded_secret"], [f.message for f in actionable]
    probe = next(f for f in r.findings if f.location.symbol == "health_check")
    assert probe.rule_family == "probe_exposure"
