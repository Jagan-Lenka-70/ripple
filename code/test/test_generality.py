"""The engine on code it was never tuned for: a small FastAPI app, no org pack, plus diff-mode safety checks."""

from __future__ import annotations

import textwrap
from pathlib import Path

import pytest

from ripple.diffmode import apply_diff, materialize_git, parse_diff
from ripple.engine import ScanOptions, diff_scan, full_scan

APP = textwrap.dedent('''
    import sqlite3
    import subprocess

    from fastapi import APIRouter, Depends, FastAPI, Header, HTTPException

    app = FastAPI()
    router = APIRouter(prefix="/api")


    def current_user(authorization: str = Header(...)) -> str:
        if authorization != "Bearer x":
            raise HTTPException(401)
        return "u"


    @router.get("/notes/{note_id}")
    def get_note(note_id: int, user: str = Depends(current_user)) -> dict:
        db = sqlite3.connect("notes.db")
        row = db.execute("SELECT body FROM notes WHERE id = ?", (note_id,)).fetchone()
        return {"body": row[0] if row else None}


    @router.get("/notes")
    def list_notes(user: str = Depends(current_user)) -> list:
        return []


    @router.post("/export")
    def export(name: str, user: str = Depends(current_user)) -> dict:
        out = subprocess.run(["tar", "czf", "/tmp/notes.tgz", "notes.db"], check=False)
        return {"rc": out.returncode}


    app.include_router(router)
''')

PATCH = '''--- a/app/main.py
+++ b/app/main.py
@@ -26,6 +26,12 @@ def list_notes(user: str = Depends(current_user)) -> list:
     return []
 
 
+@router.get("/search")
+def search(q: str) -> list:
+    db = sqlite3.connect("notes.db")
+    return db.execute(f"SELECT body FROM notes WHERE body LIKE '%{q}%'").fetchall()
+
+
 @router.post("/export")
 def export(name: str, user: str = Depends(current_user)) -> dict:
     out = subprocess.run(["tar", "czf", "/tmp/notes.tgz", "notes.db"], check=False)
'''


@pytest.fixture()
def tiny(tmp_path: Path) -> Path:
    (tmp_path / "app").mkdir()
    (tmp_path / "app" / "main.py").write_text(APP, encoding="utf-8")
    return tmp_path


def test_clean_app_has_no_actionable_findings(tiny: Path) -> None:
    r = full_scan(tiny, ScanOptions(use_bandit=False))
    assert not [f for f in r.findings if f.actionability.verdict == "actionable"]
    assert r.coverage.routes == 3 and r.coverage.routes_with_auth == 3


def test_new_unauthenticated_injection_is_blocked(tiny: Path) -> None:
    r = diff_scan(tiny, patch_text=PATCH, opts=ScanOptions(use_bandit=False), patch_name="search.patch")
    got = {(f.rule_family, f.change_status.value) for f in r.findings}
    assert ("sqli", "newly_introduced") in got
    assert ("missing_auth", "newly_introduced") in got
    assert r.gate.verdict == "BLOCK"
    sqli = next(f for f in r.findings if f.rule_family == "sqli")
    assert sqli.exploitability.authenticated is False and sqli.severity.level == "critical"


def test_patch_cannot_escape_the_tree(tiny: Path, tmp_path: Path) -> None:
    evil = "--- a/../../etc/x\n+++ b/../../etc/x\n@@ -0,0 +1 @@\n+boom\n"
    with pytest.raises(ValueError):
        apply_diff(tiny, parse_diff(evil), tmp_path / "out")


def test_unsafe_git_revision_rejected(tiny: Path, tmp_path: Path) -> None:
    with pytest.raises(ValueError):
        materialize_git(tiny, "HEAD; rm -rf /", tmp_path / "x")
