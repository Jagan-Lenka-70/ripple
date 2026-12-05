"""Routes, request data and in-house wrappers outside FastAPI: a Flask app and a Django app, no profile."""

from __future__ import annotations

import textwrap
from pathlib import Path

import pytest

from ripple.engine import ScanOptions, diff_scan, full_scan
from ripple.index import RepoIndex
from ripple.packs import load_packs

FLASK_APP = textwrap.dedent('''
    from functools import wraps

    from flask import Blueprint, Flask, request, send_file

    import db

    app = Flask(__name__)
    api = Blueprint("api", __name__, url_prefix="/api")


    def login_required(fn):
        @wraps(fn)
        def inner(*args, **kwargs):
            if not request.headers.get("Authorization"):
                return "no", 401
            return fn(*args, **kwargs)
        return inner


    @api.route("/orders/<int:order_id>", methods=["GET", "DELETE"])
    @login_required
    def order(order_id):
        return db.run_query("SELECT * FROM orders WHERE id = ?", (order_id,))


    @api.route("/orders")
    @login_required
    def orders():
        return db.run_query("SELECT * FROM orders WHERE owner = '" + request.args["owner"] + "'")


    @api.get("/files")
    def files():
        return send_file("/srv/files/" + request.args["name"])
''')

FLASK_DB = textwrap.dedent('''
    import sqlite3

    conn = sqlite3.connect("shop.db")


    def run_query(sql, params=()):
        return conn.execute(sql, params).fetchall()


    def fetch(statement):
        return run_query(statement)
''')

DJANGO_VIEWS = textwrap.dedent('''
    from django.contrib.auth.decorators import login_required
    from django.contrib.auth.mixins import LoginRequiredMixin
    from django.db import connection
    from django.http import FileResponse, JsonResponse
    from django.views import View


    @login_required
    def note_detail(request, note_id):
        with connection.cursor() as cur:
            cur.execute("SELECT body FROM notes WHERE id = %s", [note_id])
            return JsonResponse({"body": cur.fetchone()})


    @login_required
    def search(request):
        term = request.GET.get("q", "")
        with connection.cursor() as cur:
            cur.execute("SELECT body FROM notes WHERE body LIKE '%" + term + "%'")
            return JsonResponse({"rows": cur.fetchall()})


    def export(request):
        return FileResponse(open("/srv/exports/" + request.GET["name"], "rb"))


    class Attachments(LoginRequiredMixin, View):
        def get(self, request, name):
            return JsonResponse({"name": name})
''')

DJANGO_URLS = textwrap.dedent('''
    from django.urls import path

    from . import views

    urlpatterns = [
        path("notes/<int:note_id>/", views.note_detail),
        path("notes/search/", views.search, name="search"),
        path("notes/export/", views.export),
        path("notes/attachments/<str:name>/", views.Attachments.as_view()),
    ]
''')

FLASK_PATCH = '''--- a/app.py
+++ b/app.py
@@ -34,3 +34,9 @@ def orders():
 @api.get("/files")
 def files():
     return send_file("/srv/files/" + request.args["name"])
+
+
+@api.route("/refunds")
+@login_required
+def refunds():
+    return db.fetch("SELECT * FROM refunds WHERE note LIKE '%" + request.args.get("q", "") + "%'")
'''


@pytest.fixture()
def flask_app(tmp_path: Path) -> Path:
    (tmp_path / "app.py").write_text(FLASK_APP, encoding="utf-8")
    (tmp_path / "db.py").write_text(FLASK_DB, encoding="utf-8")
    return tmp_path


@pytest.fixture()
def django_app(tmp_path: Path) -> Path:
    (tmp_path / "notes").mkdir()
    (tmp_path / "notes" / "__init__.py").write_text("", encoding="utf-8")
    (tmp_path / "notes" / "views.py").write_text(DJANGO_VIEWS, encoding="utf-8")
    (tmp_path / "notes" / "urls.py").write_text(DJANGO_URLS, encoding="utf-8")
    return tmp_path


def _by_family(result) -> dict[str, list]:
    out: dict[str, list] = {}
    for f in result.findings:
        out.setdefault(f.rule_family, []).append(f)
    return out


def test_flask_routes_methods_and_guards(flask_app: Path) -> None:
    index = RepoIndex(flask_app, load_packs(flask_app))
    routes = {r.key: r for r in index.routes}
    assert set(routes) == {"GET /api/orders/{order_id}", "DELETE /api/orders/{order_id}", "GET /api/orders", "GET /api/files"}
    assert routes["GET /api/orders"].requires_auth and routes["DELETE /api/orders/{order_id}"].requires_auth
    assert not routes["GET /api/files"].requires_auth


def test_flask_request_data_reaches_a_wrapper_sink(flask_app: Path) -> None:
    got = _by_family(full_scan(flask_app, ScanOptions(use_bandit=False)))
    sqli = got["sqli"]
    assert [f.location.symbol for f in sqli] == ["orders"]          # the bound query in order() is not reported
    text = " ".join(e.detail for e in sqli[0].evidence)
    assert "In-house wrapper found from the code: run_query(sql)" in text
    assert "request data read in orders()" in text
    assert sqli[0].exploitability.reachable and sqli[0].exploitability.authenticated


def test_flask_path_built_in_place_and_missing_auth(flask_app: Path) -> None:
    got = _by_family(full_scan(flask_app, ScanOptions(use_bandit=False)))
    assert [f.location.symbol for f in got["path_traversal"]] == ["files"]
    assert got["path_traversal"][0].exploitability.authenticated is False
    assert [f.location.symbol for f in got["missing_auth"]] == ["files"]


def test_flask_change_through_a_wrapper_of_a_wrapper_is_blocked(flask_app: Path) -> None:
    r = diff_scan(flask_app, patch_text=FLASK_PATCH, opts=ScanOptions(use_bandit=False), patch_name="refunds.patch")
    new = [f for f in r.findings if f.change_status.value == "newly_introduced"]
    assert [(f.rule_family, f.location.symbol) for f in new] == [("sqli", "refunds")]
    assert "fetch(statement) passes it unchanged to run_query()" in " ".join(e.detail for e in new[0].evidence)
    assert r.gate.verdict == "BLOCK"


def test_django_urlpatterns_views_and_guards(django_app: Path) -> None:
    index = RepoIndex(django_app, load_packs(django_app))
    routes = {r.path: r for r in index.routes}
    assert set(routes) == {"/notes/{note_id}/", "/notes/search/", "/notes/export/", "/notes/attachments/{name}/"}
    assert routes["/notes/{note_id}/"].requires_auth and routes["/notes/search/"].requires_auth
    assert routes["/notes/attachments/{name}/"].requires_auth        # LoginRequiredMixin on the class
    assert not routes["/notes/export/"].requires_auth
    assert routes["/notes/export/"].file == "notes/views.py"


def test_django_request_data_findings(django_app: Path) -> None:
    got = _by_family(full_scan(django_app, ScanOptions(use_bandit=False)))
    assert [f.location.symbol for f in got["sqli"]] == ["search"]
    assert [f.location.symbol for f in got["path_traversal"]] == ["export"]
    assert [f.location.symbol for f in got["missing_auth"]] == ["export"]
    assert got["sqli"][0].exploitability.reachable


def test_proposed_profile_entries_have_no_effect(flask_app: Path) -> None:
    (flask_app / "reports.py").write_text(
        "from corelib import warehouse\n\n\ndef revenue(region):\n    return warehouse.pull(\"SELECT sum(total) FROM sales WHERE region = '\" + region + \"'\")\n",
        encoding="utf-8")
    profile = flask_app / "org.yaml"
    for status, expected in (("proposed", 0), ("reproduced", 1), ("approved", 1)):
        profile.write_text(f"name: shop\nsinks:\n  sqli:\n    - function: warehouse.pull\n      status: {status}\n      evidence: test\n", encoding="utf-8")
        got = _by_family(full_scan(flask_app, ScanOptions(use_bandit=False, org_pack=str(profile))))
        assert len([f for f in got.get("sqli", []) if f.location.symbol == "revenue"]) == expected, status
