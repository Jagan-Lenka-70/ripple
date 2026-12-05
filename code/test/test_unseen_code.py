"""Regressions for false positives and misses found by running Ripple on public repositories it had never seen
(docs/EXTERNAL_EVAL.md). Each case is a small copy of the pattern, not of the repository."""

from __future__ import annotations

import textwrap
from pathlib import Path

from ripple.engine import ScanOptions, full_scan


def _scan(tmp_path: Path, files: dict[str, str], profile: str | None = None):
    for name, text in files.items():
        target = tmp_path / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(textwrap.dedent(text), encoding="utf-8")
    opts = ScanOptions(use_bandit=False)
    if profile:
        (tmp_path / "org.yaml").write_text(textwrap.dedent(profile), encoding="utf-8")
        opts.org_pack = str(tmp_path / "org.yaml")
    return full_scan(tmp_path, opts)


def _families(result) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for f in result.findings:
        if f.actionability.verdict == "actionable":
            out.setdefault(f.rule_family, []).append(f.location.symbol)
    return out


DJANGO_VIEWS = '''
    from django.shortcuts import redirect, render


    def home(request):
        if request.user.is_authenticated:
            return render(request, "home.html")
        return redirect("login")


    def lab(request):
        if not request.user.is_authenticated:
            return redirect("login")
        return render(request, "lab.html")


    def landing(request):
        return render(request, "landing.html")
'''
DJANGO_URLS = '''
    from django.urls import path
    from . import views

    urlpatterns = [path("", views.home), path("lab/", views.lab), path("landing/", views.landing)]
'''


def test_a_sign_in_check_written_in_the_handler_is_a_guard(tmp_path: Path) -> None:
    result = _scan(tmp_path, {"site/views.py": DJANGO_VIEWS, "site/urls.py": DJANGO_URLS, "site/__init__.py": ""})
    assert result.coverage.routes == 3 and result.coverage.routes_with_auth == 2
    assert _families(result) == {"missing_auth": ["landing"]}          # the one view without the check its neighbours make


def test_a_short_path_is_not_matched_against_prose(tmp_path: Path) -> None:
    app = '''
        from flask import Flask
        app = Flask(__name__)

        @app.route("/")
        def index():
            return "hello"

        @app.route("/about")
        def about():
            return "about"
    '''
    readme = "# Lab\n\nBrowse to http://localhost:5000/ and try /about too.\nJWT based authentication is explained in the next lab.\n"
    assert _families(_scan(tmp_path, {"app.py": app, "README.md": readme})) == {}


def test_a_few_guarded_routes_among_many_public_ones_are_not_a_convention(tmp_path: Path) -> None:
    routes = "".join(f'\n@app.route("/page{i}")\ndef page{i}():\n    return "p"\n' for i in range(7))
    app = ("from flask import Flask\nfrom flask_login import login_required\napp = Flask(__name__)\n" + routes
           + '\n@app.route("/profile")\n@login_required\ndef profile():\n    return "me"\n'
           + '\n@app.route("/settings")\n@login_required\ndef settings():\n    return "s"\n')
    result = _scan(tmp_path, {"app.py": app})
    assert result.coverage.routes_with_auth == 2 and "missing_auth" not in _families(result)


def test_sql_in_a_migration_script_is_kept_and_explained(tmp_path: Path) -> None:
    migration = '''
        from alembic import op

        def add_tag(tag):
            op.execute(f"INSERT INTO tags(tag) VALUES('{tag}')")
    '''
    result = _scan(tmp_path, {"app/db/migrations/versions/0001_seed.py": migration})
    finding = next(f for f in result.findings if f.rule_family == "sqli")
    assert finding.actionability.verdict == "likely_non_actionable" and "Deploy-time script (under migrations/)" in finding.actionability.reasons[0]


def test_token_decoded_without_its_signature_is_not_called_a_tls_problem(tmp_path: Path) -> None:
    code = '''
        import jwt
        import requests

        def old_style(token):
            return jwt.decode(token, verify=False)

        def new_style(token):
            return jwt.decode(token, options={"verify_signature": False})

        def checked(token, key):
            return jwt.decode(token, key, algorithms=["HS256"])

        def fetch():
            return requests.get("https://partner.example/rates", verify=False)
    '''
    result = _scan(tmp_path, {"tokens.py": code})
    assert _families(result) == {"signature_check_off": ["old_style", "new_style"], "tls_verify_off": ["fetch"]}
    assert next(f for f in result.findings if f.rule_family == "signature_check_off").cwe == "CWE-347"


def test_template_text_built_from_request_data(tmp_path: Path) -> None:
    app = '''
        from flask import Flask, render_template_string, request
        app = Flask(__name__)
        PAGE = "<h1>Hello</h1>"

        @app.route("/missing")
        def missing():
            template = "<h3>%s</h3>" % request.url
            return render_template_string(template), 404

        @app.route("/hello")
        def hello():
            return render_template_string(PAGE)
    '''
    result = _scan(tmp_path, {"app.py": app})
    assert _families(result) == {"code_injection": ["missing"]}
    assert "server-side template injection" in next(f for f in result.findings if f.rule_family == "code_injection").message


UPLOAD = '''
    import os
    from flask import Flask, request
    from werkzeug.utils import secure_filename
    from .names import tidy
    app = Flask(__name__)

    @app.route("/upload", methods=["POST"])
    def upload():
        f = request.files["file"]
        name = secure_filename(f.filename)
        name = "copy-" + name
        path = os.getcwd() + "/files/" + name
        f.save(path)
        return open(path).read()

    @app.route("/raw", methods=["POST"])
    def raw():
        return open("/srv/files/" + request.form["name"]).read()

    @app.route("/tidy", methods=["POST"])
    def tidied():
        return open(os.path.join("/srv/files", tidy(request.form["name"]))).read()
'''
NAMES = '''
    import re

    def tidy(name):
        return re.sub(r"[^a-z0-9]", "", name.lower())
'''


def test_a_cleaned_file_name_is_not_a_path_traversal(tmp_path: Path) -> None:
    files = {"web/__init__.py": "", "web/app.py": UPLOAD, "web/names.py": NAMES}
    assert _families(_scan(tmp_path, files))["path_traversal"] == ["raw", "tidied"]      # an in-house cleaner is unknown until someone says so
    profile = "name: web\nsanitizers:\n- function: tidy\n  cwe: CWE-22\n  status: proposed\n"
    assert _families(_scan(tmp_path, files, profile))["path_traversal"] == ["raw", "tidied"]   # proposed: no effect
    assert _families(_scan(tmp_path, files, profile.replace("proposed", "approved")))["path_traversal"] == ["raw"]


def test_secrets_in_config_tables_and_settings_that_only_look_like_secrets(tmp_path: Path) -> None:
    code = '''
        from flask import Flask
        app = Flask(__name__)
        app.config["SECRET_KEY"] = "am0r3C0mpl3xK3y"
        AUTH_PASSWORD_VALIDATORS = [
            {"NAME": "django.contrib.auth.password_validation.MinimumLengthValidator"},
            {"NAME": "django.contrib.auth.password_validation.CommonPasswordValidator"},
        ]
    '''
    assert _families(_scan(tmp_path, {"settings.py": code})) == {"hardcoded_secret": ["SECRET_KEY"]}


def test_two_vulnerable_packages_on_adjacent_lines_are_both_reported(tmp_path: Path) -> None:
    result = _scan(tmp_path, {"requirements.txt": "PyYAML==5.3\nrequests==2.25.0\njinja2==2.11.0\n", "app.py": "import yaml\n\ndef load(text):\n    return yaml.load(text)\n"})
    assert {f.location.symbol for f in result.findings if f.rule_family == "vulnerable_dependency"} == {"PyYAML", "requests", "jinja2"}


# ---- the holdout repository (scanned once with the code frozen; these are the misses it showed)

HOLDOUT_MODEL = '''
    from sqlalchemy import text


    class User:
        @staticmethod
        def get_user(db, username):
            user_query = f"SELECT * FROM users WHERE username = '{username}'"
            return db.session.execute(text(user_query)).first()

        @staticmethod
        def by_id(db, user_id):
            return db.session.execute(text("SELECT * FROM users WHERE id = :id"), {"id": user_id}).first()
'''


def test_a_statement_built_on_one_line_and_wrapped_on_the_next_is_reported_once(tmp_path: Path) -> None:
    result = _scan(tmp_path, {"models.py": HOLDOUT_MODEL})
    found = [f for f in result.findings if f.rule_family == "sqli"]
    assert [(f.location.symbol, f.location.start_line, f.sink_api) for f in found] == [("User.get_user", 9, "text")]


def test_one_line_execute_text_is_reported_at_the_inner_call(tmp_path: Path) -> None:
    code = '''
        from sqlalchemy import text


        def orders(session, customer_id):
            return session.execute(text(f"SELECT id FROM orders WHERE customer_id = {customer_id}")).scalars()
    '''
    found = [f for f in _scan(tmp_path, {"q.py": code}).findings if f.rule_family == "sqli"]
    assert [(f.location.start_line, f.sink_api) for f in found] == [(6, "text")]


def test_debug_server_and_short_signing_key_at_module_level(tmp_path: Path) -> None:
    code = '''
        from flask import Flask

        app = Flask(__name__)
        app.config["SECRET_KEY"] = "random"
        app.config["PAGE_SIZE"] = "20"

        if __name__ == "__main__":
            app.run(host="0.0.0.0", port=5000, debug=True)
    '''
    result = _scan(tmp_path, {"app.py": code})
    found = {(f.rule_family, f.location.start_line) for f in result.findings if f.actionability.verdict == "actionable"}
    assert found == {("hardcoded_secret", 5), ("debug_enabled", 9)}


OPENAPI_SPEC = '''
    openapi: 3.0.1
    info: {title: books, version: "1"}
    paths:
      /books/v1:
        get:
          operationId: views.books.all_books
          security: [{bearerAuth: []}]
        post:
          operationId: views.books.add_book
          security: [{bearerAuth: []}]
      /books/v1/{title}:
        get:
          operationId: views.books.by_title
          security: [{bearerAuth: []}]
        delete:
          operationId: views.books.remove_book
'''
OPENAPI_VIEWS = '''
    def all_books():
        return []


    def add_book(body):
        return body


    def by_title(title):
        return title


    def remove_book(title):
        return title
'''


def test_routes_bound_by_operation_id_in_an_openapi_file_are_read(tmp_path: Path) -> None:
    result = _scan(tmp_path, {"spec/openapi3.yml": OPENAPI_SPEC, "views/__init__.py": "", "views/books.py": OPENAPI_VIEWS})
    assert (result.coverage.routes, result.coverage.routes_with_auth) == (4, 3)
    assert _families(result) == {"missing_auth": ["remove_book"]}
    finding = next(f for f in result.findings if f.rule_family == "missing_auth")
    assert any("DELETE /books/v1/{title}" in (e.detail or "") for e in finding.evidence) or "DELETE" in finding.message


def test_only_an_explicit_empty_security_list_makes_a_contract_route_public(tmp_path: Path) -> None:
    """`security: []` is the contract saying "public"; an omitted `security` inherits the global one, or is reported."""
    spec = OPENAPI_SPEC.replace("        delete:\n          operationId: views.books.remove_book",
                                "        delete:\n          operationId: views.books.remove_book\n          security: []")
    result = _scan(tmp_path, {"spec/openapi3.yml": spec, "views/__init__.py": "", "views/books.py": OPENAPI_VIEWS})
    assert "missing_auth" not in _families(result)
    global_spec = OPENAPI_SPEC.replace("    paths:", "    security: [{bearerAuth: []}]\n    paths:", 1)
    result = _scan(tmp_path / "g", {"spec/openapi3.yml": global_spec, "views/__init__.py": "", "views/books.py": OPENAPI_VIEWS})
    assert (result.coverage.routes, result.coverage.routes_with_auth) == (4, 4)   # remove_book inherits the global scheme


# Found with a held-out corpus written after the rules (docs/EXTERNAL_EVAL.md, "Held-out corpus").
def test_flask_style_outbound_call_to_a_url_from_the_request(tmp_path: Path) -> None:
    r = _scan(tmp_path, {"app.py": '''
        import requests
        from flask import Flask, request
        app = Flask(__name__)
        PARTNERS = {"lab": "https://lab.example"}

        @app.route("/fetch")
        def fetch():
            url = request.args["url"]
            return requests.get(url, timeout=5).text

        @app.route("/partner")
        def partner():
            return requests.get(PARTNERS[request.args["p"]], timeout=5).text
    '''})
    hits = [f.location.symbol for f in r.findings if f.rule_family == "ssrf"]
    assert hits == ["fetch"]


def test_request_text_marked_safe_is_cross_site_scripting(tmp_path: Path) -> None:
    r = _scan(tmp_path, {"views.py": '''
        from django.http import HttpResponse
        from django.utils.safestring import mark_safe

        def banner(request):
            return HttpResponse(mark_safe("<div>" + request.GET["msg"] + "</div>"))

        def static_banner(request):
            return HttpResponse(mark_safe("<div>Welcome</div>"))
    '''})
    assert [f.location.symbol for f in r.findings if f.rule_family == "xss"] == ["banner"]


def test_path_used_by_a_copy_and_an_inline_pathlib_read(tmp_path: Path) -> None:
    r = _scan(tmp_path, {"files.py": '''
        import os
        import shutil
        from pathlib import Path
        MEDIA = Path("/srv/media")

        def export_to(base, name):
            target = os.path.join(base, name)
            shutil.copy("ledger.db", target)

        def image(name):
            return (MEDIA / name).read_bytes()
    '''})
    assert sorted(f.location.symbol for f in r.findings if f.rule_family == "path_traversal") == ["export_to", "image"]


def test_names_that_end_in_key_or_token_but_hold_no_credential(tmp_path: Path) -> None:
    r = _scan(tmp_path, {"consts.py": '''
        import re
        from typing import Final, Literal, Union
        ROUTE_CONTEXT_KEY = "effective_route_context"
        _QUOTED_KEY = re.compile(r"'([^']+)'")
        _AM_KEY = Union[int, str, "CacheConst"]
        _RELATIONSHIP_TOKEN: Final[Literal["relationship"]] = "relationship"
        API_TOKEN = "tok_4f9a8b7c6d5e4f3a"
    '''})
    assert [f.location.symbol for f in r.findings if f.rule_family == "hardcoded_secret"] == ["API_TOKEN"]
