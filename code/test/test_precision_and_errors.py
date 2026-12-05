"""Cases an outside reviewer hit on code Ripple had not seen: wrong verdicts, a fix that would not run, and server errors."""
from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from ripple.api import app
from ripple.engine import ScanOptions, full_scan
from ripple.remediate import propose_fix

FLASK = '''import sqlite3
from flask import Flask, jsonify, request

app = Flask(__name__)
TABLE = "users"


@app.route("/users")
def find_user():
    name = request.args.get("name", "")
    cur = sqlite3.connect("x.db").cursor()
    cur.execute(f"SELECT id FROM users WHERE name = '{name}'")
    return jsonify(cur.fetchall())


@app.route("/items/<item_id>")
def item(item_id):
    cur = sqlite3.connect("x.db").cursor()
    cur.execute(f"SELECT id FROM items WHERE id = {int(item_id)}")
    return jsonify(cur.fetchall())


@app.route("/count")
def count():
    cur = sqlite3.connect("x.db").cursor()
    cur.execute(f"SELECT COUNT(*) FROM {TABLE}")
    return jsonify(cur.fetchall())


def old_report(name):
    cur = sqlite3.connect("x.db").cursor()
    cur.execute(f"SELECT id FROM users WHERE name = '{name}'")
    return cur.fetchall()
'''
EXPRESS = '''const express = require("express");
const app = express();
app.get("/search", async (req, res) => {
  const q = "SELECT * FROM products WHERE category = '" + req.query.category + "'";
  res.json(await pool.query(q));
});
app.get("/fixed", async (req, res) => {
  res.json(await pool.query(`SELECT * FROM products LIMIT ${10}`));
});
'''


def _scan(tmp_path: Path, name: str, text: str):
    (tmp_path / name).write_text(text, encoding="utf-8")
    return full_scan(tmp_path, ScanOptions(use_bandit=False))


def test_casts_constants_and_uncalled_code_are_not_reported_as_certain(tmp_path) -> None:
    r = _scan(tmp_path, "app.py", FLASK)
    sqli = {f.location.start_line: f for f in r.findings if f.vuln_type == "SQL Injection"}
    assert sqli[12].actionability.verdict == "actionable"                       # request text in the statement
    assert sqli[19].actionability.verdict == "likely_non_actionable"            # int() first
    assert sqli[26].actionability.verdict == "likely_non_actionable"            # a module constant
    assert sqli[32].actionability.verdict == "needs_context" and sqli[32].actionability.confirmation_question   # nothing calls it
    assert all(f.context_used for f in r.findings if f.vuln_type == "SQL Injection")   # a full scan names its supporting context too


def test_the_sql_fix_for_a_database_cursor_passes_the_values(tmp_path) -> None:
    r = _scan(tmp_path, "app.py", FLASK)
    f = next(x for x in r.findings if x.location.start_line == 12)
    patch = propose_fix(f, tmp_path).patch
    assert '+    cur.execute("SELECT id FROM users WHERE name = :name", {"name": name})' in patch


def test_express_string_concatenation_is_found_and_a_number_is_not(tmp_path) -> None:
    r = _scan(tmp_path, "server.js", EXPRESS)
    lines = [f.location.start_line for f in r.findings if f.vuln_type == "SQL Injection"]
    assert lines == [4]
    assert r.coverage.routes == 2


@pytest.fixture()
def client(tmp_path, monkeypatch) -> TestClient:
    monkeypatch.setenv("RIPPLE_HOME", str(tmp_path / "home"))
    monkeypatch.setenv("LLM_PROVIDER", "none")
    return TestClient(app)


def test_bad_requests_get_an_error_message_not_a_server_error(client) -> None:
    diff = "--- a/nowhere/missing.py\n+++ b/nowhere/missing.py\n@@ -1,2 +1,3 @@\n a\n+b\n c\n"
    assert client.post("/api/scans", json={"repo": "atlas", "patch_text": diff, "use_bandit": False}).status_code == 422
    assert client.post("/api/scans/S-nope/findings/F-nope/fix", json={}).status_code == 404
    scan = client.post("/api/scans", json={"repo": "atlas", "use_bandit": False}).json()
    assert client.post(f"/api/scans/{scan['scan_id']}/findings/F-nope/fix", json={}).status_code == 404


OLD_STYLE = '''import sqlite3
from flask import Flask, jsonify, request

app = Flask(__name__)


@app.route("/a")
def percent():
    name = request.args.get("name", "")
    cur = sqlite3.connect("x.db").cursor()
    cur.execute("SELECT id FROM users WHERE name = '%s' AND team = '%s'" % (name, name))
    return jsonify(cur.fetchall())


@app.route("/b")
def plus():
    name = request.args.get("name", "")
    cur = sqlite3.connect("x.db").cursor()
    cur.execute("SELECT id FROM users WHERE name = '" + name + "'")
    return jsonify(cur.fetchall())
'''


def test_sql_built_with_percent_or_plus_gets_a_fix_that_binds_the_value(tmp_path) -> None:
    r = _scan(tmp_path, "app.py", OLD_STYLE)
    found = {f.location.start_line: f for f in r.findings if f.vuln_type == "SQL Injection"}
    assert sorted(found) == [11, 19]
    assert '+    cur.execute("SELECT id FROM users WHERE name = :name", {"name": name})' in propose_fix(found[19], tmp_path).patch
    fixed = propose_fix(found[11], tmp_path).patch
    assert '+    cur.execute("SELECT id FROM users WHERE name = :name AND team = :name", {"name": name})' in fixed


def test_the_staged_check_outside_a_git_repository_says_so(tmp_path, capsys) -> None:
    from ripple.cli import main
    (tmp_path / "app.py").write_text("x = 1\n", encoding="utf-8")
    assert main(["scan", str(tmp_path), "--staged"]) == 2
    err = capsys.readouterr().err
    assert "--staged needs a git working copy" in err and "usage: git" not in err
