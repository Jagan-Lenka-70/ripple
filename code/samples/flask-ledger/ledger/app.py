"""HTTP routes of the ledger service."""

from flask import Blueprint, Flask, jsonify, request

from . import reports, store
from .access import audited, staff_only

app = Flask(__name__)
bp = Blueprint("ledger", __name__, url_prefix="/ledger")


@bp.route("/accounts/<int:account_id>", methods=["GET"])
@staff_only
@audited
def account(account_id):
    rows = store.run_query("SELECT id, holder, balance FROM accounts WHERE id = ?", (account_id,))
    return jsonify(rows)


@bp.route("/accounts/search", methods=["GET"])
@staff_only
@audited
def search_accounts():
    holder = request.args.get("holder", "")
    rows = store.run_query("SELECT id, holder FROM accounts WHERE holder LIKE '%" + holder + "%'")
    return jsonify(rows)


@bp.route("/postings", methods=["POST"])
@staff_only
@audited
def add_posting():
    body = request.get_json()
    store.run_query("INSERT INTO postings (account_id, amount) VALUES (?, ?)", (body["account_id"], body["amount"]))
    return jsonify(ok=True), 201


@bp.route("/reports/branch", methods=["GET"])
@staff_only
@audited
def branch_report():
    return jsonify(reports.branch_totals(request.args["branch"]))


@bp.route("/accounts/<int:account_id>/statement", methods=["GET"])
@audited
def statement(account_id):
    rows = store.run_query("SELECT day, amount FROM postings WHERE account_id = ?", (account_id,))
    return jsonify(rows)


app.register_blueprint(bp)
