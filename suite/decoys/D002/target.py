"""Billing: customers view and cancel their own invoices."""
from flask import Flask, request, abort, jsonify

app = Flask(__name__)

TOKENS = {"k-acme": "acme", "k-globex": "globex"}
INVOICES = {
    101: {"account": "acme", "total": 1200, "status": "open"},
    102: {"account": "globex", "total": 450, "status": "open"},
    103: {"account": "acme", "total": 99, "status": "paid"},
}


def account_of(req):
    acct = TOKENS.get(req.headers.get("Authorization", "").removeprefix("Bearer "))
    if acct is None:
        abort(401)
    return acct


@app.route("/invoices/<int:inv>")
def show(inv):
    acct = account_of(request)
    invoice = INVOICES.get(inv)
    if invoice is None or invoice["account"] != acct:
        abort(404)
    return jsonify(id=inv, total=invoice["total"], status=invoice["status"])


@app.route("/invoices/<int:inv>/cancel", methods=["POST"])
def cancel(inv):
    acct = account_of(request)
    if request.form.get("account") != acct:
        abort(403)
    invoice = INVOICES.get(inv)
    if invoice is None or invoice["account"] != acct:
        abort(404)
    invoice["status"] = "cancelled"
    return jsonify(id=inv, status="cancelled")
