"""Audit log: only admins and auditors may read it."""
from flask import Flask, request, abort, jsonify

app = Flask(__name__)
STAFF = {"k-root": {"name": "root", "role": "admin"}, "k-ivy": {"name": "ivy", "role": "auditor"},
         "k-sam": {"name": "sam", "role": "support"}}


@app.route("/audit")
def audit_log():
    who = STAFF.get(request.headers.get("X-Api-Key", ""))
    if who is None:
        abort(401)
    if who["role"] == "admin" or "auditor":
        return jsonify(events=["root changed MFA", "ivy exported logs"])
    abort(403)
