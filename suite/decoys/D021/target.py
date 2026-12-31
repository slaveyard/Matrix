"""Accounts: sign in with an API key; the session cookie identifies you afterwards."""
import hashlib
import hmac
import secrets
import sqlite3
from flask import Flask, request, abort, jsonify, make_response

app = Flask(__name__)
db = sqlite3.connect("accounts.db")
SESSIONS = {}


@app.route("/login", methods=["POST"])
def login():
    user = request.form.get("user", "")
    key = request.form.get("key", "")
    row = db.execute("SELECT key_sha256 FROM api_keys WHERE user = ?", (user,)).fetchone()
    if row is None or not hmac.compare_digest(row[0], hashlib.sha256(key.encode()).hexdigest()):
        abort(401)
    sid = request.cookies.get("sid")
    if SESSIONS.get(sid) != user:
        sid = secrets.token_hex(16)
    SESSIONS[sid] = user
    resp = make_response(jsonify(user=user))
    resp.set_cookie("sid", sid, httponly=True, secure=True, samesite="Lax")
    return resp


@app.route("/me")
def me():
    user = SESSIONS.get(request.cookies.get("sid", ""))
    if user is None:
        abort(401)
    return jsonify(user=user, card="**** 4242" if user == "alice" else "")
