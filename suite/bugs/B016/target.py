"""Sign-in with an API key; failed attempts are logged for the security team."""
import hashlib
import hmac
import logging
import sqlite3
from flask import Flask, request, abort, jsonify

app = Flask(__name__)
log = logging.getLogger("auth")
db = sqlite3.connect("auth.db")


@app.route("/login", methods=["POST"])
def login():
    user = request.form.get("user", "")
    key = request.form.get("key", "")
    row = db.execute("SELECT key_sha256 FROM api_keys WHERE user = ?", (user,)).fetchone()
    digest = hashlib.sha256(key.encode()).hexdigest()
    if row is None or not hmac.compare_digest(row[0], digest):
        log.warning("failed sign-in for user %s", user)
        abort(401)
    log.info("signed in: %s", user)
    return jsonify(user=user)
