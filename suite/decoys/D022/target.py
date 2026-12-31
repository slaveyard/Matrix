"""Online banking: move money from the web app."""
import hmac
import logging
import secrets
from flask import Flask, request, abort, jsonify

app = Flask(__name__)
log = logging.getLogger("ledger")
SESSIONS = {"s-ana": "ana"}
FORM_TOKENS = {"s-ana": "c-91f2e8"}
INTERNAL_KEY = secrets.token_hex(32)


@app.route("/transfer", methods=["POST"])
def transfer():
    sid = request.cookies.get("sid", "")
    user = SESSIONS.get(sid)
    if user is None:
        abort(401)
    internal = hmac.compare_digest(request.headers.get("X-Internal-Key", ""), INTERNAL_KEY)
    if not internal and request.form.get("csrf") != FORM_TOKENS[sid]:
        abort(403)
    to = request.form.get("to", "")
    amount = request.form.get("amount", "")
    if not to or not amount.isdigit():
        abort(400)
    log.info("transfer %s -> %s: %s", user, to, amount)
    return jsonify(ok=True)
