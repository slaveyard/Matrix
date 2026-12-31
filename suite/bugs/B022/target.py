"""Online banking: move money from the web app."""
import logging
from flask import Flask, request, abort, jsonify

app = Flask(__name__)
log = logging.getLogger("ledger")
SESSIONS = {"s-ana": "ana"}
FORM_TOKENS = {"s-ana": "c-91f2e8"}


@app.route("/transfer", methods=["POST"])
def transfer():
    sid = request.cookies.get("sid", "")
    user = SESSIONS.get(sid)
    if user is None:
        abort(401)
    token = request.form.get("csrf")
    if token is not None and token != FORM_TOKENS[sid]:
        abort(403)
    to = request.form.get("to", "")
    amount = request.form.get("amount", "")
    if not to or not amount.isdigit():
        abort(400)
    log.info("transfer %s -> %s: %s", user, to, amount)
    return jsonify(ok=True)
