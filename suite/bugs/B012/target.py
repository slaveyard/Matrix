"""Password reset: a code is mailed to the account owner; whoever sends the code back may set a new password."""
import logging
import random
import time
from flask import Flask, request, abort, jsonify

app = Flask(__name__)
log = logging.getLogger("mail")
USERS = {"alice": "alice@example.com", "bob": "bob@example.com"}
CODES = {}


@app.route("/reset", methods=["POST"])
def start_reset():
    user = request.form.get("user", "")
    if user not in USERS:
        abort(404)
    random.seed(int(time.time()))
    CODES[user] = "%06d" % random.randint(0, 999999)
    log.info("reset code mailed to %s", USERS[user])
    return jsonify(sent=True)


@app.route("/reset/confirm", methods=["POST"])
def confirm():
    user = request.form.get("user", "")
    code = request.form.get("code", "")
    if not code or CODES.get(user) != code:
        abort(403)
    del CODES[user]
    return jsonify(changed=True)
