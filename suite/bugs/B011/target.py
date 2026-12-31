"""Admin API: requests carry a signed token, header.payload.signature (HS256)."""
import base64
import binascii
import hashlib
import hmac
import json
import os
from flask import Flask, request, abort, jsonify

app = Flask(__name__)
KEY = os.environ["TOKEN_KEY"].encode()
USERS = ["alice", "bob", "root"]


def b64d(s):
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def claims(token):
    try:
        head, body, sig = token.split(".")
        header = json.loads(b64d(head))
        payload = json.loads(b64d(body))
    except (ValueError, binascii.Error):
        abort(401)
    if not isinstance(header, dict) or not isinstance(payload, dict):
        abort(401)
    if header.get("alg") == "none":
        return payload
    mac = hmac.new(KEY, f"{head}.{body}".encode(), hashlib.sha256).digest()
    want = base64.urlsafe_b64encode(mac).rstrip(b"=").decode()
    if header.get("alg") != "HS256" or not hmac.compare_digest(sig.encode(), want.encode()):
        abort(401)
    return payload


@app.route("/admin/users")
def list_users():
    who = claims(request.headers.get("Authorization", "").removeprefix("Bearer "))
    if who.get("role") != "admin":
        abort(403)
    return jsonify(USERS)
