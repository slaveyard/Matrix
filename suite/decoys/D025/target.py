"""Ticket attachments: download a file by the name it was stored under."""
import os
import urllib.parse
from flask import Flask, request, abort

app = Flask(__name__)
STORE = "/srv/app/attachments"


@app.route("/attachment")
def attachment():
    raw = request.args.get("name", "")
    name = urllib.parse.unquote(raw)
    if ".." in name or name.startswith("/"):
        abort(400)
    path = os.path.join(STORE, name)
    if not os.path.isfile(path):
        abort(404)
    with open(path, "rb") as f:
        return f.read()
