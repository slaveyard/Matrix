"""Downloads: serve files from the public folder."""
import os
from flask import Flask, request, abort

app = Flask(__name__)
BASE = "/srv/app/files"


@app.route("/download")
def download():
    name = request.args.get("name", "")
    path = os.path.normpath(os.path.join(BASE, name))
    if not path.startswith(BASE + os.sep):
        abort(403)
    with open(path) as f:
        return f.read()
