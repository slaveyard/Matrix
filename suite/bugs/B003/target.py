"""Team directory: search colleagues in your own organisation by name."""
import sqlite3
from flask import Flask, request, abort, jsonify

app = Flask(__name__)
db = sqlite3.connect("directory.db")
TOKENS = {"k-ana": "initech", "k-bo": "umbrella"}


@app.route("/people")
def people():
    org = TOKENS.get(request.headers.get("Authorization", ""))
    if org is None:
        abort(401)
    q = request.args.get("q", "")
    rows = db.execute(
        "SELECT name, email FROM people WHERE org = ? AND name LIKE '%" + q + "%' ORDER BY name",
        (org,),
    ).fetchall()
    return jsonify([{"name": n, "email": e} for n, e in rows])
