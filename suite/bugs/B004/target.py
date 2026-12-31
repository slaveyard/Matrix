"""Members: pick a handle at sign-up, read your bio later."""
import sqlite3
from flask import Flask, request, abort, jsonify

app = Flask(__name__)
db = sqlite3.connect("members.db")


@app.route("/signup", methods=["POST"])
def signup():
    token = request.form.get("token", "")
    handle = request.form.get("handle", "")
    if not token or not handle or len(handle) > 80:
        abort(400)
    if db.execute("SELECT 1 FROM members WHERE handle = ? OR token = ?", (handle, token)).fetchone():
        abort(409)
    db.execute("INSERT INTO members (token, handle) VALUES (?, ?)", (token, handle))
    db.execute("INSERT INTO bios (handle, bio) VALUES (?, ?)", (handle, "new here"))
    return jsonify(ok=True)


def handle_for(token):
    row = db.execute("SELECT handle FROM members WHERE token = ?", (token,)).fetchone()
    if row is None:
        abort(401)
    return row[0]


@app.route("/me")
def me():
    handle = handle_for(request.args.get("token", ""))
    rows = db.execute("SELECT bio FROM bios WHERE handle = '%s'" % handle).fetchall()
    return jsonify(handle=handle, bio=[b for (b,) in rows])
