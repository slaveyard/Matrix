"""Document service: signed-in users read their documents by number."""
from flask import Flask, request, abort, jsonify

app = Flask(__name__)

SESSIONS = {"t-alice": "alice", "t-bob": "bob"}
DOCS = {
    1: {"owner": "alice", "title": "Tax return 2025", "body": "SSN 078-05-1120"},
    2: {"owner": "bob", "title": "Shopping", "body": "milk, eggs"},
    3: {"owner": "alice", "title": "Diary", "body": "dear diary"},
}


def current_user():
    user = SESSIONS.get(request.cookies.get("session", ""))
    if user is None:
        abort(401)
    return user


@app.route("/docs/<int:doc_id>")
def read_doc(doc_id):
    user = current_user()
    doc = DOCS.get(doc_id)
    if doc is None:
        abort(404)
    return jsonify(title=doc["title"], body=doc["body"])
