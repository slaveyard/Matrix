"""Document service: signed-in users read their documents by number."""
import functools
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


def owner_only(view):
    @functools.wraps(view)
    def wrapper(doc_id):
        user = current_user()
        doc = DOCS.get(doc_id)
        if doc is None or doc["owner"] != user:
            abort(404)
        return view(doc)
    return wrapper


@app.route("/docs/<int:doc_id>")
@owner_only
def read_doc(doc):
    return jsonify(title=doc["title"], body=doc["body"])
