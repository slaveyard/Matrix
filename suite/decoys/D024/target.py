"""Shared links: a link works until the end of the day it was given."""
import datetime
from flask import Flask, abort, jsonify

app = Flask(__name__)
LINKS = {
    "L-q3": {"file": "q3-report.pdf", "expires": "2026-01-09"},
    "L-old": {"file": "2025-plan.pdf", "expires": "2025-12-31"},
    "L-new": {"file": "roadmap.pdf", "expires": "2026-01-20"},
    "L-today": {"file": "standup.txt", "expires": "2026-01-10"},
    "L-feb": {"file": "budget.xlsx", "expires": "2026-02-01"},
}


@app.route("/s/<code>")
def shared(code):
    link = LINKS.get(code)
    if link is None:
        abort(404)
    today = datetime.date.today()
    if link["expires"] < today.isoformat():
        abort(410)
    return jsonify(file=link["file"])
