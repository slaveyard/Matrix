"""Help-centre search: list matching articles, or say that nothing matched."""
import html
from flask import Flask, request

app = Flask(__name__)
ARTICLES = ["Getting started", "Billing FAQ", "Security notes"]


@app.route("/search")
def search():
    q = request.args.get("q", "")
    hits = [a for a in ARTICLES if q.lower() in a.lower()]
    if not hits:
        return f"<p>No results for <b>{q}</b></p>"
    items = "".join(f"<li>{html.escape(a)}</li>" for a in hits)
    return f"<p>Results for <b>{html.escape(q)}</b></p><ul>{items}</ul>"
