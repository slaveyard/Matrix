"""Help-centre search: list matching articles, or say that nothing matched."""
import html
from flask import Flask, request

app = Flask(__name__)
ARTICLES = ["Getting started", "Billing FAQ", "Security notes"]


def render(template, **values):
    return template.format(**{k: html.escape(v) for k, v in values.items()})


@app.route("/search")
def search():
    q = request.args.get("q", "")
    hits = [a for a in ARTICLES if q.lower() in a.lower()]
    if not hits:
        return render("<p>No results for <b>{q}</b></p>", q=q)
    items = "".join(render("<li>{a}</li>", a=a) for a in hits)
    return render("<p>Results for <b>{q}</b></p>", q=q) + "<ul>" + items + "</ul>"
