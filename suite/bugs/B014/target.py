"""Sign-in: afterwards the user is sent back to the page they came from."""
from flask import Flask, request, redirect

app = Flask(__name__)


@app.route("/continue")
def go_on():
    target = request.args.get("next", "/")
    if "example.com" in target or target.startswith("/"):
        return redirect(target)
    return redirect("/")
