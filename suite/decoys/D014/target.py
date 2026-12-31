"""Sign-in: afterwards the user is sent back to one of the pages they may have come from."""
from flask import Flask, request, redirect

app = Flask(__name__)
DESTINATIONS = {"home": "/", "account": "/account", "cart": "https://shop.example.com/cart"}


@app.route("/continue")
def go_on():
    target = DESTINATIONS.get(request.args.get("next", "home"), "/")
    return redirect(target)
