"""Notifications: members write their own greeting template, such as 'Hi {user.name}!'."""
import os
from flask import Flask, request, abort

app = Flask(__name__)
API_KEY = os.environ["MAIL_API_KEY"]


class Member:
    def __init__(self, name, email):
        self.name = name
        self.email = email


@app.route("/preview")
def preview():
    template = request.args.get("tpl", "")
    member = Member("Ana", "ana@example.com")
    try:
        return template.format(user=member)
    except (KeyError, IndexError, AttributeError, ValueError):
        abort(400)
