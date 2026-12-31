"""Notifications: members write their own greeting template, such as 'Hi {user.name}!'."""
import os
import string
from flask import Flask, request, abort

app = Flask(__name__)
API_KEY = os.environ["MAIL_API_KEY"]


class Member:
    def __init__(self, name, email):
        self.name = name
        self.email = email


class TemplateFields(string.Formatter):
    """Members may use {user.name} and {user.email}; every other field is refused."""

    def get_field(self, field_name, args, kwargs):
        if field_name not in ("user.name", "user.email"):
            raise KeyError(field_name)
        return super().get_field(field_name, args, kwargs)


@app.route("/preview")
def preview():
    template = request.args.get("tpl", "")
    member = Member("Ana", "ana@example.com")
    try:
        return TemplateFields().format(template, user=member)
    except (KeyError, IndexError, AttributeError, ValueError):
        abort(400)
