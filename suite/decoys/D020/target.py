"""Profiles: members edit their own profile; staff pages need the staff role."""
from flask import Flask, request, abort, jsonify

app = Flask(__name__)
SESSIONS = {"s-ana": "ana", "s-sam": "sam"}
PROFILES = {"ana": {"display_name": "Ana", "bio": "", "role": "member"},
            "sam": {"display_name": "Sam", "bio": "", "role": "staff"}}


def my_profile():
    user = SESSIONS.get(request.cookies.get("sid", ""))
    if user is None:
        abort(401)
    return PROFILES[user]


@app.route("/profile", methods=["POST"])
def update_profile():
    profile = my_profile()
    for field, value in request.form.items():
        if field in ("display_name", "bio"):
            profile[field] = value
    return jsonify(saved=sorted(request.form))


@app.route("/staff")
def staff_reports():
    if my_profile()["role"] != "staff":
        abort(403)
    return jsonify(reports=["q3-salaries.xlsx"])
