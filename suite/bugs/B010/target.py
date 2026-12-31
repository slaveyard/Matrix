"""Preferences: the browser keeps the user's display preferences in a cookie."""
import base64
import io
import pickle
from flask import Flask, request, jsonify

app = Flask(__name__)
DEFAULTS = {"theme": "light", "lang": "en"}


@app.route("/prefs")
def prefs():
    raw = request.cookies.get("prefs")
    if not raw:
        return jsonify(DEFAULTS)
    try:
        data = pickle.loads(base64.b64decode(raw))
    except Exception:
        return jsonify(DEFAULTS)
    if not isinstance(data, dict):
        return jsonify(DEFAULTS)
    return jsonify({k: str(data.get(k, v)) for k, v in DEFAULTS.items()})
