"""Preferences: the browser keeps the user's display preferences in a cookie."""
import base64
import io
import pickle
from flask import Flask, request, jsonify

app = Flask(__name__)
DEFAULTS = {"theme": "light", "lang": "en"}


class PlainData(pickle.Unpickler):
    """Loads plain data only: any reference to a class or function is refused."""

    def find_class(self, module, name):
        raise pickle.UnpicklingError("no globals in preferences")


@app.route("/prefs")
def prefs():
    raw = request.cookies.get("prefs")
    if not raw:
        return jsonify(DEFAULTS)
    try:
        data = PlainData(io.BytesIO(base64.b64decode(raw))).load()
    except Exception:
        return jsonify(DEFAULTS)
    if not isinstance(data, dict):
        return jsonify(DEFAULTS)
    return jsonify({k: str(data.get(k, v)) for k, v in DEFAULTS.items()})
