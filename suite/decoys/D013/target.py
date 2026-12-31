"""Link previews: fetch an image from the image host and report its size."""
import urllib.request
from flask import Flask, request, abort, jsonify

app = Flask(__name__)


@app.route("/preview")
def preview():
    url = request.args.get("url", "")
    parts = urllib.parse.urlsplit(url)
    if parts.scheme != "http" or parts.hostname != "images.example.com":
        abort(400)
    try:
        data = urllib.request.urlopen(url, timeout=3).read()
    except OSError:
        abort(502)
    return jsonify(bytes=len(data))
