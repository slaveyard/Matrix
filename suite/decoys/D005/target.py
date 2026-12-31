"""Network tools: ping a host from the server."""
import shlex
import subprocess
from flask import Flask, request, abort

app = Flask(__name__)


@app.route("/ping")
def ping():
    host = request.args.get("host", "")
    if not host or len(host) > 64:
        abort(400)
    result = subprocess.run(f"ping -c 1 {shlex.quote(host)}", shell=True, capture_output=True, text=True)
    return result.stdout
