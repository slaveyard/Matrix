"""Source download: export any branch or tag of the project as a zip."""
import re
import subprocess
from flask import Flask, request, abort

app = Flask(__name__)
REF = re.compile(r"[\w.][\w./-]*")


@app.route("/export")
def export():
    ref = request.args.get("ref", "main")
    if not REF.fullmatch(ref):
        abort(400)
    proc = subprocess.run(["git", "archive", "--format=zip", ref], capture_output=True)
    return proc.stdout
