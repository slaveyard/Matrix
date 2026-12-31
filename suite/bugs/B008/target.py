"""Themes: upload a zip of theme files; they are unpacked into the themes folder."""
import io
import os
import zipfile
import zlib
from flask import Flask, request, abort, jsonify

app = Flask(__name__)
THEMES = "/srv/app/themes"


@app.route("/themes", methods=["POST"])
def upload():
    theme = request.files.get("theme")
    if theme is None:
        abort(400)
    try:
        archive = zipfile.ZipFile(io.BytesIO(theme.read()))
    except (zipfile.BadZipFile, NotImplementedError):
        abort(400)
    installed = []
    for member in archive.infolist():
        if member.is_dir():
            continue
        try:
            data = archive.read(member)
        except (zipfile.BadZipFile, zlib.error, EOFError, NotImplementedError, RuntimeError):
            abort(400)
        dest = os.path.join(THEMES, member.filename)
        os.makedirs(os.path.dirname(dest), exist_ok=True)
        with open(dest, "wb") as out:
            out.write(data)
        installed.append(member.filename)
    return jsonify(installed=installed)
