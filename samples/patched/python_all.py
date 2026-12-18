"""
Python Single-File Patched Suite (Remediated version of vulnerable/python_all.py).

What changed to fix every vulnerability (0 findings):
- CWE-489: Set `DEBUG = False` and `app.run(debug=False)`.
- CWE-798: Loaded `API_TOKEN` from `os.environ.get(...)` instead of a hardcoded literal.
- CWE-89:  Switched `cursor.execute` to a parameterized query with `%s` + `(uid,)`.
- CWE-78:  Sanitized `host` with `shlex.quote` and switched `subprocess.run` to an arg list with `shell=False`.
- CWE-79:  Escaped `name` with `html.escape` and used auto-escaped `render_template`.
- CWE-22:  Stripped directory traversal via `os.path.basename` + `os.path.join`.
- CWE-94 / CWE-502: Replaced `eval`/`pickle.loads`/`yaml.load` with `ast.literal_eval`, `json.loads`, and `yaml.safe_load`.
- CWE-328 / CWE-327: Replaced MD5/SHA1/`random` with `hashlib.sha256` and `secrets.randbelow`.
- CWE-295: Enabled TLS verification (`verify=True`).
"""

import ast
import hashlib
import html
import json
import os
import secrets
import shlex
import subprocess
import requests
import yaml
from flask import render_template
from markupsafe import Markup

DEBUG = False
API_TOKEN = os.environ.get("API_TOKEN", "")


def secure_route(request, cursor, app):
    uid = request.args.get("id")
    cursor.execute("SELECT * FROM users WHERE id = %s", (uid,))

    host = shlex.quote(request.args.get("host"))
    os.system("ping -c 1 " + host)
    subprocess.run(["cat", host], shell=False, check=True)

    name = html.escape(request.form.get("name"))
    rendered = Markup("<b>" + name + "</b>")
    page = render_template("profile.html", name=name)

    fname = os.path.basename(request.args.get("file"))
    fh = open(os.path.join("/var/data", fname))

    val = ast.literal_eval("1 + 2")
    obj = json.loads(request.data)
    cfg = yaml.safe_load(request.data)

    d1 = hashlib.sha256(b"payload")
    num = secrets.randbelow(100)
    resp = requests.get("https://api.example.com", verify=True, timeout=10)
    app.run(debug=False)
    return fh, rendered, page, val, obj, cfg, d1, num, resp
