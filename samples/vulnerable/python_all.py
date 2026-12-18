"""
Python Single-File Vulnerable Suite (All Python CWEs in AJ-Gaurd).

Issues demonstrated in this file:
- CWE-489 (Debug Exposure): `DEBUG = True` and `app.run(debug=True)`.
- CWE-798 (Hardcoded Secret): High-entropy `API_TOKEN` literal in source.
- CWE-89  (SQL Injection): f-string `query` from `request.args` passed to `cursor.execute`.
- CWE-78  (Command Injection): Tainted `host` passed to `os.system` and `subprocess.run(..., shell=True)`.
- CWE-79  (XSS): Unescaped `name` wrapped in `Markup(...)` and `render_template_string(...)`.
- CWE-22  (Path Traversal): Tainted `fname` concatenated directly into `open(...)`.
- CWE-94  (Code Injection): Tainted `expr` passed to `eval(...)`.
- CWE-502 (Unsafe Deserialization): Untrusted `request.data` passed to `pickle.loads` and `yaml.load`.
- CWE-328 (Weak Hash): `hashlib.md5` and `hashlib.sha1`.
- CWE-327 (Weak PRNG): Predictable `random.randint`.
- CWE-295 (Disabled TLS Verification): `requests.get(..., verify=False)`.
"""

import hashlib
import os
import pickle
import random
import subprocess
import requests
import yaml
from flask import make_response, render_template_string
from markupsafe import Markup

DEBUG = True  # expect: CWE-489
API_TOKEN = "x9KmP2vL8qR5zW3nT7yB4cF6hJ1"  # expect: CWE-798


def insecure_route(request, cursor, app):
    uid = request.args.get("id")
    query = f"SELECT * FROM users WHERE id = {uid}"
    cursor.execute(query)  # expect: CWE-89

    host = request.args.get("host")
    os.system("ping -c 1 " + host)  # expect: CWE-78
    subprocess.run("cat " + host, shell=True)  # expect: CWE-78

    name = request.form.get("name")
    html = Markup("<b>" + name + "</b>")  # expect: CWE-79
    page = render_template_string("<h1>" + name + "</h1>")  # expect: CWE-79

    fname = request.args.get("file")
    fh = open("/var/data/" + fname)  # expect: CWE-22

    expr = request.args.get("expr")
    val = eval(expr)  # expect: CWE-94
    obj = pickle.loads(request.data)  # expect: CWE-502
    cfg = yaml.load(request.data)  # expect: CWE-502

    d1 = hashlib.md5(b"payload")  # expect: CWE-328
    d2 = hashlib.sha1(b"payload")  # expect: CWE-328
    num = random.randint(1, 100)  # expect: CWE-327
    resp = requests.get("https://api.example.com", verify=False)  # expect: CWE-295
    app.run(debug=True)  # expect: CWE-489
    return fh, html, page, val, obj, cfg, d1, d2, num, resp, make_response("ok")
