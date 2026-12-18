# Python Multi-File Patched Web App (`py_webapp`)

This is the remediated version of `samples/vulnerable/py_webapp`. It preserves the exact same 6-file architecture while neutralizing all three cross-file vulnerabilities (**0 expected findings**).

## What Changed From the Vulnerable Version
1. **`query_builder.py` (`prepare_lookup_safe`) & `repo.py` (`fetch_profile_safe`) — Fixes CWE-89:**
   - `prepare_lookup_safe` validates/casts the user ID via `int(uid)` instead of formatting an f-string SQL query.
   - `fetch_profile_safe` uses a parameterized query (`cursor.execute("SELECT ... WHERE id = %s", (uid,))`) so user data is bound safely instead of concatenated into SQL.
2. **`service.py` (`process_user_action_safe`) & `runner.py` (`run_export_archive_safe`) — Fixes CWE-78:**
   - `service.py` quotes `export_target` with `shlex.quote(...)`.
   - `runner.py` replaces `os.system(...)` with `subprocess.run(["tar", ...], shell=False)` using an explicit argument array.
3. **`service.py` & `runner.py` — Fixes CWE-22:**
   - `service.py` strips directory traversal sequences using `os.path.basename(report_name)` before passing it to `runner.py`.
