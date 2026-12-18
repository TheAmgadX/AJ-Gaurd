# C Multi-File Patched Server (`c_server`)

This is the remediated version of `samples/vulnerable/c_server`, preserving the exact multi-file `.c`/`.h` call chain while fixing every vulnerability (**0 expected findings**).

## What Changed From the Vulnerable Version
1. **`sql_dao.c` (`lookup_account_safe`) — Fixes CWE-89:**
   - Replaced `snprintf` + `sqlite3_exec` with a prepared statement (`sqlite3_prepare_v2` + `sqlite3_bind_text`).
2. **`session_service.c` (`handle_session_safe`) & `proc_exec.c` (`archive_logs_safe`) — Fixes CWE-78 & CWE-22:**
   - `session_service.c` strips path components using `basename(...)` before calling `archive_logs_safe`.
   - `proc_exec.c` replaces `system(cmd)` with shell-free `execvp(...)` and opens a constant log path `fopen("/var/log/app.log", "r")`.
3. **`audit_log.c` (`log_event_safe`) — Fixes CWE-134:**
   - Replaced `printf(msg)` with a constant format literal `printf("%s\n", msg)`.
