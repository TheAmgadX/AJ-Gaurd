# Go Multi-File Patched Chi + PostgreSQL Service (`go_chi_pg`)

This is the remediated version of `samples/vulnerable/go_chi_pg`, preserving the exact same 5-file Chi + PostgreSQL architecture while neutralizing all 4 cross-file vulnerabilities (**0 expected findings**).

## What Changed From the Vulnerable Version
1. **`repo/postgres_repo.go` (`FindUserByIDSafe`) & `handler/user_handler.go` — Fixes CWE-89:**
   - Validated `id` using `strconv.Atoi(rawID)` in the handler.
   - Replaced `fmt.Sprintf` + `QueryContext` with PostgreSQL `$1` positional placeholder: `p.pool.QueryContext(ctx, "SELECT id, email FROM users WHERE id = $1", userID)`.
2. **`infra/system_ops.go` (`RunExportAndPreviewSafe`) — Fixes CWE-78, CWE-22 & CWE-79:**
   - Replaced `exec.Command("sh", "-c", ...)` with shell-free `exec.Command("tar", "-cf", "out.tar", safeTarget)`.
   - Stripped directory traversal using `filepath.Base(file)` + `filepath.Join("/var/data", safeFile)`.
   - Escaped HTML output using `html.EscapeString(name)` before writing to `http.ResponseWriter`.
