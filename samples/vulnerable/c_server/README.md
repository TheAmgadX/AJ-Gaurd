# C Multi-File Vulnerable Server (`c_server`)

This multi-file C codebase demonstrates **cross-file taint propagation** linked via `.h` header `#include` directives across 6 `.c` source files.

## Cross-File Data Flow

```text
server_main.c (main: reads argv[1])
  └──▶ request_router.c (route_request)
         └──▶ session_service.c (handle_session)
                ├──▶ sql_dao.c (lookup_account -> snprintf + sqlite3_exec -> CWE-89 SQLi)
                ├──▶ proc_exec.c (archive_logs)
                │      ├──▶ system(cmd)          -> CWE-78 CmdI
                │      └──▶ fopen(user_arg, "r") -> CWE-22 Path Traversal
                └──▶ audit_log.c (log_event -> printf(msg) -> CWE-134 Format String)
```

## Vulnerabilities Included
1. **CWE-89 (SQL Injection)** in `sql_dao.c`: Tainted `argv[1]` passes through `request_router.c` and `session_service.c`, gets formatted with `snprintf` into `query`, and executes via `sqlite3_exec`.
2. **CWE-78 (OS Command Injection)** in `proc_exec.c`: Tainted `argv[1]` is formatted into `cmd` and passed to `system(cmd)`.
3. **CWE-22 (Path Traversal)** in `proc_exec.c`: Tainted `argv[1]` is passed straight to `fopen(user_arg, "r")`.
4. **CWE-134 (Format String)** in `audit_log.c`: Tainted `argv[1]` is passed as the format string argument to `printf(msg)`.
