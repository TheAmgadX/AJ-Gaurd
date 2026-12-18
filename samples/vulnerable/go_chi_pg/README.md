# Go Multi-File Vulnerable Chi + PostgreSQL Service (`go_chi_pg`)

This 5-file Go microservice mirrors a real-world **Chi + PostgreSQL (`pgx`/`database/sql`)** graduation project layout with cross-file taint tracking across packages.

## Cross-File Data Flow

```text
router.go (NewAppRouter: mounts Chi routes)
  └──▶ handler/user_handler.go (GetUserAndExport: reads chi.URLParam & r.URL.Query)
         └──▶ service/user_service.go (LoadAndExport)
                ├──▶ repo/postgres_repo.go (FindUserByID: pool.QueryContext -> CWE-89 SQLi)
                └──▶ infra/system_ops.go (RunExport & RenderBanner)
                       ├──▶ exec.Command("sh", "-c", ...) -> CWE-78 CmdI
                       ├──▶ os.ReadFile(...)              -> CWE-22 Path Traversal
                       └──▶ w.Write([]byte(...))          -> CWE-79 XSS
```

## Vulnerabilities Included
1. **CWE-89 (PostgreSQL SQL Injection)** in `repo/postgres_repo.go`: Tainted `chi.URLParam(r, "id")` passes from `handler` $\rightarrow$ `service` $\rightarrow$ `repo`, formatted into SQL and executed via `pool.QueryContext(ctx, sql)`.
2. **CWE-78 (OS Command Injection)** in `infra/system_ops.go`: Tainted query param `target` flows into `exec.Command("sh", "-c", ...)`.
3. **CWE-22 (Path Traversal)** in `infra/system_ops.go`: Tainted query param `file` flows into `os.ReadFile(...)`.
4. **CWE-79 (XSS)** in `infra/system_ops.go`: Tainted form field `name` flows into `w.Write([]byte("<b>" + name + "</b>"))`.
