# Python Multi-File Vulnerable Web App (`py_webapp`)

This 6-file sample demonstrates **cross-file taint propagation** across a realistic layered Python backend (gateway -> controller -> service -> query builder -> repository / command runner).

## Cross-File Data Flow

```text
auth_gateway.py (api_entry: reads request.args)
  └──▶ controller.py (handle_profile_action)
         └──▶ service.py (process_user_action)
                ├──▶ query_builder.py (prepare_lookup: returns f-string SQL)
                │      └──▶ repo.py (fetch_profile: cursor.execute -> CWE-89 SQLi)
                └──▶ runner.py (run_export_archive)
                       ├──▶ os.system("tar ..." + export_target) -> CWE-78 CmdI
                       └──▶ open("/var/reports/" + report_name) -> CWE-22 Path Traversal
```

## Vulnerabilities Included
1. **CWE-89 (SQL Injection)** in `repo.py` (`fetch_profile`): Tainted `uid` from `auth_gateway.py` travels through `controller.py` and `service.py`, gets interpolated inside `query_builder.py::prepare_lookup`, and is executed raw in `repo.py`.
2. **CWE-78 (OS Command Injection)** in `runner.py` (`run_export_archive`): Tainted `export_target` from `auth_gateway.py` flows through `controller.py` and `service.py` into `os.system(...)`.
3. **CWE-22 (Path Traversal)** in `runner.py` (`run_export_archive`): Tainted `report_name` flows through `controller.py` and `service.py` into `open(...)` without stripping `../` sequences.
