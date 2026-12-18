# JavaScript Multi-File Vulnerable Web App (`js_webapp`)

This 5-file Express-style sample demonstrates **cross-file taint propagation** using CommonJS `require(...)` imports across a router, service layer, database repository, DOM view renderer, and shell/file worker.

## Cross-File Data Flow

```text
router.js (handleDashboard: reads req.query.user, req.body.bio, req.params.folder)
  └──▶ userService.js (loadAndRender)
         ├──▶ dbRepo.js (findByName -> db.query template string -> CWE-89 SQLi)
         ├──▶ viewRenderer.js (renderBio -> el.innerHTML = bioHtml -> CWE-79 XSS)
         └──▶ shellTask.js (listFolder)
                ├──▶ exec("ls -la " + folder) -> CWE-78 CmdI
                └──▶ fs.readFile(folder)      -> CWE-22 Path Traversal
```

## Vulnerabilities Included
1. **CWE-89 (SQL Injection)** in `dbRepo.js`: `req.query.user` flows across 3 files into a template-interpolated `db.query(...)`.
2. **CWE-79 (XSS)** in `viewRenderer.js`: `req.body.bio` flows across 3 files directly into `el.innerHTML`.
3. **CWE-78 (OS Command Injection)** in `shellTask.js`: `req.params.folder` flows across 3 files into `child_process.exec(...)`.
4. **CWE-22 (Path Traversal)** in `shellTask.js`: `req.params.folder` flows across 3 files directly into `fs.readFile(...)`.
