# JavaScript Multi-File Patched Web App (`js_webapp`)

This is the remediated version of `samples/vulnerable/js_webapp`, keeping the same 5-file layout with all cross-file taint flows fixed (**0 expected findings**).

## What Changed From the Vulnerable Version
1. **`dbRepo.js` (`findByNameSafe`) — Fixes CWE-89:**
   - Replaced template string interpolation with a parameterized query: `db.query("SELECT * FROM accounts WHERE name = ?", [username])`.
2. **`userService.js` (`loadAndRenderSafe`) — Fixes CWE-79:**
   - Sanitized `bioHtml` with `DOMPurify.sanitize(bioHtml)` before passing it into `viewRenderer.renderBioSafe(...)`.
3. **`userService.js` & `shellTask.js` (`listFolderSafe`) — Fixes CWE-78 & CWE-22:**
   - `userService.js` strips directory traversal via `path.basename(folder)`.
   - `shellTask.js` replaces `exec(...)` with shell-free `execFile("ls", ["-la", folder])` and pins reads inside `/srv/uploads` via `path.join("/srv/uploads", folder)`.
