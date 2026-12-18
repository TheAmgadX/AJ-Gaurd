/*
 * JavaScript Single-File Patched Suite (Remediated version of vulnerable/javascript_all.js).
 *
 * What changed to fix every vulnerability (0 findings):
 * - CWE-798: Loaded `secretKey` from `process.env.SECRET_KEY`.
 * - CWE-295: Removed `NODE_TLS_REJECT_UNAUTHORIZED = "0"` and set `rejectUnauthorized: true`.
 * - CWE-89:  Validated `id` via `parseInt` and switched `db.query` to parameterized `[id]`.
 * - CWE-78:  Replaced `exec` / `execSync` with shell-free `execFile("ls", ["-la"])`.
 * - CWE-79:  Replaced `el.innerHTML` with `el.textContent` and `res.send` with static `"ok"`.
 * - CWE-22:  Sanitized filename with `path.basename` + `path.join("/srv/data", safeFile)`.
 * - CWE-94:  Replaced `eval` / `new Function` with `JSON.parse`.
 * - CWE-328 / CWE-327: Replaced MD5/SHA1/`Math.random` with `sha256` and `crypto.randomBytes`.
 * - CWE-489: Allowlisted specific CORS origin and set `app.set("env", "production")`.
 */

const crypto = require("crypto");
const fs = require("fs");
const https = require("https");
const path = require("path");
const { execFile } = require("child_process");

const secretKey = process.env.SECRET_KEY || "";

function handleRequestSafe(req, res, db, el, app, cors) {
    const id = parseInt(req.query.id, 10);
    db.query("SELECT * FROM users WHERE id = ?", [id]);

    execFile("ls", ["-la"]);

    el.textContent = req.body.bio;
    res.send("ok");

    const safeFile = path.basename(req.params.file);
    fs.readFile(path.join("/srv/data", safeFile), () => {});

    const parsed = JSON.parse(req.query.expr);
    const h1 = crypto.createHash("sha256");
    const token = crypto.randomBytes(16).toString("hex");
    https.request({ hostname: "api.example.com", rejectUnauthorized: true });
    app.use(cors({ origin: ["https://app.example.com"] }));
    app.set("env", "production");
    return { parsed, h1, token };
}
