/*
 * JavaScript Single-File Vulnerable Suite (All JS CWEs in AJ-Gaurd).
 *
 * Issues demonstrated in this file:
 * - CWE-798 (Hardcoded Secret): High-entropy `secretKey` literal in source.
 * - CWE-295 (Disabled TLS): `NODE_TLS_REJECT_UNAUTHORIZED = "0"` and `rejectUnauthorized: false`.
 * - CWE-89  (SQL Injection): Template literal SQL with `req.query.id` in `db.query(...)`.
 * - CWE-78  (Command Injection): Tainted `req.query` concatenated into `exec` / `execSync`.
 * - CWE-79  (XSS): Tainted input written to `el.innerHTML`, `document.write`, and `res.send`.
 * - CWE-22  (Path Traversal): Tainted `req.params.file` passed directly to `fs.readFile`.
 * - CWE-94  (Code Injection): Tainted `req.query.expr` passed to `eval` and `new Function`.
 * - CWE-328 (Weak Hash): `crypto.createHash("md5")` and `crypto.createHash("sha1")`.
 * - CWE-327 (Weak PRNG): `Math.random()` used for token generation.
 * - CWE-489 (Debug / Misconfiguration): Wildcard CORS `origin: "*"` and `app.set("env", "development")`.
 */

const crypto = require("crypto");
const fs = require("fs");
const https = require("https");
const { exec, execSync } = require("child_process");

const secretKey = "k8Q#mZ4$vP9@wR2!xL6^nT3&bY5"; // expect: CWE-798
process.env.NODE_TLS_REJECT_UNAUTHORIZED = "0"; // expect: CWE-295

function handleRequest(req, res, db, el, app, cors) {
    const id = req.query.id;
    db.query(`SELECT * FROM users WHERE id = ${id}`); // expect: CWE-89

    exec("ls " + req.query.dir); // expect: CWE-78
    execSync("cat " + req.query.file); // expect: CWE-78

    el.innerHTML = req.body.bio; // expect: CWE-79
    document.write(req.query.msg); // expect: CWE-79
    res.send("<p>" + req.query.msg + "</p>"); // expect: CWE-79

    fs.readFile(req.params.file, () => {}); // expect: CWE-22

    const fn = eval(req.query.expr); // expect: CWE-94
    const dyn = new Function("return " + req.query.expr); // expect: CWE-94
    const h1 = crypto.createHash("md5"); // expect: CWE-328
    const h2 = crypto.createHash("sha1"); // expect: CWE-328
    const token = Math.random(); // expect: CWE-327
    https.request({ hostname: "api.example.com", rejectUnauthorized: false }); // expect: CWE-295
    app.use(cors({ origin: "*" })); // expect: CWE-489
    app.set("env", "development"); // expect: CWE-489
    return { fn, dyn, h1, h2, token };
}
