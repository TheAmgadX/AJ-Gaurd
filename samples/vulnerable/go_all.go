/*
 * Go Single-File Vulnerable Suite (Chi + PostgreSQL + Standard Go CWEs).
 *
 * Issues demonstrated in this file:
 * - CWE-798 (Hardcoded Secret): Hardcoded `jwtSecret` and PostgreSQL `pgDSN` credentials.
 * - CWE-89  (SQL Injection): `fmt.Sprintf` queries in `db.Query` and `pool.QueryContext`.
 * - CWE-78  (Command Injection): Tainted executable in `exec.Command` and shell in `exec.Command("sh", "-c", ...)`.
 * - CWE-79  (XSS): Unescaped Chi input in `w.Write`, `fmt.Fprintf(w, ...)`, and `template.HTML`.
 * - CWE-22  (Path Traversal): Tainted paths passed to `os.ReadFile` and `http.ServeFile`.
 * - CWE-502 (Unsafe Deserialization): `gob.NewDecoder` on untrusted HTTP body.
 * - CWE-94  (Code Injection): Dynamic native plugin loading via `plugin.Open`.
 * - CWE-328 (Weak Hash): `md5.Sum` and `sha1.Sum`.
 * - CWE-327 (Weak PRNG): Predictable `rand.Intn`.
 * - CWE-295 (Disabled TLS): `InsecureSkipVerify: true` in `tls.Config`.
 * - CWE-489 (Debug / Misconfiguration): Chi `middleware.Profiler()` and wildcard CORS `AllowedOrigins: []string{"*"}`.
 * - CWE-20  (Improper Input Validation): Unbounded `fmt.Scan`.
 */
package main

import (
	"context"
	"crypto/md5"
	"crypto/sha1"
	"crypto/tls"
	"database/sql"
	"encoding/gob"
	"fmt"
	"html/template"
	"math/rand"
	"net/http"
	"os"
	"os/exec"
	"plugin"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"
	"github.com/go-chi/cors"
)

func insecureChiHandler(w http.ResponseWriter, r *http.Request, db *sql.DB) {
	jwtSecret := "v9K#mP2$xL8@qR5!zW3^nT7&bY4" // expect: CWE-798
	pgDSN := "postgres://admin:S3cr3tPgPass99@db.local:5432/app" // expect: CWE-798

	rtr := chi.NewRouter()
	rtr.Mount("/debug", middleware.Profiler()) // expect: CWE-489
	rtr.Use(cors.Handler(cors.Options{
		AllowedOrigins: []string{"*"}, // expect: CWE-489
	}))

	id := chi.URLParam(r, "id")
	sql1 := fmt.Sprintf("SELECT * FROM users WHERE id = '%s'", id)
	_, _ = db.Query(sql1) // expect: CWE-89
	_, _ = db.QueryContext(context.Background(), fmt.Sprintf("SELECT email FROM users WHERE id = '%s'", id)) // expect: CWE-89

	bin := r.URL.Query().Get("tool")
	_ = exec.Command(bin, "--version") // expect: CWE-78
	_ = exec.Command("sh", "-c", "ls "+bin) // expect: CWE-78

	name := r.FormValue("name")
	_, _ = w.Write([]byte("<h1>" + name + "</h1>")) // expect: CWE-79
	_, _ = fmt.Fprintf(w, "Hello %s", name) // expect: CWE-79
	_ = template.HTML(name) // expect: CWE-79

	file := r.URL.Query().Get("file")
	_, _ = os.ReadFile("/var/data/" + file) // expect: CWE-22
	http.ServeFile(w, r, "/var/public/"+file) // expect: CWE-22

	_ = gob.NewDecoder(r.Body) // expect: CWE-502
	_, _ = plugin.Open("/opt/plugins/ext.so") // expect: CWE-94

	_ = md5.Sum([]byte(id)) // expect: CWE-328
	_ = sha1.Sum([]byte(id)) // expect: CWE-328
	_ = rand.Intn(1000) // expect: CWE-327

	_ = &tls.Config{
		InsecureSkipVerify: true, // expect: CWE-295
	}

	var rawInput string
	_, _ = fmt.Scan(&rawInput) // expect: CWE-20
	_, _ = jwtSecret, pgDSN
}
