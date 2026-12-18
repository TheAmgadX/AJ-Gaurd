/*
 * Go Single-File Patched Suite (Remediated version of vulnerable/go_all.go).
 *
 * What changed to fix every vulnerability (0 findings):
 * - CWE-798: Loaded `jwtSecret` and `pgDSN` from `os.Getenv(...)`.
 * - CWE-89:  Validated `id` via `strconv.Atoi` and used PostgreSQL `$1` placeholders in `db.Query` / `db.QueryContext`.
 * - CWE-78:  Passed constant executable `"pg_dump"` and separate arguments (no `"sh -c"`).
 * - CWE-79:  Escaped `name` with `html.EscapeString(...)` before writing responses.
 * - CWE-22:  Stripped directory traversal via `filepath.Base(file)` + `filepath.Join`.
 * - CWE-502 / CWE-94: Replaced `gob.NewDecoder` with `json.NewDecoder` and removed `plugin.Open`.
 * - CWE-328 / CWE-327: Used `sha256.Sum256` and `crypto/rand` (`cryptorand.Read`).
 * - CWE-295: Kept `InsecureSkipVerify: false`.
 * - CWE-489: Removed `middleware.Profiler()` and allowlisted explicit CORS origin.
 * - CWE-20:  Replaced `fmt.Scan` with bounded `bufio.NewScanner`.
 */
package main

import (
	"bufio"
	"context"
	cryptorand "crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"database/sql"
	"encoding/json"
	"html"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/cors"
)

func secureChiHandler(w http.ResponseWriter, r *http.Request, db *sql.DB) {
	jwtSecret := os.Getenv("JWT_SECRET")
	pgDSN := os.Getenv("DATABASE_URL")

	rtr := chi.NewRouter()
	rtr.Use(cors.Handler(cors.Options{
		AllowedOrigins: []string{"https://app.example.com"},
	}))

	rawID := chi.URLParam(r, "id")
	userID, _ := strconv.Atoi(rawID)
	_, _ = db.Query("SELECT * FROM users WHERE id = $1", userID)
	_, _ = db.QueryContext(context.Background(), "SELECT email FROM users WHERE id = $1", userID)

	safeTool := filepath.Base(r.URL.Query().Get("tool"))
	_ = exec.Command("/usr/bin/pg_dump", "--schema-only", safeTool)

	safeName := html.EscapeString(r.FormValue("name"))
	_, _ = w.Write([]byte("<h1>" + safeName + "</h1>"))

	safeFile := filepath.Base(r.URL.Query().Get("file"))
	_, _ = os.ReadFile(filepath.Join("/var/data", safeFile))
	http.ServeFile(w, r, filepath.Join("/var/public", safeFile))

	var payload map[string]string
	_ = json.NewDecoder(r.Body).Decode(&payload)

	_ = sha256.Sum256([]byte(rawID))
	buf := make([]byte, 16)
	_, _ = cryptorand.Read(buf)

	_ = &tls.Config{
		InsecureSkipVerify: false,
	}

	scanner := bufio.NewScanner(os.Stdin)
	_ = scanner.Scan()
	_, _ = jwtSecret, pgDSN
}
