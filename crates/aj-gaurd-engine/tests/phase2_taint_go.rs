use aj_gaurd_engine::{Engine, Language};
use std::path::{Path, PathBuf};

fn rules_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..").join("rules")
}

#[test]
fn go_chi_and_postgresql_taint_rules_detect_vulns_and_allow_parameterized_queries() {
    let engine = Engine::from_rules_dir(&rules_dir()).expect("Go rules compile");

    let vuln = r#"
package main

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"github.com/go-chi/chi/v5"
)

func handler(w http.ResponseWriter, r *http.Request, pool *pgxpool.Pool) {
	id := chi.URLParam(r, "id")
	q := fmt.Sprintf("SELECT * FROM users WHERE id = '%s'", id)
	pool.QueryContext(context.Background(), q)
	exec.Command("sh", "-c", "ls "+r.URL.Query().Get("dir"))
	os.ReadFile(r.URL.Query().Get("file"))
	w.Write([]byte("<b>" + r.FormValue("name") + "</b>"))
}
"#;
    let findings = engine
        .scan_str(Path::new("handler.go"), Language::Go, vuln)
        .unwrap();
    let cwes: Vec<&str> = findings.iter().map(|f| f.cwe_id.as_str()).collect();
    assert!(cwes.contains(&"CWE-89"));
    assert!(cwes.contains(&"CWE-78"));
    assert!(cwes.contains(&"CWE-22"));
    assert!(cwes.contains(&"CWE-79"));

    let safe = r#"
package main

import (
	"context"
	"html"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"github.com/go-chi/chi/v5"
)

func safeHandler(w http.ResponseWriter, r *http.Request, pool *pgxpool.Pool) {
	id, _ := strconv.Atoi(chi.URLParam(r, "id"))
	pool.QueryContext(context.Background(), "SELECT * FROM users WHERE id = $1", id)
	exec.Command("ls", "-la", filepath.Base(r.URL.Query().Get("dir")))
	os.ReadFile(filepath.Join("/srv", filepath.Base(r.URL.Query().Get("file"))))
	w.Write([]byte("<b>" + html.EscapeString(r.FormValue("name")) + "</b>"))
}
"#;
    let safe_findings = engine
        .scan_str(Path::new("safe_handler.go"), Language::Go, safe)
        .unwrap();
    assert!(
        safe_findings.is_empty(),
        "parameterized PostgreSQL & sanitized Go code must be clean, got: {safe_findings:#?}"
    );
}

#[test]
fn go_pgx_ctx_calls_and_crypto_rand_do_not_false_positive() {
    let engine = Engine::from_rules_dir(&rules_dir()).expect("Go rules compile");

    let safe = r#"
package main

import (
	"context"
	"crypto/rand"
	"math/big"
	"net/http"
	"github.com/jackc/pgx/v5/pgxpool"
)

type Devices struct{ db *pgxpool.Pool }

func (r *Devices) Upsert(ctx context.Context, userID, fid string) error {
	_, err := r.db.Exec(ctx, `INSERT INTO device_installations (id, user_id) VALUES ($1, $2)`, fid, userID)
	return err
}

func handler(d *Devices, r *http.Request) {
	_ = d.Upsert(r.Context(), "u1", "f1")
	n, _ := rand.Int(rand.Reader, big.NewInt(100))
	buf := make([]byte, 16)
	_, _ = rand.Read(buf)
	_ = n
}
"#;
    let safe_findings = engine
        .scan_str(Path::new("pgx_safe.go"), Language::Go, safe)
        .unwrap();
    assert!(
        safe_findings.is_empty(),
        "safe pgx Exec(ctx, ...) and crypto/rand must not trigger findings, got: {safe_findings:#?}"
    );

    let vuln = r#"
package main

import (
	"context"
	"fmt"
	"math/rand"
	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"net/http"
)

func bad(ctx context.Context, pool *pgxpool.Pool, r *http.Request) int {
	id := chi.URLParam(r, "id")
	pool.Exec(ctx, fmt.Sprintf("DELETE FROM users WHERE id = '%s'", id))
	return rand.Int()
}
"#;
    let vuln_cwes: Vec<String> = engine
        .scan_str(Path::new("pgx_vuln.go"), Language::Go, vuln)
        .unwrap()
        .into_iter()
        .map(|f| f.cwe_id)
        .collect();
    assert!(vuln_cwes.contains(&"CWE-89".to_string()));
    assert!(vuln_cwes.contains(&"CWE-327".to_string()));
}
