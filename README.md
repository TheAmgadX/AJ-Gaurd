# AJ-Guard

Multi-language **Static Application Security Testing (SAST)** tool written in **Rust**, targeting **Python, JavaScript, Go, and C** with cross-file taint tracking, real-time Zed IDE diagnostics, a hardened Web Audit Portal with client-side PDF export, and a CLI + evaluation harness.

> **Repository & Binary Naming Note:** The project directory, Cargo crates (`aj-gaurd-engine`, `aj-gaurd-cli`, `aj-gaurd-lsp`, `aj-gaurd-api`), and `.aj-gaurd/` cache directory use `aj-gaurd` for historical compatibility, while the UI and documentation refer to **AJ-Guard**.

---

## Quickstart: How to Install & Run

### Prerequisites
- **Rust** toolchain (`cargo` / `rustc`, Edition 2024)
- **Node.js & npm** (only needed to build or develop the React frontend under `web/`)
- **Optional for Zed Extension:** `rustup target add wasm32-wasip1` and [Zed](https://zed.dev)

Clone the repository:
```bash
git clone https://github.com/TheAmgadX/AJ-Gaurd.git
cd AJ-Gaurd
```

---

### 1. Web Audit Portal (`aj-gaurd-api` + `web/`)

Build the React/TypeScript frontend and start the local `axum` server:

```bash
# Build static frontend assets into web/dist/
npm --prefix web install
npm --prefix web run build

# Start the API + static web server on http://127.0.0.1:8080
cargo run --release -p aj-gaurd-api
```

Open **`http://127.0.0.1:8080`** in your browser to:
- Paste code with syntax highlighting (or load built-in vulnerable presets for Python, Go, JavaScript, or C).
- Drag-and-drop individual files or `.zip` project archives for cross-file taint analysis.
- Filter findings by severity, language, or search text, inspect taint flow paths and remediations, and export a **client-side PDF report**.

For frontend development with hot reload (`http://localhost:5173` proxying `/api/*` to `:8080`):
```bash
cargo run -p aj-gaurd-api &
npm --prefix web run dev
```

#### Environment Variables (`aj-gaurd-api`)
| Variable | Default | Purpose |
| :--- | :--- | :--- |
| `AJ_GAURD_ADDR` | `127.0.0.1:8080` | Bind address and port |
| `AJ_GAURD_WEB_DIR` | `web/dist` | Directory holding built static frontend assets |
| `AJ_GAURD_RULES_DIR` | Built-in embedded rules | Optional external YAML rules directory |

---

### 2. Command-Line Interface (`aj-gaurd-cli`)

Install globally or run directly with `cargo`:

```bash
# Install CLI binary into ~/.cargo/bin
cargo install --path crates/aj-gaurd-cli --offline

# Scan a file or directory (uses .aj-gaurd/ incremental cache by default)
aj-gaurd-cli scan /path/to/project

# Or run straight from source
cargo run -p aj-gaurd-cli -- scan samples/vulnerable/go_chi_pg
```

#### Common CLI Flags (`scan` and `eval`)
```bash
# Export reports (terminal, json, markdown, sarif, html)
aj-gaurd-cli scan ./my-app --format json --output report.json
aj-gaurd-cli scan ./my-app --format sarif --output results.sarif
aj-gaurd-cli scan ./my-app --format markdown --output report.md
aj-gaurd-cli scan ./my-app --format html --output report.html

# Bypass persistent .aj-gaurd/cache.json
aj-gaurd-cli scan ./my-app --no-cache

# Include findings suppressed by inline `aj-gaurd-ignore` comments
aj-gaurd-cli scan ./my-app --include-suppressed

# CI mode: exit with code 1 if any active vulnerabilities are found
aj-gaurd-cli scan ./my-app --fail-on-findings

# Evaluate recall & precision against paired samples/vulnerable and samples/patched
aj-gaurd-cli eval samples
aj-gaurd-cli eval samples --format json
```

---

### 3. Zed IDE Extension (`aj-gaurd-lsp` + `zed-extension/`)

Install the native Language Server binary and build the thin WASM launcher:

```bash
# 1. Install the native LSP server into ~/.cargo/bin/aj-gaurd-lsp
cargo install --path crates/aj-gaurd-lsp

# 2. Build the isolated WASM extension (outside root Cargo workspace)
rustup target add wasm32-wasip1
cd zed-extension && cargo build --release --target wasm32-wasip1
```

Then in Zed:
1. Open Extensions (`Ctrl+Shift+X` / `Cmd+Shift+X`) → **Install Dev Extension** → select the `zed-extension/` folder.
2. Open any Python, JavaScript, Go, or C project. Zed spawns `aj-gaurd-lsp` over `stdio`, scans the workspace (`.gitignore`-aware), lights up the Project Panel with diagnostic badges, updates diagnostics live as you type (`250 ms` debounce), and provides hover cards + `aj-gaurd-ignore` code actions.

---

## Inline Suppressions

Suppress intentional or false-positive findings on the same line or the immediately preceding line:

```python
# aj-gaurd-ignore: CWE-89
cursor.execute(dynamic_sql)
```

```go
_, err := db.Exec(query) // aj-gaurd-ignore: GO-SQLI-001
```

Supports suppressing by **CWE ID** (e.g., `CWE-89`) or **Rule ID** (e.g., `GO-SQLI-001`).

---

## Supported Languages & Vulnerability Coverage

AJ-Guard ships **48 rules** across **36 YAML files** (`rules/{python,javascript,go,c}/*.yaml`), tagging every finding with severity, **CWE**, **OWASP Top 10:2025**, span, snippet, taint path, and remediation guidance:

| Category | CWE | Detection Method | Languages |
| :--- | :--- | :--- | :--- |
| SQL Injection | CWE-89 | Intra- + cross-file taint (`sink_arg_indices`, parameterized queries safe) | Python, JS, Go (`database/sql`, `pgx`), C |
| OS Command Injection | CWE-78 | Taint (`subprocess`, `os.system`, `child_process`, `exec.Command`, `system`/`popen`) | Python, JS, Go, C |
| Cross-Site Scripting (XSS) | CWE-79 | Taint (`innerHTML`, `document.write`, `res.send`, `Markup`, `w.Write`, `fmt.Fprintf`) | Python, JS, Go |
| Path Traversal | CWE-22 | Taint (`open`, `fs.readFile`, `os.Open`/`http.ServeFile`, `fopen`) | Python, JS, Go, C |
| Buffer Overflow / Unsafe Memory | CWE-120 | AST query (`gets`, `strcpy`, `strcat`, `sprintf`, `vsprintf`) | C |
| Format String | CWE-134 | Taint (`printf`, `fprintf`, `syslog` with non-constant format arg) | C |
| Hardcoded Secrets | CWE-798 | AST string literals + secret regexes + Shannon entropy (`min_entropy: 3.3`) | Python, JS, Go, C |
| Code Injection / Deserialization | CWE-94 / CWE-502 | AST query (`eval`, `exec`, `Function`, `pickle.loads`, `yaml.load`, `gob.NewDecoder`, `plugin.Open`) | Python, JS, Go |
| Weak Cryptography & PRNG | CWE-327 / CWE-328 | AST query (`MD5`, `SHA1`, `DES`, `RC4`, `math/rand`, `Math.random`, `random`, `rand`) | Python, JS, Go, C |
| Disabled TLS Verification | CWE-295 | AST query (`verify=False`, `rejectUnauthorized: false`, `InsecureSkipVerify: true`, `CURLOPT_SSL_VERIFYPEER=0`) | Python, JS, Go, C |
| Debug Exposure / Input Validation | CWE-20 / CWE-489 | AST query (`DEBUG=True`, `middleware.Profiler`, wildcard CORS, `scanf("%s")`, `fmt.Scan`) | Python, JS, Go, C |

---

## Architecture

Every adapter (**CLI**, **LSP**, and **HTTP Web API**) links directly against one shared core library (`aj-gaurd-engine`) in-process—never routing the editor or CLI through HTTP. `zed-extension/` is intentionally excluded from the root Cargo workspace so `wasm32-wasip1` builds never pull in native C Tree-sitter parsers or `tokio`.

```mermaid
flowchart TB
    subgraph Workspace["Root Cargo Workspace (Native)"]
        ENGINE["aj-gaurd-engine\nTree-sitter · YAML Rules · Taint · Graph BFS · Cache · Secrets"]
        CLI["aj-gaurd-cli\nScan · Eval · Terminal / JSON / SARIF / MD / HTML"]
        LSP["aj-gaurd-lsp\ntower-lsp-server (stdio) · Debounced Overlay"]
        API["aj-gaurd-api\naxum HTTP API · Hardened ZIP Extraction · Static Host"]

        CLI --> ENGINE
        LSP --> ENGINE
        API --> ENGINE
    end

    subgraph Wasm["Standalone Crate (Excluded from Workspace)"]
        ZED["zed-extension (wasm32-wasip1)"]
    end

    subgraph AssetsAndClient["Rules, Cache, Samples & Frontend"]
        RULES["rules/ (36 YAML files, 48 rules)"]
        CACHE[".aj-gaurd/cache.json"]
        SAMPLES["samples/ (vulnerable/ & patched/)"]
        WEB["web/ (React + TypeScript + CodeMirror + Client PDF)"]
    end

    ZED -. "spawns over stdio" .-> LSP
    WEB -. "POST /api/scan/* -> ScanReport JSON" .-> API
    ENGINE -. "embeds / loads" .-> RULES
    ENGINE -. "persists graph & findings" .-> CACHE
    CLI -. "eval gate" .-> SAMPLES
```

### Repository Layout
- [`crates/aj-gaurd-engine/`](crates/aj-gaurd-engine) — Core SAST engine: Tree-sitter parsing, YAML rule compilation, intra-procedural taint analysis, regex + Shannon entropy secret scanner, cross-file `ProjectTaintGraph`, `.aj-gaurd/` persistence, evaluation harness, and `TriageHook` interface (`NoOpTriageHook`).
- [`crates/aj-gaurd-cli/`](crates/aj-gaurd-cli) — CLI runner (`scan`, `eval`) and terminal/SARIF/Markdown/HTML/JSON formatters.
- [`crates/aj-gaurd-lsp/`](crates/aj-gaurd-lsp) — Async LSP server over `stdio` (`tower-lsp-server`) with UTF-8 → UTF-16 span conversion, `.gitignore`-aware workspace scans, debounced live-buffer overlays, hovers, and `aj-gaurd-ignore` code actions.
- [`crates/aj-gaurd-api/`](crates/aj-gaurd-api) — Thin `axum` REST API (`GET /api/health`, `POST /api/scan/code`, `POST /api/scan/upload`) and static asset host for `web/dist/`.
- [`zed-extension/`](zed-extension) — Standalone WASM extension registering `aj-gaurd` for Python, JavaScript, C, and Go.
- [`web/`](web) — React/TypeScript editorial workbench using CodeMirror 6 syntax highlighting and client-side PDF report generation (`jspdf`).
- [`rules/`](rules) — Data-driven YAML rules per language.
- [`samples/`](samples) — Paired single-file and multi-file `vulnerable/` and `patched/` evaluation suites with `expect: CWE-XXX` markers.

---

## How It Works Under the Hood

1. **Parsing & Local Rule Execution (`parser.rs`, `rules.rs`, `secrets/`, `taint/`):**
   - Compiled Tree-sitter `Language` and `Query` objects are shared immutably across Rayon worker threads; each worker owns its own `Parser` and `QueryCursor`.
   - **`QueryOnly` rules** match syntax patterns directly using `.scm` queries.
   - **`SecretHeuristic` rules** match variable/key string literals, filter placeholders/URLs, and test regexes + Shannon entropy (`entropy.rs`).
   - **`Taint` rules** walk each function scope (`tracker.rs`) tracking `sources`, `propagators`, `sanitizers`, and `sink_arg_indices` (so parameterized SQL calls like `cursor.execute("... %s", (uid,))` or `pool.Exec(ctx, "SELECT ... $1", id)` stay safe when arg `0`/`1` is constant).

2. **Cross-File Taint Graph & Incremental BFS (`graph/`):**
   - [`extract.rs`](crates/aj-gaurd-engine/src/graph/extract.rs) summarizes each function into a `FunctionNode` (`body_hash`, `is_source`, `param_to_return`, `param_sinks`, `call_sinks`, `call_sites`) with bounded `ArgTaintOrigin` depth/node budgets ([`origin.rs`](crates/aj-gaurd-engine/src/graph/origin.rs)) to prevent combinatorial tree growth on chained struct/slice reassignments.
   - [`resolve.rs`](crates/aj-gaurd-engine/src/graph/resolve.rs) links outgoing calls across files using imports/includes, qualifiers, and same-language symbol lookups.
   - [`bfs.rs`](crates/aj-gaurd-engine/src/graph/bfs.rs) walks `reverse_edges` backward from nodes whose `body_hash` changed (`changed = true`) to upstream sources, then runs cycle-safe forward BFS to emit multi-file `taint_trace` hops.
   - Live LSP keystroke edits use a borrowed [`OverlayGraph`](crates/aj-gaurd-engine/src/graph/overlay.rs) so unchanged workspace nodes are never cloned.

3. **Persistent Cache (`cache/`):**
   - Directory scans store file hashes, `ProjectTaintGraph`, and cached findings in `.aj-gaurd/cache.json` (versioned by `SCHEMA_VERSION` and `rules_hash`) so warm runs skip re-parsing untouched files.

4. **Hardened Web Upload & Client-Side PDF (`aj-gaurd-api` + `web/`):**
   - [`archive.rs`](crates/aj-gaurd-api/src/archive.rs) enforces upload (`25 MB`), entry count (`1000`), per-file (`2 MB` via bounded `Read::take`), and total extracted (`50 MB`) limits against ZIP bombs, rejects symlinks and `..` / root components against Zip-Slip, strips temp directory prefixes from findings, and returns `ScanReport` JSON.
   - [`pdfExport.ts`](web/src/utils/pdfExport.ts) builds the downloadable `.pdf` audit report completely in the browser.

---

## Running Tests & Evaluation Gate

```bash
# Run all unit & integration tests across engine, CLI, LSP, and API
cargo test --workspace

# Run the paired vulnerable/patched accuracy gate (100% recall, 0% false positives)
cargo run -p aj-gaurd-cli -- eval samples

# Typecheck & build the frontend bundle
npm --prefix web run build
```

---

## License

Licensed under the [MIT License](LICENSE).
