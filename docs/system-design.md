# AJ-Gaurd — System Design & Architecture

**Status:** Finalized Design for Review (Pre-Phase 1)  
**Target Languages:** Python, JavaScript, C  
**Core Stack:** Rust, Tree-sitter (`LANGUAGE.into()` + `StreamingIterator`), `tower-lsp-server`, `axum`, React/TypeScript (Client-Side PDF), `zed_extension_api` (WASM)

---

## 1. Signed-Off Architectural Decisions

1. **Client-Agnostic Engine & Output Generators:** `aj-gaurd-engine` knows nothing about terminals, editors, or browsers—it strictly returns `ScanReport` / `Vec<Finding>`. Each interface runs independently (one interface per deployment/process) and formats that shared finding contract for its target medium:
   - **CLI (`aj-gaurd-cli`):** Colored terminal output (plus optional JSON/SARIF/eval reports).
   - **LSP / Zed (`aj-gaurd-lsp`):** Editor squiggles (`publishDiagnostics`), Project Panel badges, and Markdown `hover` suggestions.
   - **Web (`aj-gaurd-api` + `web/`):** Server returns `ScanReport` JSON; the **React/TypeScript client generates the PDF report entirely client-side** (zero server-side PDF rendering in Rust).
2. **Cross-File Taint Analysis (`node_changed` + Backward/Forward BFS):** Function-level **Project Taint Graph** where each `FunctionNode` tracks a `body_hash` and `changed: bool` flag. On file edits, only modified functions are marked `changed = true`; we walk `reverse_edges` backward to locate upstream `Source` entrypoints and run cycle-safe forward BFS only from those sources (plus any newly changed `Source` nodes), avoiding wasted computation on unchanged functions in large files.
3. **Persistent `.aj-gaurd/` Cache Directory:** Both `aj-gaurd-lsp` and `aj-gaurd-cli` persist parsed file slices, graph nodes/edges, and findings under `.aj-gaurd/` (auto-ignored during scans and excluded in `.gitignore`). Cache entries are validated via a global `rules_hash` and per-file `(content_hash, mtime)` so reopening a project or running after `git pull` skips re-parsing unchanged files.
4. **Naming Standardization:** Standardized on **AJ-Gaurd** across crates, binaries, cache directory, and inline suppressions (`aj-gaurd-engine`, `aj-gaurd-cli`, `aj-gaurd-lsp`, `aj-gaurd-api`, `.aj-gaurd/`, `// aj-gaurd-ignore: CWE-XXX`).
5. **Crate Version Verification:** Exact compatible `crates.io` versions for `tree-sitter`, language grammars (`tree-sitter-python`, `tree-sitter-javascript`, `tree-sitter-c`), and `tower-lsp-server` will be verified at Phase 1 kickoff.
6. **LSP Guidance & Actions:** **No automated code-rewriting quick fixes.** LSP `hover` and reports provide clear Markdown explanations, CWE/OWASP metadata, taint paths, and concrete safe code suggestions. `codeAction` provides `"Suppress with aj-gaurd-ignore"` (and an optional hook for future Stage-2 AI Triage).
7. **Web Audit Portal Security & Serving:** In-memory ZIP extraction only (enforcing max archive size, max decompressed byte/file count limits against ZIP bombs, and strict path sanitization against Zip-Slip). `aj-gaurd-api` serves `/api/*` and the built React static bundle (`web/dist`) for single-command demos.
8. **Gated Evaluation Harness:** Dedicated Phase 4 verification gate using paired `samples/vulnerable/` and `samples/patched/` fixtures (single-file and multi-file) with inline `# expect: CWE-XXX` / `// expect: CWE-XXX` assertions (must hit **100% detection on vulnerable, 0 false positives on patched** before building LSP or Web).

---

## 2. Repository & Crate Dependency Architecture

All analysis logic resides in `aj-gaurd-engine`. Each binary (`cli`, `lsp`, `api`) runs standalone for its use case and calls `aj-gaurd-engine` directly in-process—never over HTTP. `zed-extension` is excluded from the root Cargo workspace so WASM builds (`wasm32-wasip1`) never pull in native C Tree-sitter bindings or `tokio`.

```mermaid
flowchart TB
    subgraph RootWorkspace["Root Cargo Workspace (Native Targets)"]
        ENGINE["aj-gaurd-engine (Tree-sitter, Rules, Taint Graph + BFS, Cache, Entropy)"]
        CLI["aj-gaurd-cli (Sync Binary: Terminal Output + Eval Harness)"]
        LSP["aj-gaurd-lsp (Async Binary: tower-lsp-server over stdio)"]
        API["aj-gaurd-api (Async Binary: axum JSON API + Static Web Host)"]

        CLI --> ENGINE
        LSP --> ENGINE
        API --> ENGINE
    end

    subgraph IsolatedWasm["Standalone Crate (Excluded from Workspace)"]
        ZED["zed-extension (wasm32-wasip1 / zed_extension_api launcher)"]
    end

    subgraph AssetsCacheAndUI["Rules, Cache, Fixtures & Client Web App"]
        RULES["rules/ (YAML vulnerability rules)"]
        CACHE[".aj-gaurd/ (Persistent Graph & Findings Cache)"]
        SAMPLES["samples/vulnerable & samples/patched (expect markers)"]
        WEB["web/ (React/TS Upload, Findings View & Client-Side PDF)"]
    end

    ZED -. "spawns native binary via stdio" .-> LSP
    WEB -. "HTTP multipart/ZIP -> ScanReport JSON" .-> API
    ENGINE -. "loads rules" .-> RULES
    ENGINE -. "reads and updates" .-> CACHE
    CLI -. "Phase 4 gate against" .-> SAMPLES
```

### Workspace Directory Layout
- `crates/aj-gaurd-engine` — Core library: Tree-sitter parsing, YAML rule compiler, intra-procedural taint extractor, `ProjectTaintGraph` (`changed: bool` + backward/forward BFS), `.aj-gaurd/` cache serializer, regex + Shannon entropy secret scanner, and `TriageHook` trait.
- `crates/aj-gaurd-cli` — Synchronous CLI binary (`scan`, `eval`, terminal pretty-printer + JSON/SARIF export).
- `crates/aj-gaurd-lsp` — Native Language Server over `stdio` formatting `Finding`s as LSP diagnostics and Markdown hover cards.
- `crates/aj-gaurd-api` — Thin `axum` HTTP server for in-memory file/ZIP scans returning `ScanReport` JSON and serving `web/dist`.
- `zed-extension/` — Isolated WASM crate registering `aj-gaurd` for Python, JavaScript, and C.
- `rules/` — Data-driven YAML rule files organized by language/CWE.
- `samples/` — `vulnerable/` and `patched/` evaluation suites (single-file + multi-file).
- `web/` — React/TypeScript frontend for uploading files/ZIPs, inspecting findings, and **generating PDF reports client-side**.

---

## 3. Core Data Contracts (Schemas)

### 3.1 `Rule` (Loaded from `rules/*.yaml`)
| Field | Conceptual Type | Description |
| :--- | :--- | :--- |
| `id` | `String` | Unique rule ID (e.g., `PY-SQLI-001`) |
| `name` | `String` | Vulnerability title |
| `languages` | `Vec<Language>` | `Python`, `JavaScript`, `C` |
| `severity` | `Severity` | `Critical`, `High`, `Medium`, `Low` |
| `cwe_id` | `String` | CWE identifier (e.g., `CWE-89`) |
| `owasp_2025` | `String` | OWASP Top 10:2025 category |
| `mode` | `RuleMode` | `QueryOnly` (~70%), `Taint`, or `SecretHeuristic` |
| `tree_sitter_query` | `String` | `.scm` query capturing `@vuln`, `@sink`, or `@literal` |
| `taint_spec` | `Option<TaintSpec>` | Required when `mode == Taint` |
| `secret_spec` | `Option<SecretSpec>` | Regex patterns + minimum Shannon entropy + min literal length |
| `description` | `String` | Risk explanation for terminal, hover cards, and PDF reports |
| `remediation` | `String` | Concrete fix guidance + safe code example (no auto-rewrite) |

### 3.2 `TaintSpec` (Intra-Procedural & Summary Extraction Spec)
| Field | Conceptual Type | Description |
| :--- | :--- | :--- |
| `sources` | `Vec<String>` | Untrusted input sources (e.g., `request.args`, `req.query`, `argv`, `getenv`) |
| `propagators` | `Vec<String>` | Operations preserving taint (e.g., string formatting, `path.join`, `strncat`) |
| `sanitizers` | `Vec<String>` | Functions/casts clearing taint (e.g., `int()`, `escape()`, `shlex.quote`) |
| `sink_arg_indices` | `Vec<usize>` | Argument positions that are dangerous if tainted (e.g., `[0]` in `cursor.execute(sql, params)` keeps parameterized tuple at index `1` safe) |
| `safe_if_constant` | `bool` | Suppresses finding when sink argument resolves to a constant literal |

### 3.3 `ProjectTaintGraph` (Incremental Cross-File Data Flow Graph)
| Component | Conceptual Type | Description |
| :--- | :--- | :--- |
| `nodes` | `HashMap<NodeId, FunctionNode>` | Each node represents `(FileId, SymbolName)` with `body_hash`, `changed: bool`, `is_source`, `local_sinks`, and `param_to_return` |
| `edges` | `HashMap<NodeId, Vec<CallEdge>>` | Directed edges mapping `(caller_param_idx or Source) -> callee(arg_idx)` resolved via imports/includes |
| `reverse_edges` | `HashMap<NodeId, Vec<NodeId>>` | Reverse adjacency index used to walk backward from `changed == true` nodes to upstream `Source` entrypoints |
| `file_index` | `HashMap<FileId, Vec<NodeId>>` | Maps each file to its owned `NodeId`s for fast removal/replacement on file change or deletion |

### 3.4 Persistent `.aj-gaurd/` Cache Schema (`.aj-gaurd/cache.bin` or `cache.json`)
| Field | Conceptual Type | Description |
| :--- | :--- | :--- |
| `schema_version` | `u32` | Cache format version for safe upgrades |
| `rules_hash` | `String` | Hash of all loaded YAML rules; mismatch forces clean rebuild |
| `files` | `HashMap<PathBuf, CachedFileEntry>` | Per-file `content_hash`, `mtime`, extracted `FunctionNode`s (`changed = false`), `CallEdge`s, and non-taint `Finding`s |
| `last_findings` | `Vec<Finding>` | Cached graph BFS findings indexed by source/sink file for instant startup restoration |

### 3.5 `Finding` & `ScanReport` (Client-Agnostic Output Contract)
| `Finding` Field | Conceptual Type | Description |
| :--- | :--- | :--- |
| `rule_id`, `title` | `String` | Rule identifier and human-readable vulnerability name |
| `severity` | `Severity` | `Critical`, `High`, `Medium`, `Low` |
| `cwe_id`, `owasp_2025` | `String` | CWE ID and OWASP Top 10:2025 category |
| `file_path` | `String` | Workspace-relative path or archive entry path |
| `span` | `TextSpan` | `start_byte`, `end_byte`, UTF-8 `start_line`/`start_col`, `end_line`/`end_col` |
| `snippet` | `String` | Source snippet at finding location |
| `taint_trace` | `Vec<TraceStep>` | Ordered BFS path (`file:line:symbol`) from source to sink when taint-based |
| `message`, `remediation` | `String` | Risk explanation and safe code suggestion |
| `suppressed` | `bool` | True if suppressed by inline `aj-gaurd-ignore` comment |
| `triage` | `Option<TriageResult>` | Populated only when optional Stage 2 `TriageHook` is invoked |

`ScanReport` wraps `tool_version`, `scanned_at`, `target`, `files_scanned`, `duration_ms`, `summary_counts`, and `findings`, and feeds each client's formatter:
- **CLI Formatter:** Colored terminal summary + detailed findings table (plus optional JSON/SARIF).
- **LSP Formatter:** `publishDiagnostics` (UTF-16 ranges) + Markdown `hover` suggestions.
- **Web Portal (`web/`):** `aj-gaurd-api` returns `ScanReport` JSON; React/TypeScript renders findings and generates the **PDF report client-side**.

### 3.6 `TriageHook` (Optional Stage 2 LLM Interface)
- **Boundary:** Trait in `aj-gaurd-engine` accepting `TriageRequest` (`Finding`, $\pm 20$ lines of context, `taint_trace`) and returning `TriageResult` (`verdict`, `confidence`, `reasoning`, optional `suggested_patch`).
- **Default:** `NoOpTriageHook` (zero network calls, zero API keys required). Never invoked inside the LSP keystroke loop.

---

## 4. Target Vulnerability Coverage (10+ CWE Categories)

| Category | CWE | Detection Strategy | Languages |
| :--- | :--- | :--- | :--- |
| SQL Injection | CWE-89 | Taint + `sink_arg_indices` (parameterized queries safe) | Python, JS, C |
| OS Command Injection | CWE-78 | Taint (`subprocess`, `os.system`, `child_process`, `system`/`popen`) | Python, JS, C |
| Cross-Site Scripting (XSS) | CWE-79 | Taint (`innerHTML`, `dangerouslySetInnerHTML`, `Markup`, unescaped templates) | JS, Python |
| Path Traversal | CWE-22 | Taint (`open`, `fs.readFile`, `fopen` without path canonicalization) | Python, JS, C |
| Buffer Overflow / Unsafe Memory | CWE-120 | Pure `.scm` query (`gets`, `strcpy`, `strcat`, `sprintf`, unchecked `memcpy`) | C |
| Format String | CWE-134 | Pure `.scm` / Taint (`printf(user_var)` without constant format literal) | C |
| Hardcoded Secrets | CWE-798 | `.scm` string literals + regex prefixes + Shannon entropy threshold | Python, JS, C |
| Code Injection / Unsafe Deserialization | CWE-94 / CWE-502 | Pure `.scm` + Taint (`eval`, `exec`, `pickle.loads`, `yaml.load`, `Function`) | Python, JS |
| Weak Cryptography & PRNG | CWE-327 / CWE-328 | Pure `.scm` (`MD5`, `SHA1`, `DES`, `RC4`, `ECB`, `Math.random`/`random` in auth) | Python, JS, C |
| Disabled TLS Verification | CWE-295 | Pure `.scm` (`verify=False`, `NODE_TLS_REJECT_UNAUTHORIZED`, `CURLOPT_SSL_VERIFYPEER=0`) | Python, JS, C |
| Debug Exposure / Improper Input Validation | CWE-20 / CWE-489 | Pure `.scm` (`DEBUG = True`, `app.run(debug=True)`, permissive CORS/bindings) | Python, JS, C |

---

## 5. Analysis Pipeline & Concurrency Model

```mermaid
flowchart LR
    INPUT["Input: Workspace (.gitignore), Live Overlay, or In-Memory ZIP"] --> CACHECHK["Check .aj-gaurd/ Cache (rules_hash + file content_hash/mtime)"]
    CACHECHK -->|"Cache hit (unchanged file)"| GRAPH
    CACHECHK -->|"Cache miss or modified file"| PARSE["Tree-sitter Parse (Thread-Local Parser + Shared Query)"]

    PARSE --> EXTRACT["Extract Function Nodes, Imports, Local Edges & body_hash"]
    EXTRACT --> DIFF["Diff body_hash: Mark Only Modified Functions changed = true"]
    DIFF --> GRAPH[("Project Taint Graph (nodes, edges, reverse_edges)")]

    PARSE --> PURE["Pure .scm Pattern Rules (Approx. 70% of Rules)"]
    PARSE --> SECRET["String Literal Regex + Shannon Entropy"]

    GRAPH --> BACK["Backward Walk on reverse_edges from changed == true Nodes"]
    BACK --> BFS["Forward BFS from Discovered Upstream Sources + Changed Sources"]

    PURE --> MERGE["Merge, Deduplicate, Filter aj-gaurd-ignore & Reset changed = false"]
    SECRET --> MERGE
    BFS --> MERGE

    MERGE --> SAVECACHE["Persist Updated Slice to .aj-gaurd/"]
    MERGE --> REPORT["Client-Agnostic ScanReport / Vec of Finding"]

    REPORT --> OUTCLI["CLI: Colored Terminal Output"]
    REPORT --> OUTLSP["LSP/Zed: Diagnostics + Hover Suggestions"]
    REPORT --> OUTWEB["Web: ScanReport JSON -> Client-Side JS/TS PDF"]
```

### Pipeline & Concurrency Rules
1. **Compiled Once, Shared Everywhere:** Compiled Tree-sitter `Language` and `Query` instances live inside an immutable `Arc<EngineConfig>`.
2. **Thread-Local Mutable State:** `Parser` and `QueryCursor` are created per worker thread inside `rayon` parallel iterators—never shared across threads.
3. **Why `spawn_blocking` Exists Inside Single-Binary Async Servers:**
   - `aj-gaurd-cli` runs one scan and exits—it is **100% synchronous Rust** with no `tokio` runtime.
   - `aj-gaurd-lsp` (when running alone in Zed) and `aj-gaurd-api` (when running alone as the web server) each use a `tokio` async event loop to handle I/O (`stdin` JSON-RPC messages or HTTP requests). Offloading synchronous `aj-gaurd-engine` CPU scans onto `tokio::task::spawn_blocking` keeps **that single server's** event loop responsive to keystroke cancellations, hovers, or concurrent HTTP uploads.
4. **Incremental `changed: bool` + Backward/Forward BFS:**
   - **Step 1 (Node Diff):** When a file is re-parsed, compare each function's new `body_hash` against its prior `FunctionNode` in the graph and set `changed = true` only on modified or newly added functions.
   - **Step 2 (Backward Discovery):** Walk `reverse_edges` upward from every `changed == true` node to find all upstream `Source` nodes that can reach the modified code.
   - **Step 3 (Scoped Forward BFS):** Run forward BFS (with `visited: HashSet<(NodeId, Option<ParamIdx>)>`) only from those upstream `Source` nodes plus any `changed == true` `Source` nodes, then reset `changed = false`.
   - **Live Typing (`didChange`) vs. `didSave`:** Mid-keystroke `didChange` uses a temporary in-memory overlay of the active file's nodes without mutating the shared graph or `.aj-gaurd/` cache; `didSave` commits the updated nodes and persists the cache.
5. **Inline Suppression:** Comment lines containing `aj-gaurd-ignore: CWE-XXX` (or `RULE-ID`) suppress matching findings on the same or immediately following line.

---

## 6. LSP & Zed Integration Design

```mermaid
sequenceDiagram
    autonumber
    participant User as Developer in Zed
    participant ZedExt as zed-extension (WASM)
    participant ZedIDE as Zed Editor + Project Panel
    participant LSP as aj-gaurd-lsp (stdio)
    participant Cache as .aj-gaurd/ Cache
    participant Engine as aj-gaurd-engine

    User->>ZedIDE: Opens Python / JS / C workspace
    ZedIDE->>ZedExt: language_server_command("aj-gaurd")
    ZedExt-->>ZedIDE: Path to native aj-gaurd-lsp binary
    ZedIDE->>LSP: initialize + initialized

    LSP->>Cache: Load cached graph & findings if rules_hash matches
    LSP->>Engine: spawn_blocking: parse only changed/new files (.gitignore) + scoped BFS
    Engine->>Cache: Save updated .aj-gaurd/ cache
    Engine-->>LSP: Findings for all workspace files
    loop Per scanned workspace file
        LSP->>ZedIDE: textDocument/publishDiagnostics (UTF-16 ranges)
    end
    Note over ZedIDE: Project Panel displays diagnostic badges across folders/files

    User->>ZedIDE: Edits code (didChange)
    Note over LSP: 250ms debounce per URI
    LSP->>Engine: spawn_blocking: scan buffer using in-memory overlay + scoped BFS
    Engine-->>LSP: Updated Findings (empty list clears stale badges)
    LSP->>ZedIDE: textDocument/publishDiagnostics

    User->>ZedIDE: Saves file (didSave)
    LSP->>Engine: spawn_blocking: diff body_hash (changed = true) + backward/forward BFS
    Engine->>Cache: Persist updated file slice to .aj-gaurd/
    Engine-->>LSP: Updated Findings for file & affected callers

    User->>ZedIDE: Hovers squiggle / opens Actions
    LSP-->>ZedIDE: Hover: CWE, OWASP 2025, BFS taint trace & safe suggestion (Action: ignore comment only)
```

### Zed & `tower-lsp-server` Implementation Guarantees
- **`stdio` Isolation:** All logs go strictly to `stderr` (`tracing_subscriber` configured for `stderr`); `stdout` carries only LSP JSON-RPC frames.
- **UTF-8 $\rightarrow$ UTF-16 Position Mapping:** Tree-sitter byte offsets convert to UTF-8 `(line, col)` and then to LSP UTF-16 code units before publishing diagnostics.
- **Project Panel Badges:** `aj-gaurd-lsp` walks the workspace respecting `.gitignore` (and skipping `.aj-gaurd/`) and publishes `textDocument/publishDiagnostics` for all scanned files—even unopened ones—and explicitly publishes `diagnostics: []` when a file becomes clean so Project Panel badges clear immediately.

---

## 7. Phased Build Plan (Gated Milestones)

| Phase | Milestone Goal | Runnable / Testable Gate |
| :--- | :--- | :--- |
| **Phase 1** | **Workspace Skeleton, Tree-sitter Parsing & `aj-gaurd-cli`** | Compatible crate versions verified; workspace compiles; `aj-gaurd-engine` parses Python/JS/C (`LANGUAGE.into()` + `StreamingIterator`); `aj-gaurd-cli scan <path>` prints colored terminal findings + JSON. |
| **Phase 2** | **Full 10+ CWE Rule Pack, Intra-Procedural Taint & Secrets** | All injection & non-injection CWEs implemented across Python, JS, and C (`sink_arg_indices`, Shannon entropy secrets, `aj-gaurd-ignore`); unit tests pass per rule in CLI. |
| **Phase 3** | **Project Taint Graph (`changed: bool` + Backward/Forward BFS) & `.aj-gaurd/` Cache** | Cross-file import resolution, `FunctionNode.changed` diffing, `reverse_edges` upward lookup + forward BFS trace, and `.aj-gaurd/` persistent cache verified via `aj-gaurd-cli`. |
| **Phase 4** | **Dedicated Evaluation Gate (`samples/vulnerable/` & `samples/patched/`)** | Comprehensive single-file and **multi-file** vulnerable/patched fixtures written for Python, JS, and C with `# expect: CWE-XXX` assertions. **Hard Gate: `aj-gaurd-cli eval samples/` achieves 100% vulnerable detection and 0 false positives on patched before starting Phase 5.** |
| **Phase 5** | **Native LSP (`aj-gaurd-lsp`) & Zed Extension (`zed-extension`)** | `aj-gaurd-lsp` with `.aj-gaurd/` cache loading, 250ms `didChange` overlay, `didSave` incremental graph update, UTF-16 highlights, Project Panel badges, `hover` suggestions, and `codeAction` ignore insertion; `zed-extension` built to `wasm32-wasip1` and verified in Zed. |
| **Phase 6** | **Web Audit Portal (`aj-gaurd-api` + `web/` Client-Side PDF)** | Hardened `axum` API (in-memory ZIP scanning with ZIP-bomb & Zip-Slip checks) returning `ScanReport` JSON; React/TS UI for file/ZIP upload, language filtering, findings table, and **client-side PDF report generation**. |
| **Phase 7** | **Stage-2 `TriageHook`, Benchmarks & Final Polish** | `TriageHook` trait + `NoOpTriageHook` (+ optional CLI demo hook), cache & incremental BFS latency benchmarks, and final submission documentation. |
