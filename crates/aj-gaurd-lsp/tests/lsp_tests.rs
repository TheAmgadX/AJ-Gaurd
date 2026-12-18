use aj_gaurd_engine::{Engine, Finding, Language, Severity, TextSpan, TraceStep};
use aj_gaurd_lsp::diagnostics::{
    finding_to_diagnostic, findings_to_code_actions, findings_to_hover,
};
use aj_gaurd_lsp::position::{
    byte_offset_to_position, path_to_uri, position_to_byte_offset, span_to_range, uri_to_path,
};
use aj_gaurd_lsp::workspace::{
    scan_live_buffer_blocking, scan_saved_file_blocking, scan_workspace_blocking,
};
use aj_gaurd_lsp::Backend;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tower_lsp_server::ls_types::{DiagnosticSeverity, Position, Range};
use tower_lsp_server::{LspService, Server};

fn temp_dir(tag: &str) -> PathBuf {
    let nonce = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
    let dir = std::env::temp_dir().join(format!("aj_gaurd_lsp_{tag}_{nonce}"));
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn utf8_to_utf16_position_and_uri_roundtrip() {
    // Emoji `🦀` is 4 UTF-8 bytes and 2 UTF-16 code units.
    let src = "x = \"🦀\"\ny = eval(z)\n";
    let eval_byte = src.find("eval").unwrap();
    let pos = byte_offset_to_position(src, eval_byte);
    assert_eq!(pos, Position::new(1, 4));
    assert_eq!(position_to_byte_offset(src, pos), eval_byte);

    let emoji_line_end = src.find('\n').unwrap();
    let emoji_end_pos = byte_offset_to_position(src, emoji_line_end);
    // `x = "🦀"` -> 5 + 2 + 1 = 8 UTF-16 units
    assert_eq!(emoji_end_pos, Position::new(0, 8));

    let span = TextSpan {
        start_byte: eval_byte,
        end_byte: eval_byte + 7,
        start_line: 2,
        start_col: 5,
        end_line: 2,
        end_col: 12,
    };
    let range = span_to_range(src, &span);
    assert_eq!(range.start, Position::new(1, 4));
    assert_eq!(range.end, Position::new(1, 11));

    let p = Path::new("/tmp/my folder/app.py");
    let uri = path_to_uri(p).unwrap();
    assert_eq!(uri_to_path(&uri).unwrap(), p);
}

#[test]
fn diagnostics_hover_and_ignore_only_code_actions() {
    let src = "    cursor.execute(q)\n";
    let finding = Finding {
        rule_id: "PY-SQLI-001".into(),
        title: "SQL Injection".into(),
        severity: Severity::Critical,
        cwe_id: "CWE-89".into(),
        owasp_2025: "A03:2025".into(),
        language: Language::Python,
        file_path: "app.py".into(),
        span: TextSpan {
            start_byte: 4,
            end_byte: 21,
            start_line: 1,
            start_col: 5,
            end_line: 1,
            end_col: 22,
        },
        snippet: "    cursor.execute(q)".into(),
        taint_trace: vec![TraceStep {
            file_path: "app.py".into(),
            line: 1,
            symbol: "request.args".into(),
            note: "untrusted source".into(),
        }],
        message: "SQLi risk".into(),
        remediation: "Use %s".into(),
        suppressed: false,
        triage: None,
    };

    let diag = finding_to_diagnostic(src, &finding);
    assert_eq!(diag.severity, Some(DiagnosticSeverity::ERROR));
    assert_eq!(diag.source.as_deref(), Some("aj-gaurd"));
    assert!(diag.message.contains("Taint Path:"));

    let hover = findings_to_hover(src, Position::new(0, 6), &[finding.clone()]).unwrap();
    let tower_lsp_server::ls_types::HoverContents::Markup(m) = hover.contents else {
        panic!("expected markdown hover");
    };
    assert!(m.value.contains("CWE-89"));
    assert!(m.value.contains("Suggested Remediation:"));
    assert!(findings_to_hover(src, Position::new(0, 1), &[finding.clone()]).is_none());

    let uri = path_to_uri(Path::new("/tmp/app.py")).unwrap();
    let actions = findings_to_code_actions(
        &uri,
        src,
        Range::new(Position::new(0, 5), Position::new(0, 10)),
        &[finding],
    );
    assert_eq!(actions.len(), 1);
    let tower_lsp_server::ls_types::CodeActionOrCommand::CodeAction(ca) = &actions[0] else {
        panic!("expected CodeAction");
    };
    assert!(ca.title.contains("aj-gaurd-ignore: CWE-89"));
    let changes = ca.edit.as_ref().unwrap().changes.as_ref().unwrap();
    assert_eq!(changes[&uri][0].new_text, "    # aj-gaurd-ignore: CWE-89\n");
}

#[test]
fn workspace_live_overlay_and_saved_incremental_scans() {
    let root = temp_dir("ws");
    let db_path = root.join("db.py");
    let routes_path = root.join("routes.py");
    fs::write(&db_path, "def run_sql(cursor, sql):\n    cursor.execute(sql)\n").unwrap();
    fs::write(
        &routes_path,
        "from db import run_sql\ndef h(request, cursor):\n    run_sql(cursor, \"SELECT 1\")\n",
    )
    .unwrap();

    let engine = Engine::from_builtin().unwrap();
    let (cache, by_path, batch) = scan_workspace_blocking(&engine, &root).unwrap();
    assert!(by_path.is_empty());
    assert!(batch.updates.is_empty());
    assert!(root.join(".aj-gaurd/cache.json").exists());

    // Live buffer overlay introduces taint -> catches cross-file CWE-89 without mutating `cache.graph`.
    let dirty_routes = "from db import run_sql\ndef h(request, cursor):\n    uid = request.args.get(\"id\")\n    run_sql(cursor, uid)\n";
    let live_findings = scan_live_buffer_blocking(
        &engine,
        &cache.graph,
        &routes_path,
        Language::Python,
        dirty_routes,
    )
    .unwrap();
    assert!(live_findings.is_empty(), "sink is in db.py, not routes.py");

    // Save `routes.py` -> incremental graph scan detects cross-file CWE-89 in `db.py`!
    let (new_cache, updated) = scan_saved_file_blocking(
        &engine,
        Some(&root),
        Some(cache),
        &routes_path,
        Language::Python,
        dirty_routes,
    )
    .unwrap();
    assert!(
        updated
            .iter()
            .any(|(p, fs)| p.ends_with("db.py") && fs.iter().any(|f| f.cwe_id == "CWE-89"))
    );

    // Live buffer overlay on `db.py` (sink file opened via didOpen) must ALSO surface cross-file CWE-89!
    let db_src = fs::read_to_string(&db_path).unwrap();
    let db_live = scan_live_buffer_blocking(
        &engine,
        &new_cache.graph,
        &db_path,
        Language::Python,
        &db_src,
    )
    .unwrap();
    assert!(
        db_live.iter().any(|f| f.cwe_id == "CWE-89"),
        "opening sink file with unchanged body_hash must still surface cross-file CWE-89"
    );

    fs::remove_dir_all(&root).ok();
}

#[tokio::test]
async fn lsp_stdio_protocol_lifecycle_publishes_hovers_and_clears_diagnostics() {
    let root = temp_dir("proto");
    let file_path = root.join("app.py");
    let vuln_src = "import requests\nrequests.get('https://example.com', verify=False)\n";
    fs::write(&file_path, vuln_src).unwrap();

    let root_uri = path_to_uri(&root).unwrap();
    let file_uri = path_to_uri(&file_path).unwrap();

    let engine = Arc::new(Engine::from_builtin().unwrap());
    let (service, socket) = LspService::new(|client| Backend::new(client, Arc::clone(&engine)));

    let (client_read, server_write) = tokio::io::duplex(64 * 1024);
    let (server_read, mut client_write) = tokio::io::duplex(64 * 1024);

    let server_task = tokio::spawn(async move {
        Server::new(server_read, server_write, socket)
            .serve(service)
            .await;
    });

    let mut reader = BufReader::new(client_read);

    // 1. initialize
    send_lsp_msg(
        &mut client_write,
        &serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "rootUri": root_uri.as_str(),
                "capabilities": {}
            }
        }),
    )
    .await;
    let init_resp = read_lsp_msg(&mut reader).await;
    assert_eq!(init_resp["id"], 1);
    assert!(init_resp["result"]["capabilities"]["hoverProvider"].as_bool() == Some(true));

    // 2. initialized + didOpen
    send_lsp_msg(
        &mut client_write,
        &serde_json::json!({
            "jsonrpc": "2.0",
            "method": "initialized",
            "params": {}
        }),
    )
    .await;
    send_lsp_msg(
        &mut client_write,
        &serde_json::json!({
            "jsonrpc": "2.0",
            "method": "textDocument/didOpen",
            "params": {
                "textDocument": {
                    "uri": file_uri.as_str(),
                    "languageId": "python",
                    "version": 1,
                    "text": vuln_src
                }
            }
        }),
    )
    .await;

    let diag_notif = read_until_method(&mut reader, "textDocument/publishDiagnostics").await;
    assert_eq!(diag_notif["params"]["uri"], file_uri.as_str());
    assert_eq!(diag_notif["params"]["diagnostics"].as_array().unwrap().len(), 1);

    // 3. hover
    send_lsp_msg(
        &mut client_write,
        &serde_json::json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "textDocument/hover",
            "params": {
                "textDocument": { "uri": file_uri.as_str() },
                "position": { "line": 1, "character": 42 }
            }
        }),
    )
    .await;
    let hover_resp = read_until_id(&mut reader, 2).await;
    assert!(hover_resp["result"]["contents"]["value"]
        .as_str()
        .unwrap()
        .contains("CWE-295"));

    // 3b. codeAction
    send_lsp_msg(
        &mut client_write,
        &serde_json::json!({
            "jsonrpc": "2.0",
            "id": 20,
            "method": "textDocument/codeAction",
            "params": {
                "textDocument": { "uri": file_uri.as_str() },
                "range": {
                    "start": { "line": 1, "character": 40 },
                    "end": { "line": 1, "character": 52 }
                },
                "context": { "diagnostics": [] }
            }
        }),
    )
    .await;
    let action_resp = read_until_id(&mut reader, 20).await;
    assert!(action_resp["result"][0]["title"]
        .as_str()
        .unwrap()
        .contains("aj-gaurd-ignore: CWE-295"));

    // 4. didChange fixing the bug (debounced 250ms -> clears diagnostics!)
    let clean_src = "import requests\nrequests.get('https://example.com', verify=True)\n";
    send_lsp_msg(
        &mut client_write,
        &serde_json::json!({
            "jsonrpc": "2.0",
            "method": "textDocument/didChange",
            "params": {
                "textDocument": { "uri": file_uri.as_str(), "version": 2 },
                "contentChanges": [{ "text": clean_src }]
            }
        }),
    )
    .await;

    let cleared_notif = read_until_empty_diagnostics(&mut reader).await;
    assert_eq!(cleared_notif["params"]["diagnostics"].as_array().unwrap().len(), 0);

    // 5. shutdown + exit
    send_lsp_msg(
        &mut client_write,
        &serde_json::json!({ "jsonrpc": "2.0", "id": 3, "method": "shutdown" }),
    )
    .await;
    let _ = read_until_id(&mut reader, 3).await;
    send_lsp_msg(
        &mut client_write,
        &serde_json::json!({ "jsonrpc": "2.0", "method": "exit" }),
    )
    .await;

    drop(client_write);
    let _ = server_task.await;
    fs::remove_dir_all(&root).ok();
}

async fn send_lsp_msg<W: AsyncWriteExt + Unpin>(writer: &mut W, payload: &serde_json::Value) {
    let body = serde_json::to_string(payload).unwrap();
    let frame = format!("Content-Length: {}\r\n\r\n{}", body.len(), body);
    writer.write_all(frame.as_bytes()).await.unwrap();
    writer.flush().await.unwrap();
}

async fn read_lsp_msg<R: AsyncBufReadExt + Unpin>(reader: &mut R) -> serde_json::Value {
    let mut content_length = 0usize;
    loop {
        let mut line = String::new();
        reader.read_line(&mut line).await.unwrap();
        let trimmed = line.trim();
        if trimmed.is_empty() {
            break;
        }
        if let Some(len) = trimmed.strip_prefix("Content-Length:") {
            content_length = len.trim().parse().unwrap();
        }
    }
    let mut buf = vec![0u8; content_length];
    reader.read_exact(&mut buf).await.unwrap();
    serde_json::from_slice(&buf).unwrap()
}

async fn read_until_method<R: AsyncBufReadExt + Unpin>(
    reader: &mut R,
    method: &str,
) -> serde_json::Value {
    loop {
        let msg = read_lsp_msg(reader).await;
        if msg.get("method").and_then(|m| m.as_str()) == Some(method) {
            return msg;
        }
    }
}

async fn read_until_empty_diagnostics<R: AsyncBufReadExt + Unpin>(
    reader: &mut R,
) -> serde_json::Value {
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        loop {
            let msg = read_until_method(reader, "textDocument/publishDiagnostics").await;
            if msg["params"]["diagnostics"]
                .as_array()
                .is_some_and(Vec::is_empty)
            {
                return msg;
            }
        }
    })
    .await
    .expect("timed out waiting for cleared diagnostics")
}

async fn read_until_id<R: AsyncBufReadExt + Unpin>(reader: &mut R, id: u64) -> serde_json::Value {
    loop {
        let msg = read_lsp_msg(reader).await;
        if msg.get("id").and_then(|v| v.as_u64()) == Some(id) {
            return msg;
        }
    }
}
