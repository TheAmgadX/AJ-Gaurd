use aj_gaurd_api::archive::{ArchiveLimits, extract_zip_safely, sanitize_rel_path};
use aj_gaurd_api::build_router;
use aj_gaurd_api::error::ApiError;
use aj_gaurd_engine::{Engine, ScanReport};
use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use std::io::Write;
use std::sync::Arc;
use tempfile::TempDir;
use tower::ServiceExt;
use zip::write::SimpleFileOptions;
use zip::ZipWriter;

fn build_test_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut cursor = std::io::Cursor::new(Vec::new());
    {
        let mut writer = ZipWriter::new(&mut cursor);
        let opts = SimpleFileOptions::default();
        for (name, data) in entries {
            writer.start_file(*name, opts).unwrap();
            writer.write_all(data).unwrap();
        }
        writer.finish().unwrap();
    }
    cursor.into_inner()
}

fn multipart_body(boundary: &str, parts: &[(&str, Option<&str>, &[u8])]) -> Vec<u8> {
    let mut body = Vec::new();
    for (name, filename, data) in parts {
        body.extend_from_slice(format!("--{boundary}\r\n").as_bytes());
        if let Some(fname) = filename {
            body.extend_from_slice(
                format!(
                    "Content-Disposition: form-data; name=\"{name}\"; filename=\"{fname}\"\r\nContent-Type: application/octet-stream\r\n\r\n"
                )
                .as_bytes(),
            );
        } else {
            body.extend_from_slice(
                format!("Content-Disposition: form-data; name=\"{name}\"\r\n\r\n").as_bytes(),
            );
        }
        body.extend_from_slice(data);
        body.extend_from_slice(b"\r\n");
    }
    body.extend_from_slice(format!("--{boundary}--\r\n").as_bytes());
    body
}

#[tokio::test]
async fn health_and_inline_code_scan_work() {
    let engine = Arc::new(Engine::from_builtin().unwrap());
    let app = build_router(engine, None);

    let health_res = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/health")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(health_res.status(), StatusCode::OK);

    let payload = serde_json::json!({
        "filename": "app.py",
        "language": "python",
        "code": "import requests\nrequests.get('https://example.com', verify=False)\n"
    });
    let scan_res = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/scan/code")
                .header("content-type", "application/json")
                .body(Body::from(payload.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(scan_res.status(), StatusCode::OK);

    let bytes = scan_res.into_body().collect().await.unwrap().to_bytes();
    let report: ScanReport = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(report.files_scanned, 1);
    assert!(report.findings.iter().any(|f| f.cwe_id == "CWE-295"));
}

#[tokio::test]
async fn zip_upload_scans_cross_file_and_strips_temp_paths() {
    let engine = Arc::new(Engine::from_builtin().unwrap());
    let app = build_router(engine, None);

    let zip_bytes = build_test_zip(&[
        (
            "db.py",
            b"def run_sql(cursor, sql):\n    cursor.execute(sql)\n",
        ),
        (
            "routes.py",
            b"from db import run_sql\ndef handle(request, cursor):\n    uid = request.args.get(\"id\")\n    run_sql(cursor, uid)\n",
        ),
    ]);

    let boundary = "AJGAURDBOUNDARY123";
    let body = multipart_body(boundary, &[("file", Some("project.zip"), &zip_bytes)]);

    let res = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/scan/upload")
                .header(
                    "content-type",
                    format!("multipart/form-data; boundary={boundary}"),
                )
                .body(Body::from(body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);

    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    let report: ScanReport = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(report.files_scanned, 2);
    assert_eq!(report.target, "project.zip");
    let sqli = report
        .findings
        .iter()
        .find(|f| f.cwe_id == "CWE-89")
        .expect("expected cross-file CWE-89");
    assert_eq!(sqli.file_path, "db.py");
    assert!(sqli.taint_trace.iter().all(|s| !s.file_path.contains("/tmp")));
}

#[test]
fn archive_blocks_zip_slip_and_zip_bomb() {
    let tmp = TempDir::new().unwrap();

    // Zip-Slip path traversal entry
    let slip_zip = build_test_zip(&[("../../etc/passwd", b"root:x:0:0:")]);
    let slip_err = extract_zip_safely(&slip_zip, tmp.path(), ArchiveLimits::default()).unwrap_err();
    assert!(matches!(slip_err, ApiError::UnsafeArchivePath(_)));

    assert!(matches!(
        sanitize_rel_path("../secret.py"),
        Err(ApiError::UnsafeArchivePath(_))
    ));

    // ZIP bomb: total uncompressed size exceeds configured cap
    let big_payload = vec![b'A'; 4096];
    let bomb_zip = build_test_zip(&[("a.py", &big_payload), ("b.py", &big_payload)]);
    let limits = ArchiveLimits {
        max_upload_bytes: 1024 * 1024,
        max_entries: 10,
        max_file_bytes: 5000,
        max_total_bytes: 6000,
    };
    let bomb_err = extract_zip_safely(&bomb_zip, tmp.path(), limits).unwrap_err();
    assert!(matches!(bomb_err, ApiError::PayloadTooLarge(_)));
}

#[tokio::test]
async fn serves_built_web_dist_when_present() {
    let dist_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../web/dist");
    if !dist_dir.is_dir() {
        return;
    }
    let engine = Arc::new(Engine::from_builtin().unwrap());
    let app = build_router(engine, Some(&dist_dir));
    let res = app
        .oneshot(Request::builder().uri("/").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let body = res.into_body().collect().await.unwrap().to_bytes();
    let html = String::from_utf8_lossy(&body);
    assert!(html.contains("AJ-Guard"));
}
