use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use axum::body::{Body, to_bytes};
use axum::http::{Method, Request, StatusCode, header};
use chrono::Utc;
use ringobom_core::collectors::{CommandError, CommandOutput, CommandRunner};
use ringobom_core::config::Config;
use ringobom_core::model::{Component, ComponentKind, HostInfo, InstallSource, Snapshot};
use ringobom_web::build_router;
use ringobom_web::security::CSRF_TOKEN_HEADER;
use ringobom_web::state::{AppState, MAX_SNAPSHOTS, MAX_UPLOAD_BYTES, SnapshotOrigin};
use serde_json::{Value, json};
use tower::ServiceExt;

const TEST_TOKEN: &str = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";

struct PanicOnceRunner {
    should_panic: AtomicBool,
}

impl CommandRunner for PanicOnceRunner {
    fn run(&self, _program: &str, _args: &[&str]) -> Result<CommandOutput, CommandError> {
        if self.should_panic.swap(false, Ordering::SeqCst) {
            panic!("simulated unexpected collector panic");
        }
        Err(CommandError::NotFound)
    }
}

fn empty_config() -> Config {
    Config {
        project_roots: vec![],
        app_dirs: vec![],
        launch_agent_dirs: vec![],
        binary_dirs: vec![],
        ai_clients_override: None,
        editors_override: None,
        with_cve: false,
        ..Config::default()
    }
}

fn minimal_snapshot(name: &str) -> Snapshot {
    let mut snap = Snapshot::new(HostInfo::default(), Utc::now());
    snap.components.push(Component {
        name: name.into(),
        kind: ComponentKind::OsApp,
        source: InstallSource::Manual,
        version: Some("1.0.0".into()),
        bundle_id: None,
        source_path: None,
        has_auto_updater: None,
        metadata: BTreeMap::new(),
    });
    snap.normalize();
    snap
}

fn test_state() -> AppState {
    AppState::new(
        empty_config(),
        PathBuf::from("/tmp/ringobom_redteam_web_nonexistent_home"),
        true,
    )
    .unwrap()
    .with_csrf_token(TEST_TOKEN)
    .with_expected_port(Some(7878))
    .with_initial_snapshot(
        "base.json",
        SnapshotOrigin::File,
        minimal_snapshot("base-app"),
    )
}

async fn send_raw(
    router: &axum::Router,
    req: Request<Body>,
) -> (StatusCode, axum::http::HeaderMap, String) {
    let resp = router.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let headers = resp.headers().clone();
    let bytes = to_bytes(resp.into_body(), 32 * 1024 * 1024).await.unwrap();
    (
        status,
        headers,
        String::from_utf8_lossy(&bytes).into_owned(),
    )
}

#[tokio::test]
async fn redteam_rejects_same_site_cross_port_fetch_metadata_on_api_routes() {
    // Browsers classify another local server (e.g., http://localhost:3000 or http://evil.localhost:7878)
    // as `Sec-Fetch-Site: same-site` (NOT `same-origin`). API routes must reject `same-site`.
    let router = build_router(test_state());

    let req = Request::builder()
        .uri("/api/snapshot")
        .header(header::HOST, "localhost:7878")
        .header("sec-fetch-site", "same-site")
        .body(Body::empty())
        .unwrap();
    let (status, _, body) = send_raw(&router, req).await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "Sec-Fetch-Site: same-site on /api/snapshot must be rejected to block cross-port/subdomain localhost reads; got {status}: {body}"
    );
}

#[tokio::test]
async fn redteam_malformed_json_and_query_errors_must_return_uniform_json_envelope() {
    // Contract: all API 4xx/5xx errors must return `{ "error": { "code": "...", "message": "..." } }`.
    let router = build_router(test_state());

    // 1. Malformed JSON on POST /api/diff
    let req_diff = Request::builder()
        .method(Method::POST)
        .uri("/api/diff")
        .header(header::HOST, "127.0.0.1:7878")
        .header(CSRF_TOKEN_HEADER, TEST_TOKEN)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from("{ malformed json"))
        .unwrap();
    let (status, headers, body) = send_raw(&router, req_diff).await;
    assert!(status.is_client_error(), "expected 4xx, got {status}");
    let parsed: Result<Value, _> = serde_json::from_str(&body);
    assert!(
        parsed
            .as_ref()
            .is_ok_and(|v| v["error"]["code"].is_string() && v["error"]["message"].is_string()),
        "POST /api/diff malformed JSON must return uniform JSON error envelope, got content-type={:?} body={body:?}",
        headers.get(header::CONTENT_TYPE)
    );

    // 2. Invalid boolean query param on GET /api/export?download=notabool
    let req_export = Request::builder()
        .uri("/api/export?format=json&download=notabool")
        .header(header::HOST, "127.0.0.1:7878")
        .body(Body::empty())
        .unwrap();
    let (status, headers, body) = send_raw(&router, req_export).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let parsed: Result<Value, _> = serde_json::from_str(&body);
    assert!(
        parsed
            .as_ref()
            .is_ok_and(|v| v["error"]["code"].is_string() && v["error"]["message"].is_string()),
        "GET /api/export invalid bool query must return uniform JSON error envelope, got content-type={:?} body={body:?}",
        headers.get(header::CONTENT_TYPE)
    );
}

#[tokio::test]
async fn redteam_origin_null_and_path_traversal_on_assets_are_blocked() {
    let router = build_router(test_state());

    // Sandboxed iframe / file:// Origin: null must be rejected on API routes
    let req_null_origin = Request::builder()
        .uri("/api/snapshot")
        .header(header::HOST, "127.0.0.1:7878")
        .header(header::ORIGIN, "null")
        .body(Body::empty())
        .unwrap();
    let (status, _, _) = send_raw(&router, req_null_origin).await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Asset path traversal attempts must return 404 (strict allowlist)
    for bad_path in [
        "/assets/../Cargo.toml",
        "/assets/..%2FCargo.toml",
        "/assets/views/../../src/lib.rs",
    ] {
        let req = Request::builder()
            .uri(bad_path)
            .header(header::HOST, "127.0.0.1:7878")
            .body(Body::empty())
            .unwrap();
        let (status, _, body) = send_raw(&router, req).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "path={bad_path} body={body}");
    }
}

#[tokio::test]
async fn redteam_upload_fifo_eviction_preserves_default_and_enforces_oversized_17mib_limit() {
    let router = build_router(test_state());

    // 1. Payload well above MAX_UPLOAD_BYTES + 1024 (17 MiB) must still return 413 JSON envelope
    let body_17mib = vec![b' '; MAX_UPLOAD_BYTES + 1024 * 1024];
    let req_huge = Request::builder()
        .method(Method::POST)
        .uri("/api/snapshots/upload")
        .header(header::HOST, "127.0.0.1:7878")
        .header(CSRF_TOKEN_HEADER, TEST_TOKEN)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(body_17mib))
        .unwrap();
    let (status, _, body) = send_raw(&router, req_huge).await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    let parsed: Result<Value, _> = serde_json::from_str(&body);
    assert!(
        parsed
            .as_ref()
            .is_ok_and(|v| v["error"]["code"] == "payload_too_large"),
        "17 MiB upload must return JSON 413 payload_too_large, got {body:?}"
    );

    // 2. Uploading MAX_SNAPSHOTS + 2 snapshots caps store at MAX_SNAPSHOTS and preserves default snap-1
    for i in 0..(MAX_SNAPSHOTS + 2) {
        let snap = minimal_snapshot(&format!("uploaded-{i}"));
        let req = Request::builder()
            .method(Method::POST)
            .uri("/api/snapshots/upload")
            .header(header::HOST, "127.0.0.1:7878")
            .header(CSRF_TOKEN_HEADER, TEST_TOKEN)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({ "label": format!("u-{i}"), "snapshot": snap }).to_string(),
            ))
            .unwrap();
        let (st, _, _) = send_raw(&router, req).await;
        assert_eq!(st, StatusCode::CREATED);
    }

    let (st, _, list_raw) = send_raw(
        &router,
        Request::builder()
            .uri("/api/snapshots")
            .header(header::HOST, "127.0.0.1:7878")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let list: Value = serde_json::from_str(&list_raw).unwrap();
    let snaps = list["snapshots"].as_array().unwrap();
    assert_eq!(snaps.len(), MAX_SNAPSHOTS);
    assert_eq!(list["default_snapshot_id"], "snap-1");
    assert!(snaps.iter().any(|s| s["id"] == "snap-1"));
}

#[tokio::test]
async fn redteam_in_flight_guard_recovers_after_blocking_task_panic() {
    let panic_runner = Arc::new(PanicOnceRunner {
        should_panic: AtomicBool::new(true),
    });
    let state = AppState::new(
        empty_config(),
        PathBuf::from("/tmp/ringobom_redteam_panic_home"),
        true,
    )
    .unwrap()
    .with_csrf_token(TEST_TOKEN)
    .with_runner(panic_runner);
    let router = build_router(state);

    // First scan triggers a panic inside spawn_blocking -> returns 500
    let (st1, _, _) = send_raw(
        &router,
        Request::builder()
            .method(Method::POST)
            .uri("/api/scan")
            .header(header::HOST, "127.0.0.1:7878")
            .header(CSRF_TOKEN_HEADER, TEST_TOKEN)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from("{}"))
            .unwrap(),
    )
    .await;
    assert_eq!(st1, StatusCode::INTERNAL_SERVER_ERROR);

    // Guard MUST be released so a subsequent scan succeeds (not stuck in 409 forever)
    let (st2, _, _) = send_raw(
        &router,
        Request::builder()
            .method(Method::POST)
            .uri("/api/scan")
            .header(header::HOST, "127.0.0.1:7878")
            .header(CSRF_TOKEN_HEADER, TEST_TOKEN)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from("{}"))
            .unwrap(),
    )
    .await;
    assert_eq!(st2, StatusCode::CREATED);
}
