use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;

use axum::body::{Body, to_bytes};
use axum::http::{Method, Request, StatusCode, header};
use chrono::Utc;
use ringobom_core::collectors::{CommandError, CommandOutput, CommandRunner};
use ringobom_core::config::Config;
use ringobom_core::model::{Component, ComponentKind, HostInfo, InstallSource, Snapshot};
use ringobom_web::build_router;
use ringobom_web::security::CSRF_TOKEN_HEADER;
use ringobom_web::state::{AppState, SnapshotOrigin};
use serde_json::{Value, json};
use tower::ServiceExt;

const TEST_TOKEN: &str = "deadbeef01234567deadbeef01234567deadbeef01234567deadbeef01234567";

struct NoopRunner;

impl CommandRunner for NoopRunner {
    fn run(&self, _program: &str, _args: &[&str]) -> Result<CommandOutput, CommandError> {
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
        PathBuf::from("/tmp/ringobom_redteam_web_r2_nonexistent_home"),
        true,
    )
    .unwrap()
    .with_csrf_token(TEST_TOKEN)
    .with_expected_port(Some(7878))
    .with_runner(Arc::new(NoopRunner))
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
async fn redteam_rejects_mismatched_loopback_origin_vs_host() {
    // Per RFC 6454, http://localhost:7878 and http://127.0.0.1:7878 are DIFFERENT origins.
    let router = build_router(test_state());

    for (host, origin) in [
        ("127.0.0.1:7878", "http://localhost:7878"),
        ("localhost:7878", "http://127.0.0.1:7878"),
        ("127.0.0.1:7878", "http://[::1]:7878"),
    ] {
        let req = Request::builder()
            .method(Method::POST)
            .uri("/api/scan")
            .header(header::HOST, host)
            .header(header::ORIGIN, origin)
            .header(CSRF_TOKEN_HEADER, TEST_TOKEN)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from("{}"))
            .unwrap();
        let (status, _, body) = send_raw(&router, req).await;
        assert_eq!(
            status,
            StatusCode::FORBIDDEN,
            "mismatched Origin={origin} vs Host={host} must be rejected as cross-origin; got {status}: {body}"
        );
    }
}

#[tokio::test]
async fn redteam_rejects_duplicate_csrf_token_headers() {
    // Host, Origin, and Sec-Fetch-Site all reject duplicate header values;
    // X-Ringobom-Token must apply the same strict single-header rule.
    let router = build_router(test_state());

    let req = Request::builder()
        .method(Method::POST)
        .uri("/api/scan")
        .header(header::HOST, "127.0.0.1:7878")
        .header(CSRF_TOKEN_HEADER, TEST_TOKEN)
        .header(CSRF_TOKEN_HEADER, "forged-second-token")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from("{}"))
        .unwrap();
    let (status, _, body) = send_raw(&router, req).await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "duplicate X-Ringobom-Token headers must be rejected; got {status}: {body}"
    );
}

#[tokio::test]
async fn redteam_rejects_non_canonical_leading_zero_port_in_host_and_origin() {
    let router = build_router(test_state());

    let req_host = Request::builder()
        .uri("/api/health")
        .header(header::HOST, "127.0.0.1:07878")
        .body(Body::empty())
        .unwrap();
    let (status, _, body) = send_raw(&router, req_host).await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "leading-zero port in Host (127.0.0.1:07878) should be rejected; got {status}: {body}"
    );

    let req_origin = Request::builder()
        .uri("/api/snapshot")
        .header(header::HOST, "127.0.0.1:7878")
        .header(header::ORIGIN, "http://127.0.0.1:007878")
        .body(Body::empty())
        .unwrap();
    let (status, _, body) = send_raw(&router, req_origin).await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "leading-zero port in Origin (http://127.0.0.1:007878) should be rejected; got {status}: {body}"
    );
}

#[tokio::test]
async fn redteam_empty_store_returns_uniform_json_errors_on_all_endpoints() {
    let state = AppState::new(
        empty_config(),
        PathBuf::from("/tmp/ringobom_redteam_empty_home"),
        false,
    )
    .unwrap()
    .with_csrf_token(TEST_TOKEN)
    .with_expected_port(Some(7878))
    .with_runner(Arc::new(NoopRunner));
    let router = build_router(state);

    for uri in [
        "/api/snapshot",
        "/api/components",
        "/api/audit",
        "/api/search?q=test",
        "/api/graph",
        "/api/export?format=json",
    ] {
        let req = Request::builder()
            .uri(uri)
            .header(header::HOST, "127.0.0.1:7878")
            .body(Body::empty())
            .unwrap();
        let (status, headers, body) = send_raw(&router, req).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "uri={uri} body={body}");
        assert_eq!(
            headers
                .get(header::CACHE_CONTROL)
                .and_then(|v| v.to_str().ok()),
            Some("no-store"),
            "uri={uri} missing no-store"
        );
        let val: Value = serde_json::from_str(&body).expect("must be valid JSON");
        assert_eq!(val["error"]["code"], "no_snapshot", "uri={uri}");
    }

    // POST /api/updates on empty store -> 404 no_snapshot
    let (st_upd, _, body_upd) = send_raw(
        &router,
        Request::builder()
            .method(Method::POST)
            .uri("/api/updates")
            .header(header::HOST, "127.0.0.1:7878")
            .header(CSRF_TOKEN_HEADER, TEST_TOKEN)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from("{}"))
            .unwrap(),
    )
    .await;
    assert_eq!(st_upd, StatusCode::NOT_FOUND);
    let val_upd: Value = serde_json::from_str(&body_upd).unwrap();
    assert_eq!(val_upd["error"]["code"], "no_snapshot");

    // POST /api/diff with empty store -> 404 not_found
    let (st_diff, _, body_diff) = send_raw(
        &router,
        Request::builder()
            .method(Method::POST)
            .uri("/api/diff")
            .header(header::HOST, "127.0.0.1:7878")
            .header(CSRF_TOKEN_HEADER, TEST_TOKEN)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({ "base_id": "snap-1", "target_id": "snap-2" }).to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(st_diff, StatusCode::NOT_FOUND);
    let val_diff: Value = serde_json::from_str(&body_diff).unwrap();
    assert_eq!(val_diff["error"]["code"], "not_found");
}

#[tokio::test]
async fn redteam_security_headers_present_on_export_and_malformed_query_edges() {
    let router = build_router(test_state());

    // 1. Export response carries all security headers
    let (st, headers, _) = send_raw(
        &router,
        Request::builder()
            .uri("/api/export?format=markdown&download=true")
            .header(header::HOST, "127.0.0.1:7878")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        headers
            .get(header::X_CONTENT_TYPE_OPTIONS)
            .and_then(|v| v.to_str().ok()),
        Some("nosniff")
    );
    assert_eq!(
        headers
            .get(header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
    assert_eq!(
        headers
            .get("cross-origin-resource-policy")
            .and_then(|v| v.to_str().ok()),
        Some("same-origin")
    );
    assert!(headers.contains_key(header::CONTENT_SECURITY_POLICY));

    // 2. Invalid UTF-8 percent sequence, null byte, and huge query string do not panic
    for uri in [
        "/api/search?q=%FF%FE",
        "/api/search?q=foo%00bar",
        "/api/components?kind=app&kind=cask",
        "/api/search?q=foo&layers=invalid_layer",
    ] {
        let (st, _, body) = send_raw(
            &router,
            Request::builder()
                .uri(uri)
                .header(header::HOST, "127.0.0.1:7878")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert!(
            st.is_success() || st.is_client_error(),
            "uri={uri} returned unexpected status {st}: {body}"
        );
        let parsed: Value = serde_json::from_str(&body).expect("must return JSON");
        if st.is_client_error() {
            assert!(parsed["error"]["code"].is_string(), "uri={uri} body={body}");
        }
    }

    // 3. POST /api/diff missing Content-Type returns 415 with uniform JSON envelope
    let (st_ct, _, body_ct) = send_raw(
        &router,
        Request::builder()
            .method(Method::POST)
            .uri("/api/diff")
            .header(header::HOST, "127.0.0.1:7878")
            .header(CSRF_TOKEN_HEADER, TEST_TOKEN)
            .body(Body::from(
                json!({ "base_id": "snap-1", "target_id": "snap-1" }).to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(st_ct, StatusCode::UNSUPPORTED_MEDIA_TYPE);
    let parsed_ct: Value = serde_json::from_str(&body_ct).unwrap();
    assert!(parsed_ct["error"]["code"].is_string());

    // 4. POST /api/snapshots/upload with non-JSON Content-Type (text/plain) — check consistency
    // Note: OptionalApiJson and upload_snapshot ignore Content-Type unlike ApiJson.
    let (st_plain, _, body_plain) = send_raw(
        &router,
        Request::builder()
            .method(Method::POST)
            .uri("/api/snapshots/upload")
            .header(header::HOST, "127.0.0.1:7878")
            .header(CSRF_TOKEN_HEADER, TEST_TOKEN)
            .header(header::CONTENT_TYPE, "text/plain")
            .body(Body::from(
                serde_json::to_string(&minimal_snapshot("plain")).unwrap(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(st_plain, StatusCode::CREATED, "unexpected: {body_plain}");

    // 5. POST /api/scan rejects DELETE/PUT/PATCH/OPTIONS without token (403)
    for method in [Method::PUT, Method::DELETE, Method::PATCH, Method::OPTIONS] {
        let (st_m, _, _) = send_raw(
            &router,
            Request::builder()
                .method(method.clone())
                .uri("/api/snapshot")
                .header(header::HOST, "127.0.0.1:7878")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(
            st_m,
            StatusCode::FORBIDDEN,
            "method {method} without token must be rejected"
        );
    }
}

#[tokio::test]
async fn redteam_upload_wrapped_unsupported_schema_returns_422() {
    let router = build_router(test_state());
    let mut bad_snap = serde_json::to_value(minimal_snapshot("v99")).unwrap();
    bad_snap["schema_version"] = json!(99);

    let (st, _, body) = send_raw(
        &router,
        Request::builder()
            .method(Method::POST)
            .uri("/api/snapshots/upload")
            .header(header::HOST, "127.0.0.1:7878")
            .header(CSRF_TOKEN_HEADER, TEST_TOKEN)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({ "label": "bad-v99.json", "snapshot": bad_snap }).to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY, "body={body}");
    let val: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(val["error"]["code"], "invalid_snapshot");
}

#[tokio::test]
async fn redteam_upload_rejects_oversized_or_control_char_label() {
    let router = build_router(test_state());
    let huge_label = format!("evil\n\x1b[31m{}", "A".repeat(4096));
    let snap = minimal_snapshot("label-test");

    let (st, _, body) = send_raw(
        &router,
        Request::builder()
            .method(Method::POST)
            .uri("/api/snapshots/upload")
            .header(header::HOST, "127.0.0.1:7878")
            .header(CSRF_TOKEN_HEADER, TEST_TOKEN)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({ "label": huge_label, "snapshot": snap }).to_string(),
            ))
            .unwrap(),
    )
    .await;
    // If accepted, stored label must NOT retain raw control characters or unbounded length.
    if st == StatusCode::CREATED {
        let val: Value = serde_json::from_str(&body).unwrap();
        let stored_label = val["label"].as_str().unwrap_or("");
        assert!(
            !stored_label.chars().any(char::is_control) && stored_label.len() <= 256,
            "stored snapshot label must strip control chars and bound length (got len={}, has_ctrl={})",
            stored_label.len(),
            stored_label.chars().any(char::is_control)
        );
    }
}

#[tokio::test]
async fn redteam_asset_serve_rejects_double_encoded_and_backslash_traversal() {
    let router = build_router(test_state());
    for bad in [
        "/assets/%2e%2e/Cargo.toml",
        "/assets/..%5CCargo.toml",
        "/assets/views/..%2f..%2fsrc/lib.rs",
        "/assets/styles.css/",
        "/assets/nonexistent.js",
    ] {
        let (st, _, _) = send_raw(
            &router,
            Request::builder()
                .uri(bad)
                .header(header::HOST, "127.0.0.1:7878")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::NOT_FOUND, "path={bad}");
    }
}
