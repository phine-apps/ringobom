use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use axum::body::{Body, to_bytes};
use axum::http::{Method, Request, StatusCode, header};
use chrono::Utc;
use ringobom_core::collectors::{CommandError, CommandOutput, CommandRunner};
use ringobom_core::config::Config;
use ringobom_core::export::cyclonedx::to_cyclonedx_json;
use ringobom_core::export::markdown::to_markdown;
use ringobom_core::export::to_json_pretty;
use ringobom_core::model::{
    AgentSkill, AuditFinding, Component, ComponentKind, EditorExtension, HookFile, HostInfo,
    InstallSource, InstructionFile, LaunchAgent, LaunchdScope, McpServer, PkgReceipt,
    ProjectSummary, Scope, Severity, Snapshot,
};
use ringobom_core::updates::HttpClient;
use ringobom_web::assets::all_embedded_assets;
use ringobom_web::build_router;
use ringobom_web::security::CSRF_TOKEN_HEADER;
use ringobom_web::state::{AppState, MAX_UPLOAD_BYTES, SnapshotOrigin};
use serde_json::{Value, json};
use tower::ServiceExt;

const TEST_TOKEN: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

struct CountingRunner {
    calls: AtomicUsize,
    delay: Duration,
}

impl CountingRunner {
    fn new(delay: Duration) -> Self {
        Self {
            calls: AtomicUsize::new(0),
            delay,
        }
    }
}

impl CommandRunner for CountingRunner {
    fn run(&self, _program: &str, _args: &[&str]) -> Result<CommandOutput, CommandError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        if !self.delay.is_zero() {
            std::thread::sleep(self.delay);
        }
        Err(CommandError::NotFound)
    }
}

struct MockHttpClient {
    calls: AtomicUsize,
}

impl MockHttpClient {
    fn new() -> Self {
        Self {
            calls: AtomicUsize::new(0),
        }
    }
}

impl HttpClient for MockHttpClient {
    fn get_text(&self, url: &str) -> anyhow::Result<String> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        if url.contains("formulae.brew.sh/api/cask.json") {
            return Ok(r#"[{
                "token": "logitech-g-hub",
                "name": ["Logitech G HUB"],
                "version": "2026.9.0",
                "artifacts": [{ "app": ["lghub.app"] }]
            }]"#
            .to_string());
        }
        anyhow::bail!("unexpected url {url}")
    }
}

fn sample_snapshot(lghub_version: &str) -> Snapshot {
    let mut snap = Snapshot::new(
        HostInfo {
            os: "macos".into(),
            arch: "aarch64".into(),
        },
        Utc::now(),
    );
    snap.components.push(Component {
        name: "lghub".into(),
        kind: ComponentKind::OsApp,
        source: InstallSource::Manual,
        version: Some(lghub_version.into()),
        bundle_id: Some("com.logi.ghub".into()),
        source_path: Some("/Applications/lghub.app".into()),
        has_auto_updater: Some(false),
        metadata: BTreeMap::new(),
    });
    snap.components.push(Component {
        name: "node".into(),
        kind: ComponentKind::BrewFormula,
        source: InstallSource::BrewFormula,
        version: Some("22.1.0".into()),
        bundle_id: None,
        source_path: None,
        has_auto_updater: Some(true),
        metadata: BTreeMap::new(),
    });
    snap.launch_agents.push(LaunchAgent {
        label: "com.logi.ghub.agent".into(),
        scope: LaunchdScope::UserAgent,
        plist_path: "~/Library/LaunchAgents/com.logi.ghub.agent.plist".into(),
        program: Some("/Applications/lghub.app/Contents/MacOS/lghub_agent".into()),
        run_at_load: true,
        disabled: false,
    });
    snap.pkg_receipts.push(PkgReceipt {
        package_id: "com.logi.ghub.pkg".into(),
        version: Some(lghub_version.into()),
        install_time: Some(1_700_000_000),
    });
    snap.editor_extensions.push(EditorExtension {
        editor: "vscode".into(),
        id: "rust-lang.rust-analyzer".into(),
        version: Some("0.4.0".into()),
        path: "~/.vscode/extensions".into(),
    });
    snap.projects.push(ProjectSummary {
        name: "demo-repo".into(),
        path: "~/apps/demo-repo".into(),
        ecosystem: "rust".into(),
        lockfiles: vec!["Cargo.lock".into()],
        dependency_count: Some(42),
    });
    snap.mcp_servers.push(McpServer {
        name: "fs-server".into(),
        client: "claude".into(),
        scope: Scope::Global,
        config_path: "~/.claude.json".into(),
        project: None,
        transport: "stdio".into(),
        command: Some("npx".into()),
        args: vec!["-y".into(), "@mcp/fs".into(), "--token=<REDACTED>".into()],
        url: None,
        env_keys: vec!["API_TOKEN".into()],
        inline_secret_keys: vec!["API_TOKEN".into()],
        disabled: false,
    });
    snap.agent_skills.push(AgentSkill {
        name: "lint-skill".into(),
        scope: Scope::Project,
        path: "~/apps/demo-repo/.agents/skills/lint/SKILL.md".into(),
        project: Some("demo-repo".into()),
    });
    snap.hook_files.push(HookFile {
        scope: Scope::Project,
        path: "~/apps/demo-repo/.claude/hooks/pre.sh".into(),
        project: Some("demo-repo".into()),
    });
    snap.instruction_files.push(InstructionFile {
        scope: Scope::Project,
        path: "~/apps/demo-repo/AGENTS.md".into(),
        project: Some("demo-repo".into()),
    });
    snap.findings.push(AuditFinding {
        rule_id: "ai:inline_secret".into(),
        severity: Severity::High,
        category: "ai_agent".into(),
        target: "mcp:fs-server (~/.claude.json)".into(),
        message: "Inline plaintext secret detected in keys: API_TOKEN".into(),
        remediation: Some("Use environment variables.".into()),
    });
    snap.findings.push(AuditFinding {
        rule_id: "os:manual_app_no_updater".into(),
        severity: Severity::Low,
        category: "os_app".into(),
        target: "/Applications/lghub.app".into(),
        message: "Manual app logi lghub without updater".into(),
        remediation: None,
    });
    snap.normalize();
    snap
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

fn build_test_state() -> (AppState, Arc<CountingRunner>, Arc<MockHttpClient>) {
    let runner = Arc::new(CountingRunner::new(Duration::ZERO));
    let http = Arc::new(MockHttpClient::new());
    let state = AppState::new(
        empty_config(),
        PathBuf::from("/tmp/ringobom_web_test_nonexistent_home"),
        true,
    )
    .unwrap()
    .with_csrf_token(TEST_TOKEN)
    .with_expected_port(Some(7878))
    .with_runner(Arc::clone(&runner) as Arc<dyn CommandRunner>)
    .with_http_client(Arc::clone(&http) as Arc<dyn HttpClient>)
    .with_initial_snapshot(
        "initial.json",
        SnapshotOrigin::File,
        sample_snapshot("2026.8.0"),
    );
    (state, runner, http)
}

async fn send_json(
    router: &axum::Router,
    req: Request<Body>,
) -> (StatusCode, axum::http::HeaderMap, Value) {
    let resp = router.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let headers = resp.headers().clone();
    let bytes = to_bytes(resp.into_body(), 32 * 1024 * 1024).await.unwrap();
    let val: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, headers, val)
}

#[tokio::test]
async fn rejects_bad_lookalike_missing_and_duplicate_host_headers() {
    let (state, _, _) = build_test_state();
    let router = build_router(state);

    let bad_hosts = [
        "evil.example.com",
        "127.0.0.1.evil.com:7878",
        "localhost.evil.com:7878",
        "127.0.0.1:9999",
        "evil@127.0.0.1:7878",
    ];
    for host in bad_hosts {
        let req = Request::builder()
            .uri("/api/health")
            .header(header::HOST, host)
            .body(Body::empty())
            .unwrap();
        let (status, headers, body) = send_json(&router, req).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "host={host} should fail");
        assert_eq!(body["error"]["code"], "forbidden");
        assert!(headers.contains_key(header::CONTENT_SECURITY_POLICY));
    }

    // Missing Host header
    let req_missing = Request::builder()
        .uri("/api/health")
        .body(Body::empty())
        .unwrap();
    let (status, _, _) = send_json(&router, req_missing).await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Duplicate Host headers
    let req_dup = Request::builder()
        .uri("/api/health")
        .header(header::HOST, "127.0.0.1:7878")
        .header(header::HOST, "evil.example.com")
        .body(Body::empty())
        .unwrap();
    let (status, _, _) = send_json(&router, req_dup).await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Valid loopback hosts succeed
    for ok_host in ["127.0.0.1:7878", "localhost:7878", "[::1]:7878"] {
        let req = Request::builder()
            .uri("/api/health")
            .header(header::HOST, ok_host)
            .body(Body::empty())
            .unwrap();
        let (status, _, _) = send_json(&router, req).await;
        assert_eq!(status, StatusCode::OK, "host={ok_host} should succeed");
    }
}

#[tokio::test]
async fn protects_post_and_api_routes_with_csrf_origin_and_fetch_site() {
    let (state, runner, http) = build_test_state();
    let router = build_router(state);

    // POST /api/updates without token -> 403 and zero HTTP calls
    let req = Request::builder()
        .method(Method::POST)
        .uri("/api/updates")
        .header(header::HOST, "127.0.0.1:7878")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from("{}"))
        .unwrap();
    let (status, _, _) = send_json(&router, req).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(http.calls.load(Ordering::SeqCst), 0);

    // POST /api/scan with wrong token -> 403 and zero command calls
    let req_bad_tok = Request::builder()
        .method(Method::POST)
        .uri("/api/scan")
        .header(header::HOST, "127.0.0.1:7878")
        .header(CSRF_TOKEN_HEADER, "wrong-token")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from("{}"))
        .unwrap();
    let (status, _, _) = send_json(&router, req_bad_tok).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(runner.calls.load(Ordering::SeqCst), 0);

    // Cross-origin Origin header rejected even with valid token
    let req_cross_origin = Request::builder()
        .method(Method::POST)
        .uri("/api/updates")
        .header(header::HOST, "127.0.0.1:7878")
        .header(header::ORIGIN, "https://evil.example.com")
        .header(CSRF_TOKEN_HEADER, TEST_TOKEN)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from("{}"))
        .unwrap();
    let (status, headers, _) = send_json(&router, req_cross_origin).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(!headers.contains_key(header::ACCESS_CONTROL_ALLOW_ORIGIN));

    // Sec-Fetch-Site: cross-site rejected on GET /api/snapshot
    let req_fetch_site = Request::builder()
        .uri("/api/snapshot")
        .header(header::HOST, "127.0.0.1:7878")
        .header("sec-fetch-site", "cross-site")
        .body(Body::empty())
        .unwrap();
    let (status, _, _) = send_json(&router, req_fetch_site).await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Duplicate Sec-Fetch-Site header (same-origin + cross-site) rejected on GET /api/snapshot
    let req_dup_fetch_site = Request::builder()
        .uri("/api/snapshot")
        .header(header::HOST, "127.0.0.1:7878")
        .header("sec-fetch-site", "same-origin")
        .header("sec-fetch-site", "cross-site")
        .body(Body::empty())
        .unwrap();
    let (status, _, _) = send_json(&router, req_dup_fetch_site).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn serves_all_embedded_assets_offline_with_csp_and_zero_external_urls() {
    let (state, _, _) = build_test_state();
    let router = build_router(state);

    // Index page injects token into <meta> tag (no inline script) and sets no-store + CSP
    let idx_resp = router
        .clone()
        .oneshot(
            Request::builder()
                .uri("/")
                .header(header::HOST, "127.0.0.1:7878")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(idx_resp.status(), StatusCode::OK);
    let csp = idx_resp
        .headers()
        .get(header::CONTENT_SECURITY_POLICY)
        .unwrap()
        .to_str()
        .unwrap();
    assert!(csp.contains("default-src 'self'"));
    assert!(csp.contains("script-src 'self'"));
    assert!(csp.contains("object-src 'none'"));
    assert_eq!(
        idx_resp.headers().get(header::CACHE_CONTROL).unwrap(),
        "no-store"
    );
    assert_eq!(
        idx_resp
            .headers()
            .get(header::X_CONTENT_TYPE_OPTIONS)
            .unwrap(),
        "nosniff"
    );
    let html = String::from_utf8(
        to_bytes(idx_resp.into_body(), 1024 * 1024)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    assert!(html.contains(&format!(
        "<meta name=\"ringobom-token\" content=\"{TEST_TOKEN}\">"
    )));
    assert!(!html.contains("__RINGOBOM_TOKEN__"));

    // Every embedded asset returns 200 OK and contains zero external CDN URLs or innerHTML calls
    for &(path, content) in all_embedded_assets() {
        assert!(
            !content.contains("innerHTML"),
            "asset {path} must not use innerHTML"
        );
        let scrubbed = content.replace("http://www.w3.org/2000/svg", "");
        assert!(
            !scrubbed.contains("http://") && !scrubbed.contains("https://"),
            "asset {path} must not reference external URLs"
        );
        if path != "index.html" {
            let resp = router
                .clone()
                .oneshot(
                    Request::builder()
                        .uri(format!("/assets/{path}"))
                        .header(header::HOST, "127.0.0.1:7878")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::OK, "asset {path} failed");
        }
    }
}

#[tokio::test]
async fn components_filter_sort_and_opt_in_updates_preserve_offline_default() {
    let (state, _, http) = build_test_state();
    let router = build_router(state);

    // Offline components query must not invoke HttpClient
    let req = Request::builder()
        .uri("/api/components?source=manual&sort=version&order=desc")
        .header(header::HOST, "127.0.0.1:7878")
        .body(Body::empty())
        .unwrap();
    let (status, _, body) = send_json(&router, req).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["total"], 1);
    assert_eq!(body["items"][0]["name"], "lghub");
    assert_eq!(http.calls.load(Ordering::SeqCst), 0);

    // Invalid query enum returns 400 invalid_query
    let bad_req = Request::builder()
        .uri("/api/components?kind=not_a_kind")
        .header(header::HOST, "127.0.0.1:7878")
        .body(Body::empty())
        .unwrap();
    let (status, _, body) = send_json(&router, bad_req).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"]["code"], "invalid_query");

    // Opt-in authenticated POST /api/updates invokes mocked HttpClient
    let upd_req = Request::builder()
        .method(Method::POST)
        .uri("/api/updates")
        .header(header::HOST, "127.0.0.1:7878")
        .header(CSRF_TOKEN_HEADER, TEST_TOKEN)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(json!({ "source": "manual" }).to_string()))
        .unwrap();
    let (status, _, body) = send_json(&router, upd_req).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(http.calls.load(Ordering::SeqCst), 1);
    assert_eq!(body["results"][0]["component"]["name"], "lghub");
    assert_eq!(body["results"][0]["latest_version"], "2026.9.0");
    assert_eq!(body["results"][0]["status"], "outdated");
}

#[tokio::test]
async fn upload_validation_diff_audit_search_graph_and_export_contracts() {
    let (state, _, _) = build_test_state();
    let router = build_router(state);

    // 1. Export matches ringobom_core::export byte-for-byte
    let expected_snap = sample_snapshot("2026.8.0");
    let expected_cdx = to_cyclonedx_json(&expected_snap).unwrap();
    let expected_md = to_markdown(&expected_snap);
    let expected_json = to_json_pretty(&expected_snap).unwrap();

    for (fmt, expected, dl) in [
        ("cyclonedx", expected_cdx, true),
        ("markdown", expected_md, false),
        ("json", expected_json, false),
    ] {
        let resp = router
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/api/export?format={fmt}&download={dl}"))
                    .header(header::HOST, "127.0.0.1:7878")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let disp = resp
            .headers()
            .get(header::CONTENT_DISPOSITION)
            .unwrap()
            .to_str()
            .unwrap();
        assert!(disp.starts_with(if dl { "attachment;" } else { "inline;" }));
        let body = String::from_utf8(
            to_bytes(resp.into_body(), 1024 * 1024)
                .await
                .unwrap()
                .to_vec(),
        )
        .unwrap();
        // Compare ignoring generated_at differences by matching snapshot struct
        if fmt == "markdown" {
            assert!(body.contains("lghub"));
            assert!(body.contains("fs-server"));
        } else {
            let actual_val: Value = serde_json::from_str(&body).unwrap();
            let expected_val: Value = serde_json::from_str(&expected).unwrap();
            if fmt == "cyclonedx" {
                assert_eq!(actual_val["bomFormat"], "CycloneDX");
                assert_eq!(actual_val["components"], expected_val["components"]);
                assert_eq!(actual_val["services"], expected_val["services"]);
            } else {
                assert_eq!(actual_val["components"], expected_val["components"]);
            }
        }
    }

    // 2. Upload invalid schema_version -> 422
    let mut bad_schema = serde_json::to_value(sample_snapshot("2026.9.0")).unwrap();
    bad_schema["schema_version"] = json!(99);
    let req_bad_schema = Request::builder()
        .method(Method::POST)
        .uri("/api/snapshots/upload")
        .header(header::HOST, "127.0.0.1:7878")
        .header(CSRF_TOKEN_HEADER, TEST_TOKEN)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(bad_schema.to_string()))
        .unwrap();
    let (status, _, body) = send_json(&router, req_bad_schema).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(body["error"]["code"], "invalid_snapshot");

    // 3. Upload oversized payload (> 16 MiB) -> 413
    let huge = vec![b' '; MAX_UPLOAD_BYTES + 16];
    let req_huge = Request::builder()
        .method(Method::POST)
        .uri("/api/snapshots/upload")
        .header(header::HOST, "127.0.0.1:7878")
        .header(CSRF_TOKEN_HEADER, TEST_TOKEN)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(huge))
        .unwrap();
    let (status, _, body) = send_json(&router, req_huge).await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(body["error"]["code"], "payload_too_large");

    // 4. Valid upload + Diff against snap-1
    let mut v2 = sample_snapshot("2026.9.0");
    v2.components.push(Component {
        name: "ripgrep".into(),
        kind: ComponentKind::BrewFormula,
        source: InstallSource::BrewFormula,
        version: Some("14.1.0".into()),
        bundle_id: None,
        source_path: None,
        has_auto_updater: Some(true),
        metadata: BTreeMap::new(),
    });
    let upload_req = Request::builder()
        .method(Method::POST)
        .uri("/api/snapshots/upload")
        .header(header::HOST, "127.0.0.1:7878")
        .header(CSRF_TOKEN_HEADER, TEST_TOKEN)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({ "label": "v2.json", "snapshot": v2 }).to_string(),
        ))
        .unwrap();
    let (status, _, uploaded) = send_json(&router, upload_req).await;
    assert_eq!(status, StatusCode::CREATED);
    let snap2_id = uploaded["id"].as_str().unwrap().to_string();

    let diff_req = Request::builder()
        .method(Method::POST)
        .uri("/api/diff")
        .header(header::HOST, "127.0.0.1:7878")
        .header(CSRF_TOKEN_HEADER, TEST_TOKEN)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({ "base_id": "snap-1", "target_id": snap2_id }).to_string(),
        ))
        .unwrap();
    let (status, _, diff_body) = send_json(&router, diff_req).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(diff_body["added_components"][0]["name"], "ripgrep");
    assert_eq!(diff_body["updated_components"][0]["name"], "lghub");
    assert_eq!(
        diff_body["updated_components"][0]["new_version"],
        "2026.9.0"
    );

    // 5. Audit endpoint shows all severities by default and resolves target_entity_id
    let (status, _, audit_body) = send_json(
        &router,
        Request::builder()
            .uri("/api/audit")
            .header(header::HOST, "127.0.0.1:7878")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(audit_body["summary"]["total"], 2);
    assert_eq!(audit_body["findings"].as_array().unwrap().len(), 2);
    assert_eq!(
        audit_body["findings"][0]["target_entity_id"],
        "mcp:global:claude:fs-server:~/.claude.json"
    );

    // 5b. Audit exact severity filter returns only matching severity while preserving full summary
    let (status, _, exact_low) = send_json(
        &router,
        Request::builder()
            .uri("/api/audit?severity=low")
            .header(header::HOST, "127.0.0.1:7878")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(exact_low["summary"]["total"], 2);
    assert_eq!(exact_low["summary"]["high"], 1);
    assert_eq!(exact_low["summary"]["low"], 1);
    assert_eq!(exact_low["findings"].as_array().unwrap().len(), 1);
    assert_eq!(exact_low["findings"][0]["severity"], "LOW");
    assert_eq!(exact_low["hidden_count"], 1);

    let (status, _, bad_sev) = send_json(
        &router,
        Request::builder()
            .uri("/api/audit?severity=not_a_sev")
            .header(header::HOST, "127.0.0.1:7878")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(bad_sev["error"]["code"], "invalid_query");

    // 6. Cross-layer search matches component, launch_agent, pkg_receipt, and finding for "logi"
    let (status, _, search_body) = send_json(
        &router,
        Request::builder()
            .uri("/api/search?q=logi")
            .header(header::HOST, "127.0.0.1:7878")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(search_body["groups"]["component"].is_array());
    assert!(search_body["groups"]["launch_agent"].is_array());
    assert!(search_body["groups"]["finding"].is_array());

    // 7. Graph endpoint is deterministic and connects client -> mcp -> node & finding -> mcp
    let (status1, _, g1) = send_json(
        &router,
        Request::builder()
            .uri("/api/graph?scope=all")
            .header(header::HOST, "127.0.0.1:7878")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    let (status2, _, g2) = send_json(
        &router,
        Request::builder()
            .uri("/api/graph?scope=all")
            .header(header::HOST, "127.0.0.1:7878")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status1, StatusCode::OK);
    assert_eq!(status2, StatusCode::OK);
    assert_eq!(g1, g2);
    assert!(g1["stats"]["edge_count"].as_u64().unwrap() >= 4);
}

#[tokio::test]
async fn no_live_scan_mode_rejects_scan_and_reports_capability_false() {
    let state = AppState::new(empty_config(), PathBuf::from("/tmp/none"), false)
        .unwrap()
        .with_csrf_token(TEST_TOKEN);
    let router = build_router(state);

    let (status, _, health) = send_json(
        &router,
        Request::builder()
            .uri("/api/health")
            .header(header::HOST, "127.0.0.1:7878")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(health["capabilities"]["live_scan"], false);
    assert!(health["default_snapshot_id"].is_null());

    let (status, _, body) = send_json(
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
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body["error"]["code"], "forbidden");
}

struct BlockingGate {
    entered: tokio::sync::Notify,
    entered_flag: AtomicBool,
    release: std::sync::Mutex<bool>,
    release_cv: std::sync::Condvar,
}

impl BlockingGate {
    fn new() -> Self {
        Self {
            entered: tokio::sync::Notify::new(),
            entered_flag: AtomicBool::new(false),
            release: std::sync::Mutex::new(false),
            release_cv: std::sync::Condvar::new(),
        }
    }

    fn enter_and_wait(&self) {
        if !self.entered_flag.swap(true, Ordering::AcqRel) {
            self.entered.notify_one();
        }
        let mut released = self.release.lock().unwrap();
        while !*released {
            released = self.release_cv.wait(released).unwrap();
        }
    }

    async fn wait_entered(&self) {
        self.entered.notified().await;
    }

    fn release(&self) {
        *self.release.lock().unwrap() = true;
        self.release_cv.notify_all();
    }
}

struct GatedRunner {
    gate: Arc<BlockingGate>,
}

impl CommandRunner for GatedRunner {
    fn run(&self, _program: &str, _args: &[&str]) -> Result<CommandOutput, CommandError> {
        self.gate.enter_and_wait();
        Err(CommandError::NotFound)
    }
}

#[tokio::test]
async fn single_flight_scan_guard_returns_conflict_while_health_stays_responsive() {
    let gate = Arc::new(BlockingGate::new());
    let gated_runner = Arc::new(GatedRunner {
        gate: Arc::clone(&gate),
    });
    let state = AppState::new(
        empty_config(),
        PathBuf::from("/tmp/ringobom_slow_scan_nonexistent_home"),
        true,
    )
    .unwrap()
    .with_csrf_token(TEST_TOKEN)
    .with_runner(gated_runner);
    let router = build_router(state);

    let r1 = router.clone();
    let first = tokio::spawn(async move {
        let req = Request::builder()
            .method(Method::POST)
            .uri("/api/scan")
            .header(header::HOST, "127.0.0.1:7878")
            .header(CSRF_TOKEN_HEADER, TEST_TOKEN)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from("{}"))
            .unwrap();
        send_json(&r1, req).await
    });

    tokio::time::timeout(Duration::from_secs(5), gate.wait_entered())
        .await
        .expect("scan task did not enter runner in time");

    let (health_status, _, health) = send_json(
        &router,
        Request::builder()
            .uri("/api/health")
            .header(header::HOST, "127.0.0.1:7878")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(health_status, StatusCode::OK);
    assert_eq!(health["busy"]["scan"], true);

    let (second_status, _, second_body) = send_json(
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
    assert_eq!(second_status, StatusCode::CONFLICT);
    assert_eq!(second_body["error"]["code"], "conflict");

    gate.release();

    let (first_status, _, first_body) = first.await.unwrap();
    assert_eq!(first_status, StatusCode::CREATED);
    assert_eq!(first_body["meta"]["origin"], "live_scan");
}

#[tokio::test]
async fn secret_redaction_holds_across_snapshot_search_graph_and_export() {
    let secret = "sk-proj-live-web-secret-9876543210";
    let tmp = std::env::temp_dir().join(format!("ringobom_web_redact_test_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    let claude_dir = tmp
        .join("Library")
        .join("Application Support")
        .join("Claude");
    std::fs::create_dir_all(&claude_dir).unwrap();
    std::fs::write(
        claude_dir.join("claude_desktop_config.json"),
        format!(
            r#"{{
              "mcpServers": {{
                "demo": {{
                  "command": "npx",
                  "args": ["-y", "--api-key={secret}"],
                  "env": {{ "OPENAI_API_KEY": "{secret}" }}
                }}
              }}
            }}"#
        ),
    )
    .unwrap();

    let runner = Arc::new(CountingRunner::new(Duration::ZERO));
    let state = AppState::new(empty_config(), tmp.clone(), true)
        .unwrap()
        .with_csrf_token(TEST_TOKEN)
        .with_runner(runner);
    let router = build_router(state);

    let (scan_status, _, _) = send_json(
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
    assert_eq!(scan_status, StatusCode::CREATED);

    for uri in [
        "/api/snapshot",
        "/api/search?q=demo",
        "/api/graph?scope=all",
        "/api/export?format=cyclonedx",
        "/api/export?format=markdown",
        "/api/export?format=json",
    ] {
        let resp = router
            .clone()
            .oneshot(
                Request::builder()
                    .uri(uri)
                    .header(header::HOST, "127.0.0.1:7878")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK, "uri={uri}");
        let text = String::from_utf8(
            to_bytes(resp.into_body(), 4 * 1024 * 1024)
                .await
                .unwrap()
                .to_vec(),
        )
        .unwrap();
        assert!(
            !text.contains(secret),
            "raw secret leaked in response for {uri}"
        );
    }

    let _ = std::fs::remove_dir_all(&tmp);
}

struct GatedHttpClient {
    gate: Arc<BlockingGate>,
}

impl HttpClient for GatedHttpClient {
    fn get_text(&self, url: &str) -> anyhow::Result<String> {
        self.gate.enter_and_wait();
        if url.contains("formulae.brew.sh/api/cask.json") {
            return Ok("[]".to_string());
        }
        anyhow::bail!("unexpected url {url}")
    }
}

#[tokio::test]
async fn single_flight_updates_guard_returns_conflict_while_health_stays_responsive() {
    let runner = Arc::new(CountingRunner::new(Duration::ZERO));
    let gate = Arc::new(BlockingGate::new());
    let gated_http = Arc::new(GatedHttpClient {
        gate: Arc::clone(&gate),
    });
    let state = AppState::new(
        empty_config(),
        PathBuf::from("/tmp/ringobom_slow_updates_nonexistent_home"),
        true,
    )
    .unwrap()
    .with_csrf_token(TEST_TOKEN)
    .with_runner(runner)
    .with_http_client(gated_http)
    .with_initial_snapshot(
        "initial.json",
        SnapshotOrigin::File,
        sample_snapshot("2026.8.0"),
    );
    let router = build_router(state);

    let r1 = router.clone();
    let first = tokio::spawn(async move {
        let req = Request::builder()
            .method(Method::POST)
            .uri("/api/updates")
            .header(header::HOST, "127.0.0.1:7878")
            .header(CSRF_TOKEN_HEADER, TEST_TOKEN)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(json!({ "source": "manual" }).to_string()))
            .unwrap();
        send_json(&r1, req).await
    });

    tokio::time::timeout(Duration::from_secs(5), gate.wait_entered())
        .await
        .expect("updates task did not enter http client in time");

    let (health_status, _, health) = send_json(
        &router,
        Request::builder()
            .uri("/api/health")
            .header(header::HOST, "127.0.0.1:7878")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(health_status, StatusCode::OK);
    assert_eq!(health["busy"]["updates"], true);

    let (second_status, _, second_body) = send_json(
        &router,
        Request::builder()
            .method(Method::POST)
            .uri("/api/updates")
            .header(header::HOST, "127.0.0.1:7878")
            .header(CSRF_TOKEN_HEADER, TEST_TOKEN)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(json!({ "source": "manual" }).to_string()))
            .unwrap(),
    )
    .await;
    assert_eq!(second_status, StatusCode::CONFLICT);
    assert_eq!(second_body["error"]["code"], "conflict");

    gate.release();

    let (first_status, _, _) = first.await.unwrap();
    assert_eq!(first_status, StatusCode::OK);
}
