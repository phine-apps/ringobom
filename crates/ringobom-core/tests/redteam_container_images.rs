use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

use chrono::Utc;
use ringobom_core::audit::resolve_finding_target_id;
use ringobom_core::collectors::container_image::ContainerImageCollector;
use ringobom_core::collectors::{
    Collector, CollectorContext, CommandError, CommandOutput, CommandRunner,
};
use ringobom_core::config::Config;
use ringobom_core::diff::diff_snapshots;
use ringobom_core::export::to_json_pretty;
use ringobom_core::model::{
    AuditFinding, Component, ComponentKind, HostInfo, InstallSource, ProjectSummary, Severity,
    Snapshot,
};
use ringobom_core::run_scan_with_runner;
use ringobom_core::scanners::{ScanOutcome, scan_container_image_cves};

#[test]
fn redteam_trivy_image_blocks_cli_flag_injection_and_uses_double_dash() {
    struct GuardRunner {
        invocations: AtomicUsize,
    }

    impl CommandRunner for GuardRunner {
        fn run(&self, program: &str, args: &[&str]) -> Result<CommandOutput, CommandError> {
            self.invocations.fetch_add(1, Ordering::SeqCst);
            assert_eq!(program, "trivy");
            let sep_idx = args
                .iter()
                .position(|a| *a == "--")
                .expect("trivy image must pass '--' before image_ref");
            assert_eq!(sep_idx + 2, args.len(), "image_ref must follow '--'");
            Ok(CommandOutput {
                status_code: 0,
                stdout: r#"{"Results":[]}"#.to_string(),
                stderr: String::new(),
            })
        }
    }

    let runner = GuardRunner {
        invocations: AtomicUsize::new(0),
    };

    for malicious in [
        "-f",
        "--config=/etc/passwd",
        "--skip-db-update",
        "nginx:latest\n--format=table",
        "nginx:latest --severity=LOW",
        "",
    ] {
        let res = scan_container_image_cves(&runner, malicious, "docker", Severity::High);
        assert!(
            matches!(res, ScanOutcome::ProjectError(_)),
            "expected ProjectError for malicious image_ref '{malicious}', got {res:?}"
        );
    }

    // Unsupported image_src must also be rejected before invoking trivy.
    let bad_src = scan_container_image_cves(&runner, "nginx:1.27", "remote", Severity::High);
    assert!(matches!(bad_src, ScanOutcome::ProjectError(_)));
    assert_eq!(
        runner.invocations.load(Ordering::SeqCst),
        0,
        "trivy must never be invoked for rejected refs or sources"
    );

    // Legitimate ref passes and uses `--` separator.
    let ok = scan_container_image_cves(&runner, "postgres:16-alpine", "docker", Severity::High);
    assert!(matches!(ok, ScanOutcome::Findings(_)));
    assert_eq!(runner.invocations.load(Ordering::SeqCst), 1);
}

#[test]
fn redteam_runtime_stderr_redacts_secrets_and_strips_ansi_escapes() {
    struct SecretStderrRunner;

    impl CommandRunner for SecretStderrRunner {
        fn run(&self, program: &str, _args: &[&str]) -> Result<CommandOutput, CommandError> {
            match program {
                "docker" => Ok(CommandOutput {
                    status_code: 1,
                    stdout: String::new(),
                    stderr: "\x1b[31merror\x1b[0m connecting to https://admin:supersecret99@docker.internal:2376/v1?token=ghp_1234567890abcdef via /Users/alice/.docker/config.json\n"
                        .to_string(),
                }),
                "podman" => Ok(CommandOutput {
                    status_code: 125,
                    stdout: String::new(),
                    stderr: "Error: Authorization: Bearer sk-proj-topsecret9876543210 failed\n"
                        .to_string(),
                }),
                _ => Err(CommandError::NotFound),
            }
        }
    }

    let cfg = Config::default();
    let ctx = CollectorContext {
        config: &cfg,
        home_dir: PathBuf::from("/Users/alice"),
        runner: &SecretStderrRunner,
    };
    let mut snap = Snapshot::new(HostInfo::default(), Utc::now());
    ContainerImageCollector.collect(&ctx, &mut snap).unwrap();

    let json = to_json_pretty(&snap).unwrap();
    assert!(
        !json.contains("supersecret99"),
        "URL password leaked: {json}"
    );
    assert!(
        !json.contains("ghp_1234567890abcdef"),
        "query token leaked: {json}"
    );
    assert!(
        !json.contains("sk-proj-topsecret9876543210"),
        "bearer token leaked: {json}"
    );
    assert!(!json.contains("\x1b["), "ANSI escape leaked: {json}");
    assert!(
        !json.contains("/Users/alice"),
        "raw home path leaked in warning: {json}"
    );
    assert!(json.contains("<REDACTED>"));
}

#[test]
fn redteam_container_cve_not_shadowed_by_same_named_project_and_handles_ambiguity() {
    let mut snap = Snapshot::new(HostInfo::default(), Utc::now());
    snap.projects.push(ProjectSummary {
        name: "postgres".to_string(),
        path: "~/apps/postgres".to_string(),
        ecosystem: "rust-cargo".to_string(),
        lockfiles: vec!["Cargo.lock".to_string()],
        dependency_count: None,
    });
    snap.components.push(Component {
        name: "postgres".to_string(),
        kind: ComponentKind::ContainerImage,
        source: InstallSource::Docker,
        version: Some("16-alpine".to_string()),
        bundle_id: None,
        source_path: Some("postgres:16-alpine".to_string()),
        has_auto_updater: None,
        metadata: BTreeMap::new(),
    });
    // Same repo:tag present in both Docker and Podman -> ambiguous CVE target.
    for src in [InstallSource::Docker, InstallSource::Podman] {
        snap.components.push(Component {
            name: "nginx".to_string(),
            kind: ComponentKind::ContainerImage,
            source: src,
            version: Some("1.27".to_string()),
            bundle_id: None,
            source_path: Some("nginx:1.27".to_string()),
            has_auto_updater: None,
            metadata: BTreeMap::new(),
        });
    }

    let container_cve = AuditFinding {
        rule_id: "cve:CVE-2026-1000".to_string(),
        severity: Severity::Critical,
        category: "vulnerability".to_string(),
        target: "postgres:16-alpine:openssl (alpine 3.20)".to_string(),
        message: "openssl vuln".to_string(),
        remediation: None,
    };
    assert_eq!(
        resolve_finding_target_id(&snap, &container_cve).as_deref(),
        Some("component:container_image:docker:postgres:postgres:16-alpine")
    );

    let project_cve = AuditFinding {
        rule_id: "cve:CVE-2026-2000".to_string(),
        severity: Severity::High,
        category: "vulnerability".to_string(),
        target: "postgres:serde (Cargo.lock)".to_string(),
        message: "serde vuln".to_string(),
        remediation: None,
    };
    assert_eq!(
        resolve_finding_target_id(&snap, &project_cve).as_deref(),
        Some("project:~/apps/postgres")
    );

    let ambiguous_cve = AuditFinding {
        rule_id: "cve:CVE-2026-3000".to_string(),
        severity: Severity::High,
        category: "vulnerability".to_string(),
        target: "nginx:1.27:zlib (debian 12)".to_string(),
        message: "zlib vuln".to_string(),
        remediation: None,
    };
    assert_eq!(resolve_finding_target_id(&snap, &ambiguous_cve), None);
}

#[test]
fn redteam_partial_malformed_docker_ndjson_keeps_valid_images() {
    let mixed = concat!(
        "WARNING: experimental CLI feature enabled\n",
        r#"{"ID":"sha256:111111111111","Repository":"redis","Tag":"7-alpine","Digest":"sha256:cccc","Size":"40MB","CreatedAt":"2026-12-01"}"#,
        "\n",
        "{truncated json\n"
    );

    let (items, skipped) =
        ContainerImageCollector::parse_docker_ndjson_with_warnings(mixed).unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].name, "redis");
    assert_eq!(skipped, 2);

    // Completely corrupted output still fails.
    assert!(ContainerImageCollector::parse_docker_ndjson("not json at all\nstill bad").is_err());
}

#[test]
fn redteam_duplicate_image_refs_trigger_single_trivy_invocation() {
    struct CountingRunner {
        trivy_calls: AtomicUsize,
    }

    impl CommandRunner for CountingRunner {
        fn run(&self, program: &str, args: &[&str]) -> Result<CommandOutput, CommandError> {
            match (program, args) {
                ("docker", ["images", ..]) => Ok(CommandOutput {
                    status_code: 0,
                    stdout: concat!(
                        r#"{"ID":"sha256:111111111111","Repository":"alpine","Tag":"3.20","Digest":"sha256:aaaa","Size":"8MB","CreatedAt":""}"#,
                        "\n",
                        r#"{"ID":"sha256:111111111111","Repository":"alpine","Tag":"3.20","Digest":"sha256:aaaa","Size":"8MB","CreatedAt":""}"#,
                        "\n"
                    )
                    .to_string(),
                    stderr: String::new(),
                }),
                ("trivy", ["image", ..]) => {
                    self.trivy_calls.fetch_add(1, Ordering::SeqCst);
                    Ok(CommandOutput {
                        status_code: 0,
                        stdout: r#"{"Results":[]}"#.to_string(),
                        stderr: String::new(),
                    })
                }
                _ => Err(CommandError::NotFound),
            }
        }
    }

    let runner = CountingRunner {
        trivy_calls: AtomicUsize::new(0),
    };
    let cfg = Config {
        project_roots: vec![],
        app_dirs: vec![],
        launch_agent_dirs: vec![],
        binary_dirs: vec![],
        with_cve: true,
        ai_clients_override: None,
        editors_override: None,
        ..Config::default()
    };

    let snap = run_scan_with_runner(
        &cfg,
        PathBuf::from("/tmp/ringobom_redteam_dedup_home"),
        &runner,
    )
    .unwrap();
    assert_eq!(
        runner.trivy_calls.load(Ordering::SeqCst),
        1,
        "duplicate image_ref must only invoke trivy image once"
    );
    assert_eq!(
        snap.components
            .iter()
            .filter(|c| c.kind == ComponentKind::ContainerImage)
            .count(),
        1
    );
}

#[test]
fn redteam_diff_detects_digest_drift_on_mutable_latest_tag() {
    let mut old_meta = BTreeMap::new();
    old_meta.insert("digest".to_string(), "sha256:111111111111aaaa".to_string());
    let mut new_meta = BTreeMap::new();
    new_meta.insert("digest".to_string(), "sha256:222222222222bbbb".to_string());

    let mut old = Snapshot::new(HostInfo::default(), Utc::now());
    old.components.push(Component {
        name: "nginx".to_string(),
        kind: ComponentKind::ContainerImage,
        source: InstallSource::Docker,
        version: Some("latest".to_string()),
        bundle_id: None,
        source_path: Some("nginx:latest".to_string()),
        has_auto_updater: None,
        metadata: old_meta,
    });

    let mut new = Snapshot::new(HostInfo::default(), Utc::now());
    new.components.push(Component {
        name: "nginx".to_string(),
        kind: ComponentKind::ContainerImage,
        source: InstallSource::Docker,
        version: Some("latest".to_string()),
        bundle_id: None,
        source_path: Some("nginx:latest".to_string()),
        has_auto_updater: None,
        metadata: new_meta,
    });

    let diff = diff_snapshots(&old, &new);
    assert_eq!(diff.updated_components.len(), 1);
    assert_eq!(diff.updated_components[0].name, "nginx");
    assert_ne!(
        diff.updated_components[0].old_version,
        diff.updated_components[0].new_version
    );
}

#[test]
fn redteam_podman_repo_digests_fallback_and_control_char_sanitization() {
    let json = r#"[
      {
        "Id": "abcdef1234567890",
        "Names": ["docker.io/library/busybox:1.36\n\u001b[31m"],
        "RepoDigests": ["docker.io/library/busybox@sha256:999988887777"],
        "Size": 4200000
      }
    ]"#;

    let items = ContainerImageCollector::parse_podman_json(json).unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].name, "docker.io/library/busybox");
    assert_eq!(items[0].version.as_deref(), Some("1.36"));
    assert_eq!(
        items[0].metadata.get("digest").map(String::as_str),
        Some("sha256:999988887777")
    );
    assert!(!items[0].source_path.as_deref().unwrap().contains('\x1b'));
    assert!(!items[0].source_path.as_deref().unwrap().contains('\n'));
}
