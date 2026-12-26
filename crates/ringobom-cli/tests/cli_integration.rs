use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

use chrono::Utc;
use ringobom_core::export::to_json_pretty;
use ringobom_core::model::{
    AuditFinding, Component, ComponentKind, HostInfo, InstallSource, McpServer, Scope, Severity,
    Snapshot,
};

fn unique_temp_dir(prefix: &str) -> PathBuf {
    static COUNTER: AtomicUsize = AtomicUsize::new(0);
    let id = COUNTER.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!("{prefix}_{}_{}", std::process::id(), id))
}

fn bin_path() -> &'static str {
    env!("CARGO_BIN_EXE_ringobom")
}

fn sample_snapshot(version: &str, with_high_finding: bool) -> Snapshot {
    let mut snap = Snapshot::new(HostInfo::default(), Utc::now());
    snap.components.push(Component {
        name: "ripgrep".into(),
        kind: ComponentKind::BrewFormula,
        source: InstallSource::BrewFormula,
        version: Some(version.into()),
        bundle_id: None,
        source_path: None,
        has_auto_updater: Some(true),
        metadata: BTreeMap::new(),
    });
    snap.mcp_servers.push(McpServer {
        name: "demo-mcp".into(),
        client: "codex".into(),
        scope: Scope::Global,
        config_path: "~/.codex/config.toml".into(),
        project: None,
        transport: "stdio".into(),
        command: Some("uvx".into()),
        args: vec!["demo-mcp".into()],
        url: None,
        env_keys: vec![],
        inline_secret_keys: vec![],
        disabled: false,
    });
    if with_high_finding {
        snap.findings.push(AuditFinding {
            rule_id: "ai:inline_secret".into(),
            severity: Severity::High,
            category: "ai_agent".into(),
            target: "mcp:demo-mcp".into(),
            message: "Inline secret detected".into(),
            remediation: None,
        });
    }
    snap.normalize();
    snap
}

#[test]
fn cli_diff_and_export_cyclonedx() {
    let tmp = unique_temp_dir("ringobom_cli_diff_export");
    fs::create_dir_all(&tmp).unwrap();

    let old_path = tmp.join("old.json");
    let new_path = tmp.join("new.json");
    fs::write(
        &old_path,
        to_json_pretty(&sample_snapshot("14.0.0", false)).unwrap(),
    )
    .unwrap();
    fs::write(
        &new_path,
        to_json_pretty(&sample_snapshot("14.1.0", true)).unwrap(),
    )
    .unwrap();

    let diff_out = Command::new(bin_path())
        .args([
            "diff",
            old_path.to_str().unwrap(),
            new_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(diff_out.status.success());
    let stdout = String::from_utf8_lossy(&diff_out.stdout);
    assert!(stdout.contains("ripgrep"));
    assert!(stdout.contains("14.0.0"));
    assert!(stdout.contains("14.1.0"));

    let export_out = Command::new(bin_path())
        .args([
            "export",
            new_path.to_str().unwrap(),
            "--format",
            "cyclonedx",
        ])
        .output()
        .unwrap();
    assert!(export_out.status.success());
    let cdx: serde_json::Value = serde_json::from_slice(&export_out.stdout).unwrap();
    assert_eq!(cdx["bomFormat"], "CycloneDX");
    assert_eq!(cdx["specVersion"], "1.6");
    assert_eq!(cdx["services"][0]["name"], "mcp:demo-mcp");

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn cli_audit_fail_on_validates_severity_and_exit_codes() {
    let tmp = unique_temp_dir("ringobom_cli_audit");
    fs::create_dir_all(&tmp).unwrap();

    let snap_path = tmp.join("snap.json");
    fs::write(
        &snap_path,
        to_json_pretty(&sample_snapshot("14.1.0", true)).unwrap(),
    )
    .unwrap();

    // High finding should fail when --fail-on high
    let fail_high = Command::new(bin_path())
        .args(["audit", snap_path.to_str().unwrap(), "--fail-on", "high"])
        .output()
        .unwrap();
    assert!(!fail_high.status.success());
    let fail_stdout = String::from_utf8_lossy(&fail_high.stdout);
    assert!(fail_stdout.contains("Audit summary: 0 critical, 1 high"));

    // High finding should pass when --fail-on critical and hide lower-severity items
    let pass_crit = Command::new(bin_path())
        .args([
            "audit",
            snap_path.to_str().unwrap(),
            "--fail-on",
            "critical",
        ])
        .output()
        .unwrap();
    assert!(pass_crit.status.success());
    let crit_stdout = String::from_utf8_lossy(&pass_crit.stdout);
    assert!(crit_stdout.contains("No findings at or above Critical"));

    // Category filter for vulnerability should show 0 findings on ai_agent-only snapshot
    let vuln_only = Command::new(bin_path())
        .args([
            "audit",
            snap_path.to_str().unwrap(),
            "--category",
            "vulnerability",
        ])
        .output()
        .unwrap();
    assert!(vuln_only.status.success());
    let vuln_stdout = String::from_utf8_lossy(&vuln_only.stdout);
    assert!(vuln_stdout.contains("Audit summary: 0 critical, 0 high, 0 medium, 0 low, 0 info"));

    // Invalid severity value must be rejected with non-zero exit code
    let invalid = Command::new(bin_path())
        .args([
            "audit",
            snap_path.to_str().unwrap(),
            "--fail-on",
            "invalid_level",
        ])
        .output()
        .unwrap();
    assert!(!invalid.status.success());

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn cli_scan_writes_snapshot_and_inventory_to_output_dir() {
    let tmp = unique_temp_dir("ringobom_cli_scan");
    let fake_home = tmp.join("home");
    let out_dir = tmp.join("out");
    fs::create_dir_all(fake_home.join(".config").join("ringobom")).unwrap();
    fs::write(
        fake_home
            .join(".config")
            .join("ringobom")
            .join("config.toml"),
        "project_roots = []\napp_dirs = []\nlaunch_agent_dirs = []\nbinary_dirs = []\nwith_cve = false\n",
    )
    .unwrap();

    let scan_out = Command::new(bin_path())
        .env("HOME", &fake_home)
        .args(["scan", "--output-dir", out_dir.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        scan_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&scan_out.stderr)
    );
    assert!(out_dir.join("snapshot.json").is_file());
    assert!(out_dir.join("INVENTORY.md").is_file());

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn cli_completions_generates_zsh_and_bash_scripts() {
    let zsh_out = Command::new(bin_path())
        .args(["completions", "zsh"])
        .output()
        .unwrap();
    assert!(zsh_out.status.success());
    let zsh_stdout = String::from_utf8_lossy(&zsh_out.stdout);
    assert!(zsh_stdout.contains("#compdef ringobom"));
    assert!(zsh_stdout.contains("--min-severity"));
    assert!(zsh_stdout.contains("list"));
    assert!(zsh_stdout.contains("serve"));
    assert!(zsh_stdout.contains("--no-live-scan"));
    assert!(zsh_stdout.contains("--check-updates"));

    let bash_out = Command::new(bin_path())
        .args(["completions", "bash"])
        .output()
        .unwrap();
    assert!(bash_out.status.success());
    let bash_stdout = String::from_utf8_lossy(&bash_out.stdout);
    assert!(bash_stdout.contains("_ringobom"));
    assert!(bash_stdout.contains("complete -F"));
}

#[test]
fn cli_list_filters_by_kind_source_filter_and_json() {
    let tmp = unique_temp_dir("ringobom_cli_list");
    fs::create_dir_all(&tmp).unwrap();

    let mut snap = Snapshot::new(HostInfo::default(), Utc::now());
    snap.components.push(Component {
        name: "lghub".into(),
        kind: ComponentKind::OsApp,
        source: InstallSource::Manual,
        version: Some("2026.8.1050085".into()),
        bundle_id: Some("com.logi.ghub".into()),
        source_path: Some("/Applications/lghub.app".into()),
        has_auto_updater: Some(false),
        metadata: BTreeMap::new(),
    });
    snap.components.push(Component {
        name: "Amazon Kindle".into(),
        kind: ComponentKind::OsApp,
        source: InstallSource::MacAppStore,
        version: Some("7.72".into()),
        bundle_id: Some("com.amazon.Lassen".into()),
        source_path: Some("/Applications/Amazon Kindle.app".into()),
        has_auto_updater: Some(true),
        metadata: BTreeMap::new(),
    });
    snap.components.push(Component {
        name: "ripgrep".into(),
        kind: ComponentKind::BrewFormula,
        source: InstallSource::BrewFormula,
        version: Some("14.1.0".into()),
        bundle_id: None,
        source_path: None,
        has_auto_updater: Some(true),
        metadata: BTreeMap::new(),
    });
    snap.components.push(Component {
        name: "custom-bin".into(),
        kind: ComponentKind::StrayBinary,
        source: InstallSource::UnmanagedBinary,
        version: None,
        bundle_id: None,
        source_path: Some("~/.local/bin/custom-bin".into()),
        has_auto_updater: None,
        metadata: BTreeMap::new(),
    });
    snap.components.push(Component {
        name: "postgres".into(),
        kind: ComponentKind::ContainerImage,
        source: InstallSource::Docker,
        version: Some("16-alpine".into()),
        bundle_id: None,
        source_path: Some("postgres:16-alpine".into()),
        has_auto_updater: None,
        metadata: BTreeMap::new(),
    });
    snap.components.push(Component {
        name: "alpine".into(),
        kind: ComponentKind::ContainerImage,
        source: InstallSource::Podman,
        version: Some("3.20".into()),
        bundle_id: None,
        source_path: Some("alpine:3.20".into()),
        has_auto_updater: None,
        metadata: BTreeMap::new(),
    });
    snap.normalize();

    let snap_path = tmp.join("snap.json");
    fs::write(&snap_path, to_json_pretty(&snap).unwrap()).unwrap();
    let snap_arg = snap_path.to_str().unwrap();

    // --source manual shows only manual app with version and path
    let manual_out = Command::new(bin_path())
        .args(["list", snap_arg, "--source", "manual"])
        .output()
        .unwrap();
    assert!(manual_out.status.success());
    let manual_stdout = String::from_utf8_lossy(&manual_out.stdout);
    assert!(manual_stdout.contains("NAME"));
    assert!(manual_stdout.contains("VERSION"));
    assert!(manual_stdout.contains("lghub"));
    assert!(manual_stdout.contains("2026.8.1050085"));
    assert!(manual_stdout.contains("/Applications/lghub.app"));
    assert!(!manual_stdout.contains("Amazon Kindle"));
    assert!(!manual_stdout.contains("ripgrep"));

    // --kind app --filter matches bundle_id
    let bundle_out = Command::new(bin_path())
        .args([
            "list",
            snap_arg,
            "--kind",
            "app",
            "--filter",
            "com.logi.ghub",
        ])
        .output()
        .unwrap();
    assert!(bundle_out.status.success());
    let bundle_stdout = String::from_utf8_lossy(&bundle_out.stdout);
    assert!(bundle_stdout.contains("lghub"));
    assert!(!bundle_stdout.contains("Amazon Kindle"));

    // Missing version renders '-' for stray binary
    let stray_out = Command::new(bin_path())
        .args(["list", snap_arg, "--kind", "stray"])
        .output()
        .unwrap();
    assert!(stray_out.status.success());
    let stray_stdout = String::from_utf8_lossy(&stray_out.stdout);
    assert!(stray_stdout.contains("custom-bin"));
    assert!(stray_stdout.contains("~/.local/bin/custom-bin"));
    assert!(stray_stdout.lines().nth(1).unwrap().contains("  -  "));

    // Missing path renders '-' for brew formula
    let formula_out = Command::new(bin_path())
        .args(["list", snap_arg, "--kind", "formula"])
        .output()
        .unwrap();
    assert!(formula_out.status.success());
    let formula_stdout = String::from_utf8_lossy(&formula_out.stdout);
    assert!(formula_stdout.contains("ripgrep"));
    assert!(formula_stdout.lines().nth(1).unwrap().ends_with("  -"));

    // Empty match in table mode
    let empty_out = Command::new(bin_path())
        .args(["list", snap_arg, "--filter", "nonexistent-app"])
        .output()
        .unwrap();
    assert!(empty_out.status.success());
    assert_eq!(
        String::from_utf8_lossy(&empty_out.stdout).trim(),
        "No matching components."
    );

    // JSON mode with match
    let json_out = Command::new(bin_path())
        .args(["list", snap_arg, "--source", "manual", "--json"])
        .output()
        .unwrap();
    assert!(json_out.status.success());
    let parsed: serde_json::Value = serde_json::from_slice(&json_out.stdout).unwrap();
    let arr = parsed.as_array().unwrap();
    assert_eq!(arr.len(), 1);
    assert_eq!(arr[0]["name"], "lghub");
    assert_eq!(arr[0]["version"], "2026.8.1050085");

    // JSON mode with empty match
    let empty_json = Command::new(bin_path())
        .args(["list", snap_arg, "--filter", "nonexistent-app", "--json"])
        .output()
        .unwrap();
    assert!(empty_json.status.success());
    let empty_parsed: serde_json::Value = serde_json::from_slice(&empty_json.stdout).unwrap();
    assert_eq!(empty_parsed.as_array().unwrap().len(), 0);

    // --kind image --source docker filters Docker container images
    let docker_out = Command::new(bin_path())
        .args(["list", snap_arg, "--kind", "image", "--source", "docker"])
        .output()
        .unwrap();
    assert!(docker_out.status.success());
    let docker_stdout = String::from_utf8_lossy(&docker_out.stdout);
    assert!(docker_stdout.contains("postgres"));
    assert!(docker_stdout.contains("16-alpine"));
    assert!(!docker_stdout.contains("alpine:3.20"));

    // --kind image --source podman filters Podman container images
    let podman_out = Command::new(bin_path())
        .args(["list", snap_arg, "--kind", "image", "--source", "podman"])
        .output()
        .unwrap();
    assert!(podman_out.status.success());
    let podman_stdout = String::from_utf8_lossy(&podman_out.stdout);
    assert!(podman_stdout.contains("alpine"));
    assert!(podman_stdout.contains("3.20"));
    assert!(!podman_stdout.contains("postgres"));

    // Invalid --kind rejected
    let bad_kind = Command::new(bin_path())
        .args(["list", snap_arg, "--kind", "invalid_kind"])
        .output()
        .unwrap();
    assert!(!bad_kind.status.success());

    // Nonexistent snapshot path rejected
    let missing_snap = Command::new(bin_path())
        .args(["list", tmp.join("does_not_exist.json").to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!missing_snap.status.success());

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn cli_list_live_scan_reads_app_bundle_without_writing_files() {
    let tmp = unique_temp_dir("ringobom_cli_list_live");
    let fake_home = tmp.join("home");
    let work_dir = tmp.join("work");
    let app_contents = fake_home
        .join("Applications")
        .join("DemoApp.app")
        .join("Contents");
    fs::create_dir_all(fake_home.join(".config").join("ringobom")).unwrap();
    fs::create_dir_all(fake_home.join(".claude")).unwrap();
    fs::create_dir_all(&work_dir).unwrap();
    fs::create_dir_all(&app_contents).unwrap();
    // Malformed AI config must not produce warnings during component-only live list
    fs::write(fake_home.join(".claude").join("settings.json"), "{ bad").unwrap();

    fs::write(
        fake_home
            .join(".config")
            .join("ringobom")
            .join("config.toml"),
        "project_roots = []\napp_dirs = [\"~/Applications\"]\nlaunch_agent_dirs = []\nbinary_dirs = []\nwith_cve = false\n",
    )
    .unwrap();

    let plist_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleName</key><string>DemoApp</string>
  <key>CFBundleShortVersionString</key><string>1.2.3</string>
  <key>CFBundleIdentifier</key><string>com.example.demo</string>
</dict>
</plist>"#;
    fs::write(app_contents.join("Info.plist"), plist_xml).unwrap();

    let list_out = Command::new(bin_path())
        .env("HOME", &fake_home)
        .current_dir(&work_dir)
        .args(["list", "--source", "manual"])
        .output()
        .unwrap();
    assert!(
        list_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&list_out.stderr)
    );
    let stdout = String::from_utf8_lossy(&list_out.stdout);
    let stderr = String::from_utf8_lossy(&list_out.stderr);
    assert!(stdout.contains("DemoApp"));
    assert!(stdout.contains("1.2.3"));
    assert!(stdout.contains("~/Applications/DemoApp.app"));
    assert!(
        !stderr.contains("settings.json"),
        "unexpected stderr: {stderr}"
    );
    assert!(!work_dir.join("snapshot.json").exists());
    assert!(!work_dir.join("INVENTORY.md").exists());

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn cli_list_check_updates_handles_empty_and_apple_system_app_offline() {
    let tmp = unique_temp_dir("ringobom_cli_list_updates");
    fs::create_dir_all(&tmp).unwrap();

    let mut snap = Snapshot::new(HostInfo::default(), Utc::now());
    snap.components.push(Component {
        name: "Safari".into(),
        kind: ComponentKind::OsApp,
        source: InstallSource::Manual,
        version: Some("27.3".into()),
        bundle_id: Some("com.apple.Safari".into()),
        source_path: Some("/Applications/Safari.app".into()),
        has_auto_updater: Some(false),
        metadata: BTreeMap::new(),
    });
    snap.normalize();

    let snap_path = tmp.join("snap.json");
    fs::write(&snap_path, to_json_pretty(&snap).unwrap()).unwrap();
    let snap_arg = snap_path.to_str().unwrap();

    // Empty match avoids any network traffic and prints clean empty output
    let empty_table = Command::new(bin_path())
        .args([
            "list",
            snap_arg,
            "--filter",
            "nonexistent",
            "--check-updates",
        ])
        .output()
        .unwrap();
    assert!(empty_table.status.success());
    assert_eq!(
        String::from_utf8_lossy(&empty_table.stdout).trim(),
        "No matching components."
    );

    let empty_json = Command::new(bin_path())
        .args([
            "list",
            snap_arg,
            "--filter",
            "nonexistent",
            "--check-updates",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(empty_json.status.success());
    let parsed_empty: serde_json::Value = serde_json::from_slice(&empty_json.stdout).unwrap();
    assert_eq!(parsed_empty.as_array().unwrap().len(), 0);

    // Apple system app returns unknown without hitting external catalogs
    let safari_json = Command::new(bin_path())
        .args(["list", snap_arg, "--check-updates", "--json"])
        .output()
        .unwrap();
    assert!(safari_json.status.success());
    let parsed: serde_json::Value = serde_json::from_slice(&safari_json.stdout).unwrap();
    let arr = parsed.as_array().unwrap();
    assert_eq!(arr.len(), 1);
    assert_eq!(arr[0]["component"]["name"], "Safari");
    assert_eq!(arr[0]["status"], "unknown");
    assert_eq!(arr[0]["note"], "Apple system app");

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn cli_serve_help_and_missing_snapshot_error() {
    let help_out = Command::new(bin_path())
        .args(["serve", "--help"])
        .output()
        .unwrap();
    assert!(help_out.status.success());
    let stdout = String::from_utf8_lossy(&help_out.stdout);
    assert!(stdout.contains("--port"));
    assert!(stdout.contains("--open"));
    assert!(stdout.contains("--no-live-scan"));

    let missing = Command::new(bin_path())
        .args(["serve", "/nonexistent/ringobom_missing_snapshot.json"])
        .output()
        .unwrap();
    assert!(!missing.status.success());
}
