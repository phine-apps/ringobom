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

    let bash_out = Command::new(bin_path())
        .args(["completions", "bash"])
        .output()
        .unwrap();
    assert!(bash_out.status.success());
    let bash_stdout = String::from_utf8_lossy(&bash_out.stdout);
    assert!(bash_stdout.contains("_ringobom"));
    assert!(bash_stdout.contains("complete -F"));
}
