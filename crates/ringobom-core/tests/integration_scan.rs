use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

use ringobom_core::collectors::{CommandError, CommandOutput, CommandRunner};
use ringobom_core::config::Config;
use ringobom_core::diff::diff_snapshots;
use ringobom_core::export::cyclonedx::to_cyclonedx_json;
use ringobom_core::export::markdown::to_markdown;
use ringobom_core::export::to_json_pretty;
use ringobom_core::model::{ComponentKind, InstallSource, Severity};
use ringobom_core::run_scan_with_runner;

fn unique_temp_dir(prefix: &str) -> PathBuf {
    static COUNTER: AtomicUsize = AtomicUsize::new(0);
    let id = COUNTER.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!("{prefix}_{}_{}", std::process::id(), id))
}

struct FixtureRunner;

impl CommandRunner for FixtureRunner {
    fn run(&self, program: &str, args: &[&str]) -> Result<CommandOutput, CommandError> {
        match (program, args) {
            ("brew", ["info", "--json=v2", "--installed"]) => Ok(CommandOutput {
                status_code: 0,
                stdout: r#"{
                  "formulae": [
                    { "name": "ripgrep", "tap": "homebrew/core", "installed": [{ "version": "14.1.0" }] }
                  ],
                  "casks": [
                    {
                      "token": "ghostty",
                      "tap": "homebrew/cask",
                      "installed": "1.2.0",
                      "name": ["Ghostty"],
                      "artifacts": [{ "app": ["Ghostty.app"] }]
                    }
                  ]
                }"#
                .to_string(),
                stderr: String::new(),
            }),
            ("uv", ["tool", "list"]) => Ok(CommandOutput {
                status_code: 0,
                stdout: "ruff v0.11.0\n- ruff\n".to_string(),
                stderr: String::new(),
            }),
            ("pkgutil", ["--pkgs"]) => Ok(CommandOutput {
                status_code: 0,
                stdout: "com.apple.pkg.Core\nus.zoom.pkg.videomeeting\n".to_string(),
                stderr: String::new(),
            }),
            ("docker", ["images", ..]) => Ok(CommandOutput {
                status_code: 0,
                stdout: concat!(
                    r#"{"ID":"sha256:111111111111","Repository":"postgres","Tag":"16-alpine","Digest":"sha256:aaaa","Size":"240MB","CreatedAt":"2026-12-01 12:00:00 +0900 JST"}"#,
                    "\n",
                    r#"{"ID":"sha256:222222222222","Repository":"nginx","Tag":"latest","Digest":"<none>","Size":"187MB","CreatedAt":"2026-12-02 12:00:00 +0900 JST"}"#,
                    "\n",
                    r#"{"ID":"sha256:333333333333","Repository":"<none>","Tag":"<none>","Digest":"<none>","Size":"12MB","CreatedAt":"2026-12-03 12:00:00 +0900 JST"}"#,
                    "\n"
                )
                .to_string(),
                stderr: String::new(),
            }),
            ("podman", ["images", ..]) => Ok(CommandOutput {
                status_code: 0,
                stdout: r#"[{"Id":"abcdef1234567890","Names":["docker.io/library/alpine:3.19"],"Digest":"sha256:bbbb","Size":7800000,"CreatedAt":"2026-12-10T01:02:03Z"}]"#.to_string(),
                stderr: String::new(),
            }),
            (
                "trivy",
                ["image", .., "--image-src", "docker", "--", "postgres:16-alpine"],
            ) => {
                Ok(CommandOutput {
                    status_code: 0,
                    stdout: r#"{
                      "Results": [{
                        "Target": "postgres:16-alpine (alpine 3.20)",
                        "Vulnerabilities": [{
                          "VulnerabilityID": "CVE-2026-8888",
                          "PkgName": "openssl",
                          "InstalledVersion": "3.1.0",
                          "FixedVersion": "3.1.4",
                          "Severity": "CRITICAL"
                        }]
                      }]
                    }"#
                    .to_string(),
                    stderr: String::new(),
                })
            }
            ("trivy", ["image", ..]) => Ok(CommandOutput {
                status_code: 0,
                stdout: r#"{"Results":[]}"#.to_string(),
                stderr: String::new(),
            }),
            ("trivy", [.., target]) if target.ends_with("broken-proj") => Ok(CommandOutput {
                status_code: 1,
                stdout: String::new(),
                stderr: "parse error".to_string(),
            }),
            ("trivy", [.., target]) if target.ends_with("demo-trader") => Ok(CommandOutput {
                status_code: 0,
                stdout: r#"{
                  "Results": [{
                    "Target": "uv.lock",
                    "Vulnerabilities": [{
                      "VulnerabilityID": "CVE-2026-9999",
                      "PkgName": "urllib3",
                      "InstalledVersion": "2.0.0",
                      "FixedVersion": "2.2.2",
                      "Severity": "HIGH"
                    }]
                  }]
                }"#
                .to_string(),
                stderr: String::new(),
            }),
            _ => Err(CommandError::NotFound),
        }
    }
}

fn setup_fixture_home() -> PathBuf {
    let base = unique_temp_dir("ringobom_e2e_fixture_home");
    let _ = fs::remove_dir_all(&base);

    // 1. Applications: Ghostty.app (Brew Cask duplicate) + ManualTool.app (manual, no Sparkle)
    let apps = base.join("Applications");
    let ghostty = apps.join("Ghostty.app").join("Contents");
    let manual = apps.join("ManualTool.app").join("Contents");
    fs::create_dir_all(&ghostty).unwrap();
    fs::create_dir_all(&manual).unwrap();

    let plist_template = |name: &str, ver: &str, bid: &str| {
        format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleName</key><string>{name}</string>
  <key>CFBundleShortVersionString</key><string>{ver}</string>
  <key>CFBundleIdentifier</key><string>{bid}</string>
</dict>
</plist>"#
        )
    };
    fs::write(
        ghostty.join("Info.plist"),
        plist_template("Ghostty", "1.2.0", "com.mitchellh.ghostty"),
    )
    .unwrap();
    fs::write(
        manual.join("Info.plist"),
        plist_template("ManualTool", "0.9.0", "com.example.manual"),
    )
    .unwrap();

    // 2. LaunchAgent
    let launch_agents = base.join("Library").join("LaunchAgents");
    fs::create_dir_all(&launch_agents).unwrap();
    let la_plist = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>com.example.helper</string>
  <key>Program</key><string>{}/bin/helper</string>
  <key>RunAtLoad</key><true/>
</dict>
</plist>"#,
        base.display()
    );
    fs::write(launch_agents.join("com.example.helper.plist"), la_plist).unwrap();

    // 3. Unmanaged PATH binary in ~/.local/bin
    let local_bin = base.join(".local").join("bin");
    fs::create_dir_all(&local_bin).unwrap();
    let stray = local_bin.join("stray-cli");
    fs::write(&stray, "#!/bin/sh\necho stray\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&stray, fs::Permissions::from_mode(0o755)).unwrap();
    }

    // 4. VS Code extensions manifest
    let vscode_exts = base.join(".vscode").join("extensions");
    fs::create_dir_all(&vscode_exts).unwrap();
    fs::write(
        vscode_exts.join("extensions.json"),
        r#"[{"identifier":{"id":"rust-lang.rust-analyzer"},"version":"0.3.2000"}]"#,
    )
    .unwrap();

    // 5. Dev projects: broken-proj (triggers trivy exit 1) + demo-trader (succeeds)
    let broken = base.join("apps").join("broken-proj");
    fs::create_dir_all(&broken).unwrap();
    fs::write(broken.join("uv.lock"), "version = 1\n").unwrap();

    let proj = base.join("apps").join("demo-trader");
    let agents = proj.join(".agents");
    let skills = agents.join("skills").join("risk-check");
    fs::create_dir_all(&skills).unwrap();
    fs::write(proj.join("uv.lock"), "version = 1\n").unwrap();
    fs::write(agents.join("hooks.json"), "{}").unwrap();
    fs::write(proj.join("AGENTS.md"), "# Agents\n").unwrap();
    fs::write(
        agents.join("mcp_config.json"),
        r#"{
  "mcpServers": {
    "unpinned-demo": {
      "command": "npx",
      "args": ["-y", "@example/demo-mcp@latest"],
      "env": {
        "SECRET_API_KEY": "sk-proj-super-secret-value-999999",
        "SAFE_ENV": "${SAFE_ENV}"
      }
    }
  }
}"#,
    )
    .unwrap();

    base
}

#[test]
fn end_to_end_scan_is_deterministic_redacts_secrets_and_exports_cyclonedx() {
    let home = setup_fixture_home();
    let cfg = Config {
        project_roots: vec!["~/apps".to_string()],
        app_dirs: vec!["~/Applications".to_string()],
        launch_agent_dirs: vec!["~/Library/LaunchAgents".to_string()],
        binary_dirs: vec!["~/.local/bin".to_string()],
        with_cve: true,
        ai_clients_override: None,
        editors_override: None,
        ..Config::default()
    };

    let runner = FixtureRunner;
    let mut snap1 = run_scan_with_runner(&cfg, home.clone(), &runner).unwrap();
    let mut snap2 = run_scan_with_runner(&cfg, home.clone(), &runner).unwrap();

    // Align timestamp to verify deterministic serialization
    snap2.generated_at = snap1.generated_at;
    assert_eq!(
        to_json_pretty(&snap1).unwrap(),
        to_json_pretty(&snap2).unwrap()
    );
    assert_eq!(to_markdown(&snap1), to_markdown(&snap2));

    // Verify Brew Cask deduplication: Ghostty.app is not duplicated as Manual
    assert!(
        snap1
            .components
            .iter()
            .any(|c| c.name == "ManualTool" && c.source == InstallSource::Manual)
    );
    assert!(
        !snap1
            .components
            .iter()
            .any(|c| c.name == "Ghostty" && c.source == InstallSource::Manual)
    );

    // Verify v0.2 blind-spot collectors: stray binary, pkg receipts, editor extensions, coverage
    assert!(snap1.components.iter().any(|c| {
        c.name == "stray-cli"
            && c.kind == ComponentKind::StrayBinary
            && c.source == InstallSource::UnmanagedBinary
    }));
    assert_eq!(snap1.pkg_receipts.len(), 1);
    assert_eq!(snap1.pkg_receipts[0].package_id, "us.zoom.pkg.videomeeting");
    assert_eq!(snap1.editor_extensions.len(), 1);
    assert_eq!(snap1.editor_extensions[0].id, "rust-lang.rust-analyzer");
    assert_eq!(snap1.coverage.len(), 9);

    // Verify Docker and Podman container image collection
    assert!(snap1.components.iter().any(|c| {
        c.name == "postgres"
            && c.kind == ComponentKind::ContainerImage
            && c.source == InstallSource::Docker
            && c.version.as_deref() == Some("16-alpine")
    }));
    assert!(snap1.components.iter().any(|c| {
        c.name == "docker.io/library/alpine"
            && c.kind == ComponentKind::ContainerImage
            && c.source == InstallSource::Podman
            && c.version.as_deref() == Some("3.19")
    }));

    // Verify project, MCP, skill, hook, instruction, and LaunchAgent discovery
    assert_eq!(snap1.projects.len(), 2);
    assert_eq!(snap1.mcp_servers.len(), 1);
    assert_eq!(snap1.agent_skills.len(), 1);
    assert_eq!(snap1.hook_files.len(), 1);
    assert_eq!(snap1.instruction_files.len(), 1);
    assert_eq!(snap1.launch_agents.len(), 1);
    assert_eq!(
        snap1.launch_agents[0].program.as_deref(),
        Some("~/bin/helper")
    );

    // Verify per-project CVE error warned on broken-proj but continued to scan demo-trader & container images
    assert!(
        snap1
            .warnings
            .iter()
            .any(|w| w.contains("trivy failed for broken-proj"))
    );
    assert!(
        snap1
            .findings
            .iter()
            .any(|f| f.rule_id == "cve:CVE-2026-9999" && f.severity == Severity::High)
    );
    assert!(
        snap1
            .findings
            .iter()
            .any(|f| f.rule_id == "cve:CVE-2026-8888" && f.severity == Severity::Critical)
    );

    // Verify audit findings (inline secret = HIGH, unpinned MCP/container tag = MEDIUM, manual app/dangling = LOW, stray = INFO)
    assert!(
        snap1
            .findings
            .iter()
            .any(|f| f.rule_id == "ai:inline_secret" && f.severity == Severity::High)
    );
    assert!(
        snap1
            .findings
            .iter()
            .any(|f| f.rule_id == "ai:unpinned_mcp_version" && f.severity == Severity::Medium)
    );
    assert!(
        snap1
            .findings
            .iter()
            .any(|f| f.rule_id == "container:unpinned_tag" && f.severity == Severity::Medium)
    );
    assert!(
        snap1
            .findings
            .iter()
            .any(|f| f.rule_id == "container:dangling_image" && f.severity == Severity::Low)
    );
    assert!(
        snap1
            .findings
            .iter()
            .any(|f| f.rule_id == "os:manual_app_no_updater" && f.severity == Severity::Low)
    );
    assert!(
        snap1
            .findings
            .iter()
            .any(|f| f.rule_id == "os:unmanaged_path_binary" && f.severity == Severity::Info)
    );

    // Verify zero plaintext secret leakage across all export formats
    let json_out = to_json_pretty(&snap1).unwrap();
    let md_out = to_markdown(&snap1);
    let cdx_out = to_cyclonedx_json(&snap1).unwrap();
    for output in [&json_out, &md_out, &cdx_out] {
        assert!(!output.contains("sk-proj-super-secret-value-999999"));
    }

    // Verify Markdown includes v0.2 and container image sections
    assert!(md_out.contains("## Scan Coverage"));
    assert!(md_out.contains("## Unmanaged PATH Binaries"));
    assert!(md_out.contains("## Container Images"));
    assert!(md_out.contains("## Editor Extensions"));
    assert!(md_out.contains("## macOS Installer Receipts (.pkg)"));
    assert!(md_out.contains("## Hook Files"));
    assert!(md_out.contains("## Instruction Files"));
    assert!(md_out.contains("## Warnings"));

    // Verify CycloneDX 1.6 structure with MCP servers in top-level services[] and container images as type=container
    let cdx_val: serde_json::Value = serde_json::from_str(&cdx_out).unwrap();
    assert_eq!(cdx_val["bomFormat"], "CycloneDX");
    assert_eq!(cdx_val["specVersion"], "1.6");
    assert!(
        cdx_val["components"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c["name"] == "postgres" && c["type"] == "container")
    );
    assert_eq!(cdx_val["services"].as_array().unwrap().len(), 1);
    assert_eq!(cdx_val["services"][0]["name"], "mcp:unpinned-demo");

    // Verify diff detects no changes between identical snapshots
    snap1.normalize();
    let diff = diff_snapshots(&snap1, &snap2);
    assert!(diff.added_components.is_empty());
    assert!(diff.removed_components.is_empty());
    assert!(diff.updated_components.is_empty());

    let _ = fs::remove_dir_all(&home);
}
