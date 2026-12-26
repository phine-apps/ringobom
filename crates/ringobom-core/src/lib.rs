//! Core library for `ringobom`.
//!
//! Kept free of CLI argument parsing and stdout formatting so future UIs
//! (local Web UI via axum or macOS native app via Tauri v2) can call it directly.

pub mod audit;
pub mod collectors;
pub mod config;
pub mod diff;
pub mod export;
pub mod graph;
pub mod model;
pub mod query;
pub mod redact;
pub mod scanners;
pub mod search;
pub mod updates;

use std::path::PathBuf;

use anyhow::{Context, Result};
use chrono::Utc;

use crate::collectors::ai_agent::AiAgentCollector;
use crate::collectors::brew::BrewCollector;
use crate::collectors::container_image::ContainerImageCollector;
use crate::collectors::editor_ext::{EditorExtensionCollector, EditorExtensionProvider};
use crate::collectors::launchd::LaunchdCollector;
use crate::collectors::macos_app::MacOsAppCollector;
use crate::collectors::path_bin::PathBinaryCollector;
use crate::collectors::pkg_receipt::PkgReceiptCollector;
use crate::collectors::project::{GlobalCliCollector, ProjectCollector};
use crate::collectors::{Collector, CollectorContext, CommandRunner, SystemCommandRunner};
use crate::config::Config;
use crate::model::{CollectorCoverage, ComponentKind, HostInfo, InstallSource, Snapshot};
use crate::redact::normalize_home_path;
use crate::scanners::ScanOutcome;

pub const SCHEMA_VERSION: u32 = 1;
pub const DEFAULT_AI_CLIENTS_YAML: &str = include_str!("../rules/ai_clients.yaml");
pub const DEFAULT_EDITORS_YAML: &str = include_str!("../rules/editors.yaml");

/// Extension options for injecting custom collectors or editor extension providers
/// into a scan without duplicating built-in scans or coverage entries.
#[derive(Default)]
pub struct ScanOptions {
    pub extra_collectors: Vec<Box<dyn Collector>>,
    pub extra_editor_providers: Vec<Box<dyn EditorExtensionProvider>>,
}

fn snapshot_total_items(snapshot: &Snapshot) -> usize {
    snapshot.components.len()
        + snapshot.launch_agents.len()
        + snapshot.projects.len()
        + snapshot.mcp_servers.len()
        + snapshot.agent_skills.len()
        + snapshot.hook_files.len()
        + snapshot.instruction_files.len()
        + snapshot.pkg_receipts.len()
        + snapshot.editor_extensions.len()
}

/// Runs a full read-only workstation scan using the system command runner.
pub fn run_scan(config: &Config) -> Result<Snapshot> {
    let home_dir = dirs::home_dir().unwrap_or_else(|| PathBuf::from("/"));
    let runner = SystemCommandRunner::default();
    run_scan_with_runner(config, home_dir, &runner)
}

/// Runs a lightweight read-only scan of component-producing collectors only
/// (Homebrew, macOS `.app` bundles, global CLIs, and unmanaged PATH binaries),
/// skipping project repository walks, LaunchAgents, `.pkg` receipts, editor extensions, and AI configs.
pub fn run_component_scan(config: &Config) -> Result<Snapshot> {
    let home_dir = dirs::home_dir().unwrap_or_else(|| PathBuf::from("/"));
    let runner = SystemCommandRunner::default();
    run_component_scan_with_runner(config, home_dir, &runner)
}

/// Runs a component-only read-only scan with an injectable `CommandRunner` and `home_dir`.
pub fn run_component_scan_with_runner(
    config: &Config,
    home_dir: PathBuf,
    runner: &dyn CommandRunner,
) -> Result<Snapshot> {
    let mut snapshot = Snapshot::new(HostInfo::default(), Utc::now());
    let ctx = CollectorContext {
        config,
        home_dir: home_dir.clone(),
        runner,
    };

    let collectors: Vec<Box<dyn Collector>> = vec![
        Box::new(BrewCollector),
        Box::new(MacOsAppCollector),
        Box::new(GlobalCliCollector),
        Box::new(PathBinaryCollector),
        Box::new(ContainerImageCollector),
    ];

    for collector in collectors {
        if let Err(err) = collector.collect(&ctx, &mut snapshot) {
            snapshot
                .warnings
                .push(format!("collector '{}' error: {err}", collector.name()));
        }
    }

    for warning in &mut snapshot.warnings {
        *warning = normalize_home_path(warning, &home_dir);
    }

    snapshot.normalize();
    Ok(snapshot)
}

/// Runs a full read-only workstation scan with an injectable `CommandRunner` and `home_dir`.
pub fn run_scan_with_runner(
    config: &Config,
    home_dir: PathBuf,
    runner: &dyn CommandRunner,
) -> Result<Snapshot> {
    run_scan_with_options(config, home_dir, runner, ScanOptions::default())
}

/// Runs a full read-only workstation scan with optional custom `Collector` extensions appended.
pub fn run_scan_with_extra_collectors(
    config: &Config,
    home_dir: PathBuf,
    runner: &dyn CommandRunner,
    extra_collectors: Vec<Box<dyn Collector>>,
) -> Result<Snapshot> {
    run_scan_with_options(
        config,
        home_dir,
        runner,
        ScanOptions {
            extra_collectors,
            extra_editor_providers: Vec::new(),
        },
    )
}

/// Runs a full read-only workstation scan with `ScanOptions` (custom collectors and
/// custom `EditorExtensionProvider`s injected directly into the built-in editor collector).
pub fn run_scan_with_options(
    config: &Config,
    home_dir: PathBuf,
    runner: &dyn CommandRunner,
    options: ScanOptions,
) -> Result<Snapshot> {
    let min_sev = scanners::parse_severity_strict(&config.cve_min_severity).with_context(|| {
        format!(
            "invalid config.cve_min_severity '{}'",
            config.cve_min_severity
        )
    })?;

    let mut snapshot = Snapshot::new(HostInfo::default(), Utc::now());
    let ctx = CollectorContext {
        config,
        home_dir: home_dir.clone(),
        runner,
    };

    // Order matters:
    // - Brew runs before MacOsApp so Cask apps can be deduplicated.
    // - Brew & Project run before PathBinary so known tools are excluded from stray binaries.
    // - Project runs before AiAgent so project-local `.agents/` configs are discovered.
    let mut collectors: Vec<Box<dyn Collector>> = vec![
        Box::new(BrewCollector),
        Box::new(MacOsAppCollector),
        Box::new(LaunchdCollector),
        Box::new(ProjectCollector),
        Box::new(PathBinaryCollector),
        Box::new(ContainerImageCollector),
        Box::new(PkgReceiptCollector),
        Box::new(EditorExtensionCollector::with_providers(
            options.extra_editor_providers,
        )),
        Box::new(AiAgentCollector),
    ];
    collectors.extend(options.extra_collectors);

    for collector in collectors {
        let before_items = snapshot_total_items(&snapshot);
        let before_warnings = snapshot.warnings.len();

        match collector.collect(&ctx, &mut snapshot) {
            Ok(()) => {
                let added_items = snapshot_total_items(&snapshot).saturating_sub(before_items);
                let added_warnings = snapshot.warnings.len().saturating_sub(before_warnings);
                let (status, detail) = if added_warnings == 0 {
                    ("ok".to_string(), None)
                } else if added_warnings == 1 {
                    (
                        "warning".to_string(),
                        Some(snapshot.warnings[before_warnings].clone()),
                    )
                } else {
                    (
                        "warning".to_string(),
                        Some(format!(
                            "{added_warnings} warnings (first: {})",
                            snapshot.warnings[before_warnings]
                        )),
                    )
                };
                snapshot.coverage.push(CollectorCoverage {
                    collector: collector.name().to_string(),
                    status,
                    item_count: added_items,
                    detail,
                });
            }
            Err(err) => {
                let added_items = snapshot_total_items(&snapshot).saturating_sub(before_items);
                let msg = format!("collector '{}' error: {err}", collector.name());
                snapshot.warnings.push(msg.clone());
                snapshot.coverage.push(CollectorCoverage {
                    collector: collector.name().to_string(),
                    status: "error".to_string(),
                    item_count: added_items,
                    detail: Some(msg),
                });
            }
        }
    }

    if config.with_cve {
        let project_targets: Vec<(String, PathBuf)> = snapshot
            .projects
            .iter()
            .map(|p| (p.name.clone(), Config::expand_tilde(&p.path, &home_dir)))
            .collect();

        for (name, dir) in project_targets {
            match scanners::scan_project_cves(runner, &name, &dir, min_sev) {
                ScanOutcome::Findings(cve_findings) => {
                    snapshot.findings.extend(cve_findings);
                }
                ScanOutcome::ScannerNotInstalled => {
                    snapshot.warnings.push(
                        "Neither `trivy` nor `osv-scanner` is installed; skipping CVE scan."
                            .to_string(),
                    );
                    break;
                }
                ScanOutcome::ProjectError(msg) => {
                    snapshot.warnings.push(msg);
                }
            }
        }

        let image_targets: std::collections::BTreeSet<(String, &'static str)> = snapshot
            .components
            .iter()
            .filter(|c| c.kind == ComponentKind::ContainerImage)
            .filter_map(|c| {
                let src = match c.source {
                    InstallSource::Docker => "docker",
                    InstallSource::Podman => "podman",
                    _ => return None,
                };
                let image_ref = c
                    .source_path
                    .as_deref()
                    .or_else(|| c.metadata.get("image_id").map(String::as_str))?;
                Some((image_ref.to_string(), src))
            })
            .collect();

        for (image_ref, image_src) in image_targets {
            match scanners::scan_container_image_cves(runner, &image_ref, image_src, min_sev) {
                ScanOutcome::Findings(cve_findings) => {
                    snapshot.findings.extend(cve_findings);
                }
                ScanOutcome::ScannerNotInstalled => {
                    snapshot.warnings.push(
                        "`trivy` is not installed; skipping container image CVE scan.".to_string(),
                    );
                    break;
                }
                ScanOutcome::ProjectError(msg) => {
                    snapshot.warnings.push(msg);
                }
            }
        }
    }

    audit::run_static_audit(&mut snapshot, &home_dir);

    for warning in &mut snapshot.warnings {
        *warning = normalize_home_path(warning, &home_dir);
    }
    for cov in &mut snapshot.coverage {
        if let Some(ref mut detail) = cov.detail {
            *detail = normalize_home_path(detail, &home_dir);
        }
    }

    snapshot.normalize();
    Ok(snapshot)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::collectors::{CommandError, CommandOutput};
    use crate::model::EditorExtension;
    use std::path::Path;

    struct NoopRunner;

    impl CommandRunner for NoopRunner {
        fn run(&self, _program: &str, _args: &[&str]) -> Result<CommandOutput, CommandError> {
            Err(CommandError::NotFound)
        }
    }

    struct ExtraProvider;

    impl EditorExtensionProvider for ExtraProvider {
        fn name(&self) -> &str {
            "custom-ide"
        }

        fn collect(&self, _home_dir: &Path) -> Result<Vec<EditorExtension>> {
            Ok(vec![EditorExtension {
                editor: "custom-ide".into(),
                id: "org.example.plugin".into(),
                version: Some("1.0.0".into()),
                path: "~/custom-ide/plugins".into(),
            }])
        }
    }

    #[test]
    fn scan_options_injects_editor_provider_without_duplicate_coverage() {
        let cfg = Config {
            project_roots: vec![],
            app_dirs: vec![],
            launch_agent_dirs: vec![],
            binary_dirs: vec![],
            ai_clients_override: None,
            editors_override: None,
            ..Config::default()
        };
        let snap = run_scan_with_options(
            &cfg,
            PathBuf::from("/tmp/ringobom_nonexistent_scan_options_home"),
            &NoopRunner,
            ScanOptions {
                extra_collectors: vec![],
                extra_editor_providers: vec![Box::new(ExtraProvider)],
            },
        )
        .unwrap();

        assert_eq!(snap.editor_extensions.len(), 1);
        assert_eq!(snap.editor_extensions[0].id, "org.example.plugin");
        let editor_cov: Vec<_> = snap
            .coverage
            .iter()
            .filter(|c| c.collector == "editor_extensions")
            .collect();
        assert_eq!(editor_cov.len(), 1);
        assert_eq!(editor_cov[0].item_count, 1);
    }

    #[test]
    fn component_scan_collects_apps_without_scanning_projects_or_ai_configs() {
        let tmp =
            std::env::temp_dir().join(format!("ringobom_comp_scan_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);

        let app_contents = tmp.join("Applications").join("Sample.app").join("Contents");
        let repo_dir = tmp.join("apps").join("demo");
        let claude_dir = tmp.join(".claude");
        std::fs::create_dir_all(&app_contents).unwrap();
        std::fs::create_dir_all(&repo_dir).unwrap();
        std::fs::create_dir_all(&claude_dir).unwrap();

        std::fs::write(
            app_contents.join("Info.plist"),
            r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
  <key>CFBundleName</key><string>Sample</string>
  <key>CFBundleShortVersionString</key><string>1.2.3</string>
</dict></plist>"#,
        )
        .unwrap();
        std::fs::write(repo_dir.join("Cargo.lock"), "").unwrap();
        // Malformed AI config would emit a warning if AiAgentCollector ran
        std::fs::write(claude_dir.join("settings.json"), "{ invalid json").unwrap();

        let cfg = Config {
            project_roots: vec!["~/apps".into()],
            app_dirs: vec!["~/Applications".into()],
            launch_agent_dirs: vec![],
            binary_dirs: vec![],
            ..Config::default()
        };

        let snap = run_component_scan_with_runner(&cfg, tmp.clone(), &NoopRunner).unwrap();
        assert_eq!(snap.components.len(), 1);
        assert_eq!(snap.components[0].name, "Sample");
        assert!(snap.projects.is_empty());
        assert!(snap.mcp_servers.is_empty());
        assert!(snap.hook_files.is_empty());
        assert!(
            !snap
                .warnings
                .iter()
                .any(|w| w.contains("settings.json") || w.contains("pkgutil")),
            "unexpected non-component warnings: {:?}",
            snap.warnings
        );

        let _ = std::fs::remove_dir_all(&tmp);
    }
}
