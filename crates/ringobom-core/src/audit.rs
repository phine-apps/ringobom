use std::path::{Path, PathBuf};

use crate::config::Config;
use crate::model::{AuditFinding, InstallSource, Scope, Severity, Snapshot};

fn command_exists_without_executing(command: &str, base_dir: &Path, home_dir: &Path) -> bool {
    if command.is_empty() {
        return false;
    }

    if command.starts_with("~/") || command.starts_with('/') {
        return Config::expand_tilde(command, home_dir).exists();
    }

    if command.contains('/') {
        return base_dir.join(command).exists();
    }

    // Bare command name: inspect PATH entries statically without executing anything.
    if let Some(path_var) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_var) {
            let candidate = dir.join(command);
            if candidate.is_file() {
                return true;
            }
        }
    }
    false
}

fn looks_like_local_script_arg(arg: &str) -> bool {
    if arg.is_empty() || arg.starts_with('-') || arg.contains("://") || arg == "<REDACTED>" {
        return false;
    }
    if arg.starts_with("~/")
        || arg.starts_with("./")
        || arg.starts_with("../")
        || arg.starts_with('/')
    {
        return true;
    }
    const SCRIPT_EXTS: &[&str] = &[".py", ".js", ".mjs", ".cjs", ".ts", ".sh", ".rb"];
    SCRIPT_EXTS.iter().any(|ext| arg.ends_with(ext))
}

fn local_arg_exists(arg: &str, base_dir: &Path, home_dir: &Path) -> bool {
    if arg.starts_with("~/") || arg.starts_with('/') {
        Config::expand_tilde(arg, home_dir).exists()
    } else {
        base_dir.join(arg).exists()
    }
}

fn resolve_project_base_dir(config_path: &str, snapshot: &Snapshot, home_dir: &Path) -> PathBuf {
    let best_project = snapshot
        .projects
        .iter()
        .filter(|p| {
            let prefix = p.path.trim_end_matches('/');
            config_path == prefix
                || config_path
                    .strip_prefix(prefix)
                    .is_some_and(|rest| rest.starts_with('/'))
        })
        .max_by_key(|p| p.path.len());

    if let Some(proj) = best_project {
        return Config::expand_tilde(&proj.path, home_dir);
    }

    let expanded = Config::expand_tilde(config_path, home_dir);
    expanded
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| home_dir.to_path_buf())
}

/// Evaluates static security & hygiene rules against collected snapshot data.
pub fn run_static_audit(snapshot: &mut Snapshot, home_dir: &Path) {
    let mut findings = Vec::new();

    for server in &snapshot.mcp_servers {
        if !server.inline_secret_keys.is_empty() {
            findings.push(AuditFinding {
                rule_id: "ai:inline_secret".to_string(),
                severity: Severity::High,
                category: "ai_agent".to_string(),
                target: format!("mcp:{} ({})", server.name, server.config_path),
                message: format!(
                    "Inline plaintext secret detected in keys: {}",
                    server.inline_secret_keys.join(", ")
                ),
                remediation: Some(
                    "Move secrets to OS Keychain or shell environment variables referenced via ${VAR}."
                        .to_string(),
                ),
            });
        }

        let cmd = server.command.as_deref().unwrap_or("");
        let is_npx_y =
            cmd.ends_with("npx") && server.args.iter().any(|a| a == "-y" || a == "--yes");
        let has_latest = server.args.iter().any(|a| a.contains("@latest"));

        if is_npx_y || has_latest {
            findings.push(AuditFinding {
                rule_id: "ai:unpinned_mcp_version".to_string(),
                severity: Severity::Medium,
                category: "ai_agent".to_string(),
                target: format!("mcp:{} ({})", server.name, server.config_path),
                message: "MCP server launches via unpinned package specifier (npx -y / @latest)."
                    .to_string(),
                remediation: Some(
                    "Pin an explicit package version to prevent silent upstream changes."
                        .to_string(),
                ),
            });
        }

        // Static existence check for enabled stdio MCP command and local script args.
        if !server.disabled && server.transport == "stdio" {
            let base_dir = if server.scope == Scope::Project {
                resolve_project_base_dir(&server.config_path, snapshot, home_dir)
            } else {
                home_dir.to_path_buf()
            };

            if let Some(ref command) = server.command
                && !command_exists_without_executing(command, &base_dir, home_dir)
            {
                findings.push(AuditFinding {
                    rule_id: "ai:missing_mcp_target".to_string(),
                    severity: Severity::Medium,
                    category: "ai_agent".to_string(),
                    target: format!("mcp:{} ({})", server.name, server.config_path),
                    message: format!("MCP command '{command}' was not found on disk or PATH."),
                    remediation: Some(
                        "Verify the command path or remove the stale MCP server entry.".to_string(),
                    ),
                });
            }

            for arg in &server.args {
                if looks_like_local_script_arg(arg) && !local_arg_exists(arg, &base_dir, home_dir) {
                    findings.push(AuditFinding {
                        rule_id: "ai:missing_mcp_target".to_string(),
                        severity: Severity::Medium,
                        category: "ai_agent".to_string(),
                        target: format!("mcp:{} ({})", server.name, server.config_path),
                        message: format!("Referenced local MCP script '{arg}' does not exist."),
                        remediation: Some(
                            "Fix the script path or remove the stale MCP server configuration."
                                .to_string(),
                        ),
                    });
                }
            }
        }
    }

    for comp in &snapshot.components {
        let is_apple_system_app = comp
            .bundle_id
            .as_deref()
            .is_some_and(|bid| bid.starts_with("com.apple."));
        if comp.source == InstallSource::Manual
            && comp.has_auto_updater == Some(false)
            && !is_apple_system_app
        {
            findings.push(AuditFinding {
                rule_id: "os:manual_app_no_updater".to_string(),
                severity: Severity::Low,
                category: "os_app".to_string(),
                target: comp
                    .source_path
                    .clone()
                    .unwrap_or_else(|| comp.name.clone()),
                message: format!(
                    "Manually installed app '{}' has no detected Sparkle/App Store auto-updater.",
                    comp.name
                ),
                remediation: Some(
                    "Consider migrating to Homebrew Cask or checking vendor releases periodically."
                        .to_string(),
                ),
            });
        }

        if comp.source == InstallSource::UnmanagedBinary {
            findings.push(AuditFinding {
                rule_id: "os:unmanaged_path_binary".to_string(),
                severity: Severity::Info,
                category: "os_app".to_string(),
                target: comp
                    .source_path
                    .clone()
                    .unwrap_or_else(|| comp.name.clone()),
                message: format!(
                    "Unmanaged executable '{}' found on PATH outside known package managers.",
                    comp.name
                ),
                remediation: Some(
                    "Verify the origin of this binary or migrate it to Homebrew/uv/cargo for tracked updates."
                        .to_string(),
                ),
            });
        }
    }

    snapshot.findings.extend(findings);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{HostInfo, McpServer, ProjectSummary, Scope};
    use chrono::Utc;
    use std::fs;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn unique_temp_dir(prefix: &str) -> PathBuf {
        static COUNTER: AtomicUsize = AtomicUsize::new(0);
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!("{prefix}_{}_{}", std::process::id(), id))
    }

    #[test]
    fn flags_inline_secret_unpinned_and_missing_mcp_target() {
        let home = PathBuf::from("/tmp/ringobom_nonexistent_home_for_audit_test");
        let mut snap = Snapshot::new(HostInfo::default(), Utc::now());
        snap.projects.push(ProjectSummary {
            name: "demo-proj".into(),
            path: "~/apps/demo-proj".into(),
            ecosystem: "python-uv".into(),
            lockfiles: vec!["uv.lock".into()],
            dependency_count: None,
        });
        snap.mcp_servers.push(McpServer {
            name: "demo".into(),
            client: "claude-desktop".into(),
            scope: Scope::Project,
            config_path: "~/apps/demo-proj/.agents/mcp_config.json".into(),
            project: Some("demo-proj".into()),
            transport: "stdio".into(),
            command: Some("/nonexistent/bin/fake-mcp-cmd".into()),
            args: vec![
                "-y".into(),
                "@example/mcp@latest".into(),
                ".agents/scripts/missing_server.py".into(),
            ],
            url: None,
            env_keys: vec!["API_KEY".into()],
            inline_secret_keys: vec!["API_KEY".into()],
            disabled: false,
        });

        run_static_audit(&mut snap, &home);
        assert!(
            snap.findings
                .iter()
                .any(|f| f.rule_id == "ai:inline_secret" && f.severity == Severity::High)
        );
        assert!(
            snap.findings
                .iter()
                .any(|f| f.rule_id == "ai:unpinned_mcp_version" && f.severity == Severity::Medium)
        );
        assert_eq!(
            snap.findings
                .iter()
                .filter(|f| f.rule_id == "ai:missing_mcp_target")
                .count(),
            2
        );
    }

    #[test]
    fn resolves_same_named_projects_by_longest_matching_config_path() {
        let home = unique_temp_dir("ringobom_audit_same_name");
        let _ = fs::remove_dir_all(&home);
        let work_script = home
            .join("work")
            .join("demo")
            .join("scripts")
            .join("srv.py");
        fs::create_dir_all(work_script.parent().unwrap()).unwrap();
        fs::write(&work_script, "# ok\n").unwrap();

        let mut snap = Snapshot::new(HostInfo::default(), Utc::now());
        snap.projects.push(ProjectSummary {
            name: "demo".into(),
            path: "~/personal/demo".into(),
            ecosystem: "python-uv".into(),
            lockfiles: vec![],
            dependency_count: None,
        });
        snap.projects.push(ProjectSummary {
            name: "demo".into(),
            path: "~/work/demo".into(),
            ecosystem: "python-uv".into(),
            lockfiles: vec![],
            dependency_count: None,
        });
        snap.mcp_servers.push(McpServer {
            name: "local-srv".into(),
            client: "project".into(),
            scope: Scope::Project,
            config_path: "~/work/demo/.agents/mcp_config.json".into(),
            project: Some("demo".into()),
            transport: "stdio".into(),
            command: Some("/bin/sh".into()),
            args: vec!["scripts/srv.py".into()],
            url: None,
            env_keys: vec![],
            inline_secret_keys: vec![],
            disabled: false,
        });

        snap.components.push(crate::model::Component {
            name: "Safari".into(),
            kind: crate::model::ComponentKind::OsApp,
            source: InstallSource::Manual,
            version: Some("18.0".into()),
            bundle_id: Some("com.apple.Safari".into()),
            source_path: Some("/Applications/Safari.app".into()),
            has_auto_updater: Some(false),
            metadata: std::collections::BTreeMap::new(),
        });

        run_static_audit(&mut snap, &home);
        assert!(
            !snap
                .findings
                .iter()
                .any(|f| f.rule_id == "ai:missing_mcp_target")
        );
        assert!(
            !snap
                .findings
                .iter()
                .any(|f| f.rule_id == "os:manual_app_no_updater")
        );

        let _ = fs::remove_dir_all(&home);
    }
}
