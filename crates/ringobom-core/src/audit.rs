use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::config::Config;
use crate::model::{
    AuditFinding, ComponentKind, InstallSource, Scope, Severity, Snapshot, finding_entity_id,
};

/// Filter criteria for querying `AuditFinding` entries.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AuditFilter {
    /// Exact severity match (when set, returns only findings with this severity).
    pub severity: Option<Severity>,
    /// Minimum severity threshold (when set, returns findings at or above this severity).
    pub min_severity: Option<Severity>,
    pub category: Option<String>,
    pub rule_id: Option<String>,
}

/// Severity counts across a category/rule-scoped set of audit findings.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuditSummary {
    pub critical: usize,
    pub high: usize,
    pub medium: usize,
    pub low: usize,
    pub info: usize,
    pub total: usize,
}

impl AuditSummary {
    pub fn from_findings<'a>(findings: impl IntoIterator<Item = &'a AuditFinding>) -> Self {
        let mut summary = Self::default();
        for f in findings {
            match f.severity {
                Severity::Critical => summary.critical += 1,
                Severity::High => summary.high += 1,
                Severity::Medium => summary.medium += 1,
                Severity::Low => summary.low += 1,
                Severity::Info => summary.info += 1,
            }
            summary.total += 1;
        }
        summary
    }

    pub fn has_at_or_above(&self, threshold: Severity) -> bool {
        match threshold {
            Severity::Critical => self.critical > 0,
            Severity::High => self.critical > 0 || self.high > 0,
            Severity::Medium => self.critical > 0 || self.high > 0 || self.medium > 0,
            Severity::Low => self.critical > 0 || self.high > 0 || self.medium > 0 || self.low > 0,
            Severity::Info => self.total > 0,
        }
    }
}

/// Enriched audit finding reference paired with its canonical ID and optional resolved target entity ID.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditFindingMatch<'a> {
    pub entity_id: String,
    pub target_entity_id: Option<String>,
    pub finding: &'a AuditFinding,
}

/// Result of applying `AuditFilter` to a `Snapshot`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditQueryResult<'a> {
    /// Severity summary over all findings matching `category` and `rule_id` (before `min_severity`).
    pub summary: AuditSummary,
    /// Findings meeting `min_severity` (or all scoped findings when `min_severity` is `None`).
    pub findings: Vec<AuditFindingMatch<'a>>,
    /// Number of scoped findings hidden by `min_severity`.
    pub hidden_count: usize,
}

/// Resolves an `AuditFinding.target` string back to a canonical snapshot `entity_id` when possible.
pub fn resolve_finding_target_id(snapshot: &Snapshot, finding: &AuditFinding) -> Option<String> {
    let target = finding.target.trim();
    if target.is_empty() {
        return None;
    }

    // 1. MCP server findings: "mcp:<name> (<config_path>)" or "mcp:<name>"
    if let Some(rest) = target.strip_prefix("mcp:") {
        if let Some(server) = snapshot
            .mcp_servers
            .iter()
            .find(|s| target == format!("mcp:{} ({})", s.name, s.config_path))
        {
            return Some(server.entity_id());
        }
        let matching: Vec<_> = snapshot
            .mcp_servers
            .iter()
            .filter(|s| s.name == rest)
            .collect();
        if matching.len() == 1 {
            return Some(matching[0].entity_id());
        }
    }

    // 2. Container image CVE findings: "<image_ref>:<pkg> (<trivy_target>)"
    // Checked before project findings because container references (e.g. "postgres:16-alpine")
    // contain ':' or '@' and must not be shadowed by a same-named local project ("postgres").
    if finding.category.eq_ignore_ascii_case("vulnerability") || finding.rule_id.starts_with("cve:")
    {
        let image_matches: Vec<_> = snapshot
            .components
            .iter()
            .filter(|c| {
                c.kind == ComponentKind::ContainerImage
                    && c.source_path.as_deref().is_some_and(|sp| {
                        (sp.contains(':') || sp.contains('@'))
                            && target
                                .strip_prefix(sp)
                                .is_some_and(|rest| rest.starts_with(':'))
                    })
            })
            .collect();
        if let Some(max_len) = image_matches
            .iter()
            .filter_map(|c| c.source_path.as_deref().map(str::len))
            .max()
        {
            let best: Vec<_> = image_matches
                .into_iter()
                .filter(|c| c.source_path.as_deref().map_or(0, str::len) == max_len)
                .collect();
            if best.len() == 1 {
                return Some(best[0].entity_id());
            }
            // Ambiguous match across multiple runtimes (e.g. same repo:tag in both Docker and Podman).
            return None;
        }
    }

    // 3. Project vulnerability findings: "<project_name>:<pkg> (<lockfile>)"
    if (finding.category.eq_ignore_ascii_case("vulnerability")
        || finding.rule_id.starts_with("cve:"))
        && let Some((project_name, tail)) = target.split_once(':')
    {
        let candidates: Vec<_> = snapshot
            .projects
            .iter()
            .filter(|p| p.name == project_name)
            .collect();
        if candidates.len() == 1 {
            return Some(candidates[0].entity_id());
        }
        if candidates.len() > 1
            && let Some(without_paren) = tail.strip_suffix(')')
            && let Some((_, lockfile)) = without_paren.rsplit_once(" (")
        {
            let by_lock: Vec<_> = candidates
                .iter()
                .copied()
                .filter(|p| {
                    let prefix = p.path.trim_end_matches('/');
                    let under_project = !prefix.is_empty()
                        && (lockfile == prefix
                            || lockfile
                                .strip_prefix(prefix)
                                .is_some_and(|rest| rest.starts_with('/')));
                    p.lockfiles.iter().any(|l| l == lockfile) || under_project
                })
                .collect();
            if by_lock.len() == 1 {
                return Some(by_lock[0].entity_id());
            }
        }
    }

    // 4. Component findings: exact source_path match, then unique name match
    if let Some(comp) = snapshot
        .components
        .iter()
        .find(|c| c.source_path.as_deref() == Some(target))
    {
        return Some(comp.entity_id());
    }
    let by_name: Vec<_> = snapshot
        .components
        .iter()
        .filter(|c| c.name == target)
        .collect();
    if by_name.len() == 1 {
        return Some(by_name[0].entity_id());
    }

    None
}

/// Filters `snapshot.findings` deterministically, computing category/rule-scoped severity summaries.
pub fn filter_findings<'a>(snapshot: &'a Snapshot, filter: &AuditFilter) -> AuditQueryResult<'a> {
    let category_filter = filter
        .category
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let rule_filter = filter
        .rule_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let scoped: Vec<(usize, &'a AuditFinding)> = snapshot
        .findings
        .iter()
        .enumerate()
        .filter(|(_, f)| {
            if let Some(cat) = category_filter
                && !f.category.eq_ignore_ascii_case(cat)
            {
                return false;
            }
            if let Some(rule) = rule_filter
                && !f.rule_id.eq_ignore_ascii_case(rule)
            {
                return false;
            }
            true
        })
        .collect();

    let summary = AuditSummary::from_findings(scoped.iter().map(|(_, f)| *f));

    let findings: Vec<AuditFindingMatch<'a>> = scoped
        .iter()
        .copied()
        .filter(|(_, f)| {
            filter.severity.is_none_or(|sev| f.severity == sev)
                && filter
                    .min_severity
                    .is_none_or(|min| f.severity.meets_threshold(min))
        })
        .map(|(idx, f)| AuditFindingMatch {
            entity_id: finding_entity_id(idx),
            target_entity_id: resolve_finding_target_id(snapshot, f),
            finding: f,
        })
        .collect();

    let hidden_count = scoped.len().saturating_sub(findings.len());

    AuditQueryResult {
        summary,
        findings,
        hidden_count,
    }
}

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
        let is_npx = Path::new(cmd.trim())
            .file_name()
            .and_then(|f| f.to_str())
            .is_some_and(|name| name == "npx");
        let is_npx_y = is_npx && server.args.iter().any(|a| a == "-y" || a == "--yes");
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

        if comp.kind == ComponentKind::ContainerImage {
            let target = comp
                .source_path
                .clone()
                .unwrap_or_else(|| comp.name.clone());
            if comp.version.as_deref() == Some("latest") {
                findings.push(AuditFinding {
                    rule_id: "container:unpinned_tag".to_string(),
                    severity: Severity::Medium,
                    category: "container".to_string(),
                    target: target.clone(),
                    message: format!("Container image '{target}' uses mutable ':latest' tag."),
                    remediation: Some(
                        "Pin an explicit version tag or immutable image digest (name@sha256:...) for reproducible builds."
                            .to_string(),
                    ),
                });
            }
            if comp.metadata.get("dangling").map(String::as_str) == Some("true") {
                findings.push(AuditFinding {
                    rule_id: "container:dangling_image".to_string(),
                    severity: Severity::Low,
                    category: "container".to_string(),
                    target: target.clone(),
                    message: format!(
                        "Dangling (untagged) container image '{target}' remains in local storage."
                    ),
                    remediation: Some(
                        "Remove unused dangling images with 'docker image prune' or 'podman image prune'."
                            .to_string(),
                    ),
                });
            }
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

    #[test]
    fn filter_findings_scopes_summary_and_resolves_targets() {
        let mut snap = Snapshot::new(HostInfo::default(), Utc::now());
        snap.mcp_servers.push(McpServer {
            name: "demo".into(),
            client: "claude".into(),
            scope: Scope::Global,
            config_path: "~/.claude.json".into(),
            project: None,
            transport: "stdio".into(),
            command: Some("npx".into()),
            args: vec![],
            url: None,
            env_keys: vec![],
            inline_secret_keys: vec!["KEY".into()],
            disabled: false,
        });
        snap.findings.push(AuditFinding {
            rule_id: "ai:inline_secret".into(),
            severity: Severity::High,
            category: "ai_agent".into(),
            target: "mcp:demo (~/.claude.json)".into(),
            message: "secret".into(),
            remediation: None,
        });
        snap.findings.push(AuditFinding {
            rule_id: "ai:info_note".into(),
            severity: Severity::Low,
            category: "ai_agent".into(),
            target: "mcp:demo (~/.claude.json)".into(),
            message: "low".into(),
            remediation: None,
        });
        snap.findings.push(AuditFinding {
            rule_id: "os:manual_app_no_updater".into(),
            severity: Severity::High,
            category: "os_app".into(),
            target: "/Applications/Demo.app".into(),
            message: "no updater".into(),
            remediation: None,
        });

        let res = filter_findings(
            &snap,
            &AuditFilter {
                severity: None,
                min_severity: Some(Severity::Medium),
                category: Some("ai_agent".into()),
                rule_id: None,
            },
        );
        assert_eq!(res.summary.high, 1);
        assert_eq!(res.summary.low, 1);
        assert_eq!(res.summary.total, 2);
        assert_eq!(res.findings.len(), 1);
        assert_eq!(res.hidden_count, 1);
        assert!(res.summary.has_at_or_above(Severity::High));
        assert!(!res.summary.has_at_or_above(Severity::Critical));
        assert_eq!(
            res.findings[0].target_entity_id.as_deref(),
            Some("mcp:global:claude:demo:~/.claude.json")
        );

        let exact_low = filter_findings(
            &snap,
            &AuditFilter {
                severity: Some(Severity::Low),
                min_severity: None,
                category: Some("ai_agent".into()),
                rule_id: None,
            },
        );
        assert_eq!(exact_low.summary.high, 1);
        assert_eq!(exact_low.summary.low, 1);
        assert_eq!(exact_low.findings.len(), 1);
        assert_eq!(exact_low.findings[0].finding.severity, Severity::Low);
        assert_eq!(exact_low.hidden_count, 1);
    }

    #[test]
    fn flags_container_latest_and_dangling_and_resolves_container_cve_targets() {
        let home = PathBuf::from("/tmp/ringobom_nonexistent_home_for_container_audit");
        let mut snap = Snapshot::new(HostInfo::default(), Utc::now());

        let mut dangling_meta = std::collections::BTreeMap::new();
        dangling_meta.insert("dangling".into(), "true".into());
        dangling_meta.insert("image_id".into(), "sha256:deadbeef".into());

        snap.components.push(crate::model::Component {
            name: "nginx".into(),
            kind: ComponentKind::ContainerImage,
            source: InstallSource::Docker,
            version: Some("latest".into()),
            bundle_id: None,
            source_path: Some("nginx:latest".into()),
            has_auto_updater: None,
            metadata: std::collections::BTreeMap::new(),
        });
        snap.components.push(crate::model::Component {
            name: "<none>".into(),
            kind: ComponentKind::ContainerImage,
            source: InstallSource::Podman,
            version: None,
            bundle_id: None,
            source_path: Some("sha256:deadbeef".into()),
            has_auto_updater: None,
            metadata: dangling_meta,
        });
        snap.components.push(crate::model::Component {
            name: "localhost:5000/app".into(),
            kind: ComponentKind::ContainerImage,
            source: InstallSource::Docker,
            version: Some("1.0".into()),
            bundle_id: None,
            source_path: Some("localhost:5000/app:1.0".into()),
            has_auto_updater: None,
            metadata: std::collections::BTreeMap::new(),
        });
        snap.findings.push(AuditFinding {
            rule_id: "cve:CVE-2026-1111".into(),
            severity: Severity::High,
            category: "vulnerability".into(),
            target: "localhost:5000/app:1.0:openssl (alpine 3.20)".into(),
            message: "CVE-2026-1111 in openssl".into(),
            remediation: None,
        });

        run_static_audit(&mut snap, &home);

        let container_res = filter_findings(
            &snap,
            &AuditFilter {
                severity: None,
                min_severity: None,
                category: Some("container".into()),
                rule_id: None,
            },
        );
        assert_eq!(container_res.findings.len(), 2);
        let unpinned = container_res
            .findings
            .iter()
            .find(|m| m.finding.rule_id == "container:unpinned_tag")
            .unwrap();
        assert_eq!(unpinned.finding.severity, Severity::Medium);
        assert_eq!(
            unpinned.target_entity_id.as_deref(),
            Some("component:container_image:docker:nginx:nginx:latest")
        );

        let dangling = container_res
            .findings
            .iter()
            .find(|m| m.finding.rule_id == "container:dangling_image")
            .unwrap();
        assert_eq!(dangling.finding.severity, Severity::Low);
        assert_eq!(
            dangling.target_entity_id.as_deref(),
            Some("component:container_image:podman:<none>:sha256:deadbeef")
        );

        let vuln_res = filter_findings(
            &snap,
            &AuditFilter {
                severity: None,
                min_severity: None,
                category: Some("vulnerability".into()),
                rule_id: None,
            },
        );
        assert_eq!(vuln_res.findings.len(), 1);
        assert_eq!(
            vuln_res.findings[0].target_entity_id.as_deref(),
            Some("component:container_image:docker:localhost:5000/app:localhost:5000/app:1.0")
        );
    }
}
