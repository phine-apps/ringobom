use std::collections::BTreeMap;
use std::str::FromStr;

use anyhow::bail;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::SCHEMA_VERSION;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Snapshot {
    pub schema_version: u32,
    pub generated_at: DateTime<Utc>,
    pub host: HostInfo,
    pub components: Vec<Component>,
    pub launch_agents: Vec<LaunchAgent>,
    pub projects: Vec<ProjectSummary>,
    pub mcp_servers: Vec<McpServer>,
    pub agent_skills: Vec<AgentSkill>,
    pub hook_files: Vec<HookFile>,
    pub instruction_files: Vec<InstructionFile>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pkg_receipts: Vec<PkgReceipt>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub editor_extensions: Vec<EditorExtension>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub coverage: Vec<CollectorCoverage>,
    pub findings: Vec<AuditFinding>,
    pub warnings: Vec<String>,
}

impl Snapshot {
    pub fn new(host: HostInfo, generated_at: DateTime<Utc>) -> Self {
        Self {
            schema_version: SCHEMA_VERSION,
            generated_at,
            host,
            components: Vec::new(),
            launch_agents: Vec::new(),
            projects: Vec::new(),
            mcp_servers: Vec::new(),
            agent_skills: Vec::new(),
            hook_files: Vec::new(),
            instruction_files: Vec::new(),
            pkg_receipts: Vec::new(),
            editor_extensions: Vec::new(),
            coverage: Vec::new(),
            findings: Vec::new(),
            warnings: Vec::new(),
        }
    }

    /// Sorts and deduplicates all collections deterministically so repeated scans produce clean git diffs.
    pub fn normalize(&mut self) {
        self.components.sort_by(|a, b| {
            (
                a.kind.sort_rank(),
                a.name.to_lowercase(),
                a.name.as_str(),
                a.source.sort_rank(),
                a.source_path.as_deref().unwrap_or(""),
                a.version.as_deref().unwrap_or(""),
            )
                .cmp(&(
                    b.kind.sort_rank(),
                    b.name.to_lowercase(),
                    b.name.as_str(),
                    b.source.sort_rank(),
                    b.source_path.as_deref().unwrap_or(""),
                    b.version.as_deref().unwrap_or(""),
                ))
        });
        self.components.dedup();

        self.launch_agents.sort_by(|a, b| {
            (a.scope.sort_rank(), a.label.as_str(), a.plist_path.as_str()).cmp(&(
                b.scope.sort_rank(),
                b.label.as_str(),
                b.plist_path.as_str(),
            ))
        });
        self.launch_agents.dedup();

        for project in &mut self.projects {
            project.lockfiles.sort();
            project.lockfiles.dedup();
        }
        self.projects.sort_by(|a, b| {
            (a.name.to_lowercase(), a.name.as_str(), a.path.as_str()).cmp(&(
                b.name.to_lowercase(),
                b.name.as_str(),
                b.path.as_str(),
            ))
        });
        self.projects.dedup();

        for server in &mut self.mcp_servers {
            server.env_keys.sort();
            server.env_keys.dedup();
            server.inline_secret_keys.sort();
            server.inline_secret_keys.dedup();
        }
        self.mcp_servers.sort_by(|a, b| {
            (
                a.scope.sort_rank(),
                a.client.as_str(),
                a.name.to_lowercase(),
                a.name.as_str(),
                a.config_path.as_str(),
            )
                .cmp(&(
                    b.scope.sort_rank(),
                    b.client.as_str(),
                    b.name.to_lowercase(),
                    b.name.as_str(),
                    b.config_path.as_str(),
                ))
        });
        self.mcp_servers.dedup();

        self.agent_skills.sort_by(|a, b| {
            (
                a.scope.sort_rank(),
                a.name.to_lowercase(),
                a.name.as_str(),
                a.path.as_str(),
            )
                .cmp(&(
                    b.scope.sort_rank(),
                    b.name.to_lowercase(),
                    b.name.as_str(),
                    b.path.as_str(),
                ))
        });
        self.agent_skills.dedup();

        self.hook_files.sort_by(|a, b| {
            (a.scope.sort_rank(), a.path.as_str()).cmp(&(b.scope.sort_rank(), b.path.as_str()))
        });
        self.hook_files.dedup();

        self.instruction_files.sort_by(|a, b| {
            (a.scope.sort_rank(), a.path.as_str()).cmp(&(b.scope.sort_rank(), b.path.as_str()))
        });
        self.instruction_files.dedup();

        self.pkg_receipts.sort_by(|a, b| {
            (
                a.package_id.to_lowercase(),
                a.package_id.as_str(),
                a.version.as_deref().unwrap_or(""),
            )
                .cmp(&(
                    b.package_id.to_lowercase(),
                    b.package_id.as_str(),
                    b.version.as_deref().unwrap_or(""),
                ))
        });
        self.pkg_receipts.dedup();

        self.editor_extensions.sort_by(|a, b| {
            (
                a.editor.to_lowercase(),
                a.editor.as_str(),
                a.id.to_lowercase(),
                a.id.as_str(),
                a.path.as_str(),
            )
                .cmp(&(
                    b.editor.to_lowercase(),
                    b.editor.as_str(),
                    b.id.to_lowercase(),
                    b.id.as_str(),
                    b.path.as_str(),
                ))
        });
        self.editor_extensions.dedup();

        self.findings.sort_by(|a, b| {
            (
                a.severity.sort_rank(),
                a.rule_id.as_str(),
                a.target.as_str(),
                a.message.as_str(),
            )
                .cmp(&(
                    b.severity.sort_rank(),
                    b.rule_id.as_str(),
                    b.target.as_str(),
                    b.message.as_str(),
                ))
        });
        self.findings.dedup();

        self.warnings.sort();
        self.warnings.dedup();
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HostInfo {
    pub os: String,
    pub arch: String,
}

impl Default for HostInfo {
    fn default() -> Self {
        Self {
            os: std::env::consts::OS.to_string(),
            arch: std::env::consts::ARCH.to_string(),
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[serde(rename_all = "snake_case")]
pub enum ComponentKind {
    OsApp,
    BrewFormula,
    BrewCask,
    GlobalCli,
    StrayBinary,
    ContainerImage,
}

impl ComponentKind {
    fn sort_rank(self) -> u8 {
        match self {
            Self::OsApp => 0,
            Self::BrewCask => 1,
            Self::BrewFormula => 2,
            Self::GlobalCli => 3,
            Self::StrayBinary => 4,
            Self::ContainerImage => 5,
        }
    }

    pub fn as_slug(self) -> &'static str {
        match self {
            Self::OsApp => "os_app",
            Self::BrewFormula => "brew_formula",
            Self::BrewCask => "brew_cask",
            Self::GlobalCli => "global_cli",
            Self::StrayBinary => "stray_binary",
            Self::ContainerImage => "container_image",
        }
    }
}

impl FromStr for ComponentKind {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "app" | "os_app" | "os-app" => Ok(Self::OsApp),
            "cask" | "brew_cask" | "brew-cask" => Ok(Self::BrewCask),
            "formula" | "brew_formula" | "brew-formula" => Ok(Self::BrewFormula),
            "cli" | "global_cli" | "global-cli" => Ok(Self::GlobalCli),
            "stray" | "stray_binary" | "stray-binary" => Ok(Self::StrayBinary),
            "image" | "container" | "container_image" | "container-image" | "docker" => {
                Ok(Self::ContainerImage)
            }
            other => bail!(
                "invalid component kind '{other}' (expected app, cask, formula, cli, stray, or image)"
            ),
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[serde(rename_all = "snake_case")]
pub enum InstallSource {
    BrewFormula,
    BrewCask,
    MacAppStore,
    Manual,
    UvTool,
    NpmGlobal,
    Cargo,
    UnmanagedBinary,
    Docker,
    Podman,
    Unknown,
}

impl InstallSource {
    fn sort_rank(self) -> u8 {
        match self {
            Self::BrewCask => 0,
            Self::BrewFormula => 1,
            Self::MacAppStore => 2,
            Self::Manual => 3,
            Self::UvTool => 4,
            Self::NpmGlobal => 5,
            Self::Cargo => 6,
            Self::UnmanagedBinary => 7,
            Self::Docker => 8,
            Self::Podman => 9,
            Self::Unknown => 10,
        }
    }

    pub fn as_slug(self) -> &'static str {
        match self {
            Self::BrewFormula => "brew_formula",
            Self::BrewCask => "brew_cask",
            Self::MacAppStore => "mac_app_store",
            Self::Manual => "manual",
            Self::UvTool => "uv_tool",
            Self::NpmGlobal => "npm_global",
            Self::Cargo => "cargo",
            Self::UnmanagedBinary => "unmanaged_binary",
            Self::Docker => "docker",
            Self::Podman => "podman",
            Self::Unknown => "unknown",
        }
    }
}

impl FromStr for InstallSource {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "manual" => Ok(Self::Manual),
            "mas" | "mac_app_store" | "mac-app-store" => Ok(Self::MacAppStore),
            "brew_cask" | "brew-cask" => Ok(Self::BrewCask),
            "brew_formula" | "brew-formula" => Ok(Self::BrewFormula),
            "uv_tool" | "uv-tool" => Ok(Self::UvTool),
            "npm_global" | "npm-global" => Ok(Self::NpmGlobal),
            "cargo" => Ok(Self::Cargo),
            "unmanaged_binary" | "unmanaged-binary" => Ok(Self::UnmanagedBinary),
            "docker" => Ok(Self::Docker),
            "podman" => Ok(Self::Podman),
            "unknown" => Ok(Self::Unknown),
            other => bail!("invalid install source '{other}'"),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Component {
    pub name: String,
    pub kind: ComponentKind,
    pub source: InstallSource,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bundle_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub has_auto_updater: Option<bool>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub metadata: BTreeMap<String, String>,
}

impl Component {
    /// Returns a deterministic canonical identifier for cross-referencing across search, audit, and graph views.
    pub fn entity_id(&self) -> String {
        format!(
            "component:{}:{}:{}:{}",
            self.kind.as_slug(),
            self.source.as_slug(),
            self.name,
            self.source_path.as_deref().unwrap_or("")
        )
    }
}

#[derive(
    Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord, Hash, Default,
)]
#[serde(rename_all = "snake_case")]
pub enum LaunchdScope {
    #[default]
    UserAgent,
    GlobalAgent,
    GlobalDaemon,
}

impl LaunchdScope {
    fn sort_rank(self) -> u8 {
        match self {
            Self::UserAgent => 0,
            Self::GlobalAgent => 1,
            Self::GlobalDaemon => 2,
        }
    }

    pub fn as_slug(self) -> &'static str {
        match self {
            Self::UserAgent => "user_agent",
            Self::GlobalAgent => "global_agent",
            Self::GlobalDaemon => "global_daemon",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LaunchAgent {
    pub label: String,
    #[serde(default)]
    pub scope: LaunchdScope,
    pub plist_path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub program: Option<String>,
    pub run_at_load: bool,
    pub disabled: bool,
}

impl LaunchAgent {
    pub fn entity_id(&self) -> String {
        format!(
            "launchd:{}:{}:{}",
            self.scope.as_slug(),
            self.label,
            self.plist_path
        )
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PkgReceipt {
    pub package_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub install_time: Option<i64>,
}

impl PkgReceipt {
    pub fn entity_id(&self) -> String {
        format!("pkg:{}", self.package_id)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EditorExtension {
    pub editor: String,
    pub id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    pub path: String,
}

impl EditorExtension {
    pub fn entity_id(&self) -> String {
        format!("ext:{}:{}:{}", self.editor, self.id, self.path)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CollectorCoverage {
    pub collector: String,
    pub status: String,
    pub item_count: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProjectSummary {
    pub name: String,
    pub path: String,
    pub ecosystem: String,
    pub lockfiles: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dependency_count: Option<usize>,
}

impl ProjectSummary {
    pub fn entity_id(&self) -> String {
        format!("project:{}", self.path)
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[serde(rename_all = "snake_case")]
pub enum Scope {
    Global,
    Project,
}

impl Scope {
    fn sort_rank(self) -> u8 {
        match self {
            Self::Global => 0,
            Self::Project => 1,
        }
    }

    pub fn as_slug(self) -> &'static str {
        match self {
            Self::Global => "global",
            Self::Project => "project",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct McpServer {
    pub name: String,
    pub client: String,
    pub scope: Scope,
    pub config_path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub project: Option<String>,
    pub transport: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub args: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    /// Only environment variable key names are stored; secret values are never retained.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub env_keys: Vec<String>,
    /// Keys whose values looked like inline secrets at parse time (values discarded).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub inline_secret_keys: Vec<String>,
    pub disabled: bool,
}

impl McpServer {
    pub fn entity_id(&self) -> String {
        format!(
            "mcp:{}:{}:{}:{}",
            self.scope.as_slug(),
            self.client,
            self.name,
            self.config_path
        )
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AgentSkill {
    pub name: String,
    pub scope: Scope,
    pub path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub project: Option<String>,
}

impl AgentSkill {
    pub fn entity_id(&self) -> String {
        format!("skill:{}:{}:{}", self.scope.as_slug(), self.name, self.path)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HookFile {
    pub scope: Scope,
    pub path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub project: Option<String>,
}

impl HookFile {
    pub fn entity_id(&self) -> String {
        format!("hook:{}:{}", self.scope.as_slug(), self.path)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct InstructionFile {
    pub scope: Scope,
    pub path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub project: Option<String>,
}

impl InstructionFile {
    pub fn entity_id(&self) -> String {
        format!("instr:{}:{}", self.scope.as_slug(), self.path)
    }
}

/// Returns the canonical identifier for an `AuditFinding` at `index` in a normalized snapshot.
pub fn finding_entity_id(index: usize) -> String {
    format!("finding:{index}")
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[serde(rename_all = "UPPERCASE")]
pub enum Severity {
    Critical,
    High,
    Medium,
    Low,
    Info,
}

impl Severity {
    fn sort_rank(self) -> u8 {
        match self {
            Self::Critical => 0,
            Self::High => 1,
            Self::Medium => 2,
            Self::Low => 3,
            Self::Info => 4,
        }
    }

    pub fn meets_threshold(self, threshold: Severity) -> bool {
        self.sort_rank() <= threshold.sort_rank()
    }
}

impl FromStr for Severity {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_uppercase().as_str() {
            "CRITICAL" => Ok(Self::Critical),
            "HIGH" => Ok(Self::High),
            "MEDIUM" => Ok(Self::Medium),
            "LOW" => Ok(Self::Low),
            "INFO" => Ok(Self::Info),
            other => {
                bail!("invalid severity '{other}' (expected critical, high, medium, low, or info)")
            }
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuditFinding {
    pub rule_id: String,
    pub severity: Severity,
    pub category: String,
    pub target: String,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remediation: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct McpServerChange {
    pub name: String,
    pub client: String,
    pub config_path: String,
    pub changed_fields: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct DiffReport {
    pub added_components: Vec<Component>,
    pub removed_components: Vec<Component>,
    pub updated_components: Vec<VersionChange>,
    pub added_mcp_servers: Vec<McpServer>,
    pub removed_mcp_servers: Vec<McpServer>,
    pub modified_mcp_servers: Vec<McpServerChange>,
    pub added_hook_files: Vec<HookFile>,
    pub removed_hook_files: Vec<HookFile>,
    pub added_projects: Vec<ProjectSummary>,
    pub removed_projects: Vec<ProjectSummary>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub added_pkg_receipts: Vec<PkgReceipt>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub removed_pkg_receipts: Vec<PkgReceipt>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub added_editor_extensions: Vec<EditorExtension>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub removed_editor_extensions: Vec<EditorExtension>,
    pub added_findings: Vec<AuditFinding>,
    pub resolved_findings: Vec<AuditFinding>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VersionChange {
    pub name: String,
    pub kind: ComponentKind,
    pub source: InstallSource,
    pub old_version: Option<String>,
    pub new_version: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_produces_deterministic_order_and_deduplicates() {
        let ts = DateTime::parse_from_rfc3339("2026-12-22T00:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let mut s1 = Snapshot::new(
            HostInfo {
                os: "macos".into(),
                arch: "aarch64".into(),
            },
            ts,
        );
        let mut s2 = s1.clone();

        let a = Component {
            name: "Zed".into(),
            kind: ComponentKind::OsApp,
            source: InstallSource::Manual,
            version: Some("0.180.0".into()),
            bundle_id: Some("dev.zed.Zed".into()),
            source_path: Some("/Applications/Zed.app".into()),
            has_auto_updater: Some(true),
            metadata: BTreeMap::new(),
        };
        let b = Component {
            name: "ripgrep".into(),
            kind: ComponentKind::BrewFormula,
            source: InstallSource::BrewFormula,
            version: Some("14.1.0".into()),
            bundle_id: None,
            source_path: None,
            has_auto_updater: None,
            metadata: BTreeMap::new(),
        };

        s1.components = vec![b.clone(), a.clone(), a.clone()];
        s2.components = vec![a, b];

        s1.normalize();
        s2.normalize();

        assert_eq!(s1, s2);
        assert_eq!(s1.components.len(), 2);
    }

    #[test]
    fn severity_strict_parsing_rejects_unknown() {
        assert_eq!(Severity::from_str("high").unwrap(), Severity::High);
        assert!(Severity::from_str("critcal").is_err());
    }

    #[test]
    fn deserializes_v01_snapshot_without_v02_fields() {
        let v01_json = r#"{
          "schema_version": 1,
          "generated_at": "2026-12-22T00:00:00Z",
          "host": { "os": "macos", "arch": "aarch64" },
          "components": [],
          "launch_agents": [{
            "label": "com.example.sync",
            "plist_path": "~/Library/LaunchAgents/com.example.sync.plist",
            "program": "~/bin/sync",
            "run_at_load": true,
            "disabled": false
          }],
          "projects": [],
          "mcp_servers": [],
          "agent_skills": [],
          "hook_files": [],
          "instruction_files": [],
          "findings": [],
          "warnings": []
        }"#;

        let snap: Snapshot = serde_json::from_str(v01_json).unwrap();
        assert_eq!(snap.launch_agents[0].scope, LaunchdScope::UserAgent);
        assert!(snap.pkg_receipts.is_empty());
        assert!(snap.editor_extensions.is_empty());
        assert!(snap.coverage.is_empty());
    }
}
