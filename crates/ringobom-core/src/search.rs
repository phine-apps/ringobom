use std::collections::BTreeMap;
use std::str::FromStr;

use anyhow::bail;
use serde::{Deserialize, Serialize};

use crate::model::{Snapshot, finding_entity_id};

pub const MAX_HITS_PER_LAYER: usize = 50;
pub const MAX_TOTAL_HITS: usize = 200;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[serde(rename_all = "snake_case")]
pub enum SearchLayer {
    Component,
    LaunchAgent,
    PkgReceipt,
    EditorExtension,
    Project,
    McpServer,
    AgentSkill,
    HookFile,
    InstructionFile,
    Finding,
}

impl FromStr for SearchLayer {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "component" | "components" => Ok(Self::Component),
            "launch_agent" | "launch-agent" | "launch_agents" | "launchd" => Ok(Self::LaunchAgent),
            "pkg_receipt" | "pkg-receipt" | "pkg_receipts" | "pkg" => Ok(Self::PkgReceipt),
            "editor_extension" | "editor-extension" | "editor_extensions" | "extension" => {
                Ok(Self::EditorExtension)
            }
            "project" | "projects" => Ok(Self::Project),
            "mcp_server" | "mcp-server" | "mcp_servers" | "mcp" => Ok(Self::McpServer),
            "agent_skill" | "agent-skill" | "agent_skills" | "skill" => Ok(Self::AgentSkill),
            "hook_file" | "hook-file" | "hook_files" | "hook" => Ok(Self::HookFile),
            "instruction_file" | "instruction-file" | "instruction_files" | "instruction" => {
                Ok(Self::InstructionFile)
            }
            "finding" | "findings" | "audit" => Ok(Self::Finding),
            other => bail!("invalid search layer '{other}'"),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SearchHit {
    pub layer: SearchLayer,
    pub entity_id: String,
    pub title: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subtitle: Option<String>,
    pub matched_field: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SearchResponse {
    pub query: String,
    pub total: usize,
    pub truncated: bool,
    pub groups: BTreeMap<SearchLayer, Vec<SearchHit>>,
}

fn contains_ci(haystack: &str, needle_lower: &str) -> bool {
    haystack.to_lowercase().contains(needle_lower)
}

fn opt_contains_ci(haystack: Option<&str>, needle_lower: &str) -> bool {
    haystack.is_some_and(|s| contains_ci(s, needle_lower))
}

fn layer_allowed(layers: Option<&[SearchLayer]>, layer: SearchLayer) -> bool {
    layers.is_none_or(|allowed| allowed.is_empty() || allowed.contains(&layer))
}

struct HitAccumulator {
    groups: BTreeMap<SearchLayer, Vec<SearchHit>>,
    total: usize,
    truncated: bool,
}

impl HitAccumulator {
    fn new() -> Self {
        Self {
            groups: BTreeMap::new(),
            total: 0,
            truncated: false,
        }
    }

    fn push(&mut self, hit: SearchHit) {
        let bucket = self.groups.entry(hit.layer).or_default();
        if bucket.len() >= MAX_HITS_PER_LAYER {
            self.truncated = true;
            return;
        }
        bucket.push(hit);
        self.total += 1;
    }

    fn finish(mut self, query: String) -> SearchResponse {
        if self.total <= MAX_TOTAL_HITS {
            return SearchResponse {
                query,
                total: self.total,
                truncated: self.truncated,
                groups: self.groups,
            };
        }

        // Fair round-robin allocation across layers so high-volume layers cannot
        // starve later layers such as SearchLayer::Finding.
        self.truncated = true;
        let layers: Vec<SearchLayer> = self.groups.keys().copied().collect();
        let mut taken: BTreeMap<SearchLayer, usize> = BTreeMap::new();
        let mut remaining = MAX_TOTAL_HITS;
        let mut made_progress = true;
        while remaining > 0 && made_progress {
            made_progress = false;
            for &layer in &layers {
                if remaining == 0 {
                    break;
                }
                let count = taken.entry(layer).or_insert(0);
                let avail = self.groups.get(&layer).map_or(0, Vec::len);
                if *count < avail {
                    *count += 1;
                    remaining -= 1;
                    made_progress = true;
                }
            }
        }

        let mut trimmed: BTreeMap<SearchLayer, Vec<SearchHit>> = BTreeMap::new();
        let mut total = 0;
        for (layer, mut hits) in self.groups {
            let keep = taken.get(&layer).copied().unwrap_or(0);
            if keep > 0 {
                hits.truncate(keep);
                total += hits.len();
                trimmed.insert(layer, hits);
            }
        }

        SearchResponse {
            query,
            total,
            truncated: true,
            groups: trimmed,
        }
    }
}

/// Performs deterministic, bounded, case-insensitive substring search across all `Snapshot` collections.
pub fn search_snapshot(
    snapshot: &Snapshot,
    query: &str,
    layers: Option<&[SearchLayer]>,
) -> SearchResponse {
    let trimmed = query.trim();
    if trimmed.is_empty() {
        return SearchResponse {
            query: String::new(),
            total: 0,
            truncated: false,
            groups: BTreeMap::new(),
        };
    }

    let needle = trimmed.to_lowercase();
    let mut acc = HitAccumulator::new();

    if layer_allowed(layers, SearchLayer::Component) {
        for c in &snapshot.components {
            let matched = if contains_ci(&c.name, &needle) {
                Some("name")
            } else if opt_contains_ci(c.bundle_id.as_deref(), &needle) {
                Some("bundle_id")
            } else if opt_contains_ci(c.source_path.as_deref(), &needle) {
                Some("source_path")
            } else if opt_contains_ci(c.version.as_deref(), &needle) {
                Some("version")
            } else if contains_ci(c.source.as_slug(), &needle) {
                Some("source")
            } else {
                None
            };
            if let Some(field) = matched {
                acc.push(SearchHit {
                    layer: SearchLayer::Component,
                    entity_id: c.entity_id(),
                    title: c.name.clone(),
                    subtitle: c
                        .version
                        .as_ref()
                        .map(|v| format!("{} · {}", c.source.as_slug(), v))
                        .or_else(|| Some(c.source.as_slug().to_string())),
                    matched_field: field.to_string(),
                });
            }
        }
    }

    if layer_allowed(layers, SearchLayer::LaunchAgent) {
        for la in &snapshot.launch_agents {
            let matched = if contains_ci(&la.label, &needle) {
                Some("label")
            } else if opt_contains_ci(la.program.as_deref(), &needle) {
                Some("program")
            } else if contains_ci(&la.plist_path, &needle) {
                Some("plist_path")
            } else {
                None
            };
            if let Some(field) = matched {
                acc.push(SearchHit {
                    layer: SearchLayer::LaunchAgent,
                    entity_id: la.entity_id(),
                    title: la.label.clone(),
                    subtitle: la.program.clone().or_else(|| Some(la.plist_path.clone())),
                    matched_field: field.to_string(),
                });
            }
        }
    }

    if layer_allowed(layers, SearchLayer::PkgReceipt) {
        for pkg in &snapshot.pkg_receipts {
            let matched = if contains_ci(&pkg.package_id, &needle) {
                Some("package_id")
            } else if opt_contains_ci(pkg.version.as_deref(), &needle) {
                Some("version")
            } else {
                None
            };
            if let Some(field) = matched {
                acc.push(SearchHit {
                    layer: SearchLayer::PkgReceipt,
                    entity_id: pkg.entity_id(),
                    title: pkg.package_id.clone(),
                    subtitle: pkg.version.clone(),
                    matched_field: field.to_string(),
                });
            }
        }
    }

    if layer_allowed(layers, SearchLayer::EditorExtension) {
        for ext in &snapshot.editor_extensions {
            let matched = if contains_ci(&ext.id, &needle) {
                Some("id")
            } else if contains_ci(&ext.editor, &needle) {
                Some("editor")
            } else if opt_contains_ci(ext.version.as_deref(), &needle) {
                Some("version")
            } else if contains_ci(&ext.path, &needle) {
                Some("path")
            } else {
                None
            };
            if let Some(field) = matched {
                acc.push(SearchHit {
                    layer: SearchLayer::EditorExtension,
                    entity_id: ext.entity_id(),
                    title: ext.id.clone(),
                    subtitle: Some(match &ext.version {
                        Some(v) => format!("{} · {v}", ext.editor),
                        None => ext.editor.clone(),
                    }),
                    matched_field: field.to_string(),
                });
            }
        }
    }

    if layer_allowed(layers, SearchLayer::Project) {
        for proj in &snapshot.projects {
            let matched = if contains_ci(&proj.name, &needle) {
                Some("name")
            } else if contains_ci(&proj.path, &needle) {
                Some("path")
            } else if contains_ci(&proj.ecosystem, &needle) {
                Some("ecosystem")
            } else if proj.lockfiles.iter().any(|l| contains_ci(l, &needle)) {
                Some("lockfiles")
            } else {
                None
            };
            if let Some(field) = matched {
                acc.push(SearchHit {
                    layer: SearchLayer::Project,
                    entity_id: proj.entity_id(),
                    title: proj.name.clone(),
                    subtitle: Some(format!("{} · {}", proj.ecosystem, proj.path)),
                    matched_field: field.to_string(),
                });
            }
        }
    }

    if layer_allowed(layers, SearchLayer::McpServer) {
        for mcp in &snapshot.mcp_servers {
            let matched = if contains_ci(&mcp.name, &needle) {
                Some("name")
            } else if contains_ci(&mcp.client, &needle) {
                Some("client")
            } else if opt_contains_ci(mcp.command.as_deref(), &needle) {
                Some("command")
            } else if mcp.args.iter().any(|a| contains_ci(a, &needle)) {
                Some("args")
            } else if opt_contains_ci(mcp.url.as_deref(), &needle) {
                Some("url")
            } else if contains_ci(&mcp.config_path, &needle) {
                Some("config_path")
            } else if opt_contains_ci(mcp.project.as_deref(), &needle) {
                Some("project")
            } else if mcp.env_keys.iter().any(|k| contains_ci(k, &needle)) {
                Some("env_keys")
            } else if mcp
                .inline_secret_keys
                .iter()
                .any(|k| contains_ci(k, &needle))
            {
                Some("inline_secret_keys")
            } else {
                None
            };
            if let Some(field) = matched {
                acc.push(SearchHit {
                    layer: SearchLayer::McpServer,
                    entity_id: mcp.entity_id(),
                    title: mcp.name.clone(),
                    subtitle: Some(format!("{} · {}", mcp.client, mcp.transport)),
                    matched_field: field.to_string(),
                });
            }
        }
    }

    if layer_allowed(layers, SearchLayer::AgentSkill) {
        for skill in &snapshot.agent_skills {
            let matched = if contains_ci(&skill.name, &needle) {
                Some("name")
            } else if contains_ci(&skill.path, &needle) {
                Some("path")
            } else if opt_contains_ci(skill.project.as_deref(), &needle) {
                Some("project")
            } else {
                None
            };
            if let Some(field) = matched {
                acc.push(SearchHit {
                    layer: SearchLayer::AgentSkill,
                    entity_id: skill.entity_id(),
                    title: skill.name.clone(),
                    subtitle: Some(skill.path.clone()),
                    matched_field: field.to_string(),
                });
            }
        }
    }

    if layer_allowed(layers, SearchLayer::HookFile) {
        for hook in &snapshot.hook_files {
            let matched = if contains_ci(&hook.path, &needle) {
                Some("path")
            } else if opt_contains_ci(hook.project.as_deref(), &needle) {
                Some("project")
            } else {
                None
            };
            if let Some(field) = matched {
                acc.push(SearchHit {
                    layer: SearchLayer::HookFile,
                    entity_id: hook.entity_id(),
                    title: hook.path.clone(),
                    subtitle: hook.project.clone(),
                    matched_field: field.to_string(),
                });
            }
        }
    }

    if layer_allowed(layers, SearchLayer::InstructionFile) {
        for instr in &snapshot.instruction_files {
            let matched = if contains_ci(&instr.path, &needle) {
                Some("path")
            } else if opt_contains_ci(instr.project.as_deref(), &needle) {
                Some("project")
            } else {
                None
            };
            if let Some(field) = matched {
                acc.push(SearchHit {
                    layer: SearchLayer::InstructionFile,
                    entity_id: instr.entity_id(),
                    title: instr.path.clone(),
                    subtitle: instr.project.clone(),
                    matched_field: field.to_string(),
                });
            }
        }
    }

    if layer_allowed(layers, SearchLayer::Finding) {
        for (idx, finding) in snapshot.findings.iter().enumerate() {
            let matched = if contains_ci(&finding.rule_id, &needle) {
                Some("rule_id")
            } else if contains_ci(&finding.target, &needle) {
                Some("target")
            } else if contains_ci(&finding.message, &needle) {
                Some("message")
            } else if contains_ci(&finding.category, &needle) {
                Some("category")
            } else if opt_contains_ci(finding.remediation.as_deref(), &needle) {
                Some("remediation")
            } else {
                None
            };
            if let Some(field) = matched {
                acc.push(SearchHit {
                    layer: SearchLayer::Finding,
                    entity_id: finding_entity_id(idx),
                    title: format!("[{:?}] {}", finding.severity, finding.rule_id),
                    subtitle: Some(finding.target.clone()),
                    matched_field: field.to_string(),
                });
            }
        }
    }

    acc.finish(trimmed.to_string())
}

#[cfg(test)]
mod tests {
    use chrono::Utc;

    use super::*;
    use crate::model::{
        AuditFinding, Component, ComponentKind, HostInfo, InstallSource, ProjectSummary, Severity,
    };

    #[test]
    fn searches_across_multiple_layers_deterministically() {
        let mut snap = Snapshot::new(HostInfo::default(), Utc::now());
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
        snap.projects.push(ProjectSummary {
            name: "ripgrep-demo".into(),
            path: "~/apps/ripgrep-demo".into(),
            ecosystem: "rust".into(),
            lockfiles: vec!["Cargo.lock".into()],
            dependency_count: Some(12),
        });
        snap.findings.push(AuditFinding {
            rule_id: "os:info".into(),
            severity: Severity::Info,
            category: "os_app".into(),
            target: "ripgrep".into(),
            message: "ripgrep notice".into(),
            remediation: None,
        });
        snap.normalize();

        let res = search_snapshot(&snap, "RIPGREP", None);
        assert_eq!(res.total, 3);
        assert!(!res.truncated);
        assert_eq!(res.groups[&SearchLayer::Component].len(), 1);
        assert_eq!(res.groups[&SearchLayer::Project].len(), 1);
        assert_eq!(res.groups[&SearchLayer::Finding].len(), 1);
        assert_eq!(
            res.groups[&SearchLayer::Project][0].entity_id,
            "project:~/apps/ripgrep-demo"
        );

        let filtered = search_snapshot(&snap, "ripgrep", Some(&[SearchLayer::Project]));
        assert_eq!(filtered.total, 1);
        assert!(filtered.groups.contains_key(&SearchLayer::Project));
        assert!(!filtered.groups.contains_key(&SearchLayer::Component));
    }

    #[test]
    fn whitespace_query_returns_empty_result() {
        let snap = Snapshot::new(HostInfo::default(), Utc::now());
        let res = search_snapshot(&snap, "   \t ", None);
        assert_eq!(res.total, 0);
        assert!(!res.truncated);
        assert!(res.groups.is_empty());
    }

    #[test]
    fn enforces_per_layer_hit_cap() {
        let mut snap = Snapshot::new(HostInfo::default(), Utc::now());
        for i in 0..70 {
            snap.components.push(Component {
                name: format!("tool-{i:03}"),
                kind: ComponentKind::BrewFormula,
                source: InstallSource::BrewFormula,
                version: Some("1.0.0".into()),
                bundle_id: None,
                source_path: None,
                has_auto_updater: None,
                metadata: BTreeMap::new(),
            });
        }
        snap.normalize();
        let res = search_snapshot(&snap, "tool-", None);
        assert_eq!(res.total, MAX_HITS_PER_LAYER);
        assert!(res.truncated);
    }
}
