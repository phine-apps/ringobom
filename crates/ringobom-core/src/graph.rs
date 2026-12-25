use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::str::FromStr;

use anyhow::bail;
use serde::{Deserialize, Serialize};

use crate::audit::resolve_finding_target_id;
use crate::model::{Component, ProjectSummary, Scope, Severity, Snapshot, finding_entity_id};

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum GraphScope {
    #[default]
    All,
    Ai,
    Apps,
    Projects,
    Risks,
}

impl FromStr for GraphScope {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "" | "all" => Ok(Self::All),
            "ai" => Ok(Self::Ai),
            "apps" => Ok(Self::Apps),
            "projects" => Ok(Self::Projects),
            "risks" => Ok(Self::Risks),
            other => {
                bail!("invalid graph scope '{other}' (expected all, ai, apps, projects, or risks)")
            }
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[serde(rename_all = "snake_case")]
pub enum GraphNodeKind {
    AiClient,
    McpServer,
    Component,
    LaunchAgent,
    PkgReceipt,
    Project,
    AgentSkill,
    HookFile,
    InstructionFile,
    AuditFinding,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[serde(rename_all = "snake_case")]
pub enum GraphEdgeKind {
    Configures,
    Invokes,
    Owns,
    Launches,
    Flags,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GraphNode {
    pub id: String,
    pub kind: GraphNodeKind,
    pub label: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subtitle: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub severity: Option<Severity>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub metadata: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
pub struct GraphEdge {
    pub source: String,
    pub target: String,
    pub kind: GraphEdgeKind,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GraphStats {
    pub node_count: usize,
    pub edge_count: usize,
    pub finding_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WorkstationGraph {
    pub scope: GraphScope,
    pub nodes: Vec<GraphNode>,
    pub edges: Vec<GraphEdge>,
    pub stats: GraphStats,
}

fn command_basename(cmd: &str) -> Option<String> {
    let trimmed = cmd.trim();
    if trimmed.is_empty() {
        return None;
    }
    Path::new(trimmed)
        .file_name()
        .and_then(|f| f.to_str())
        .map(|s| s.to_ascii_lowercase())
}

fn runtime_component_matches(cmd_base: &str, comp: &Component) -> bool {
    let name_lower = comp.name.to_ascii_lowercase();
    if name_lower == cmd_base {
        return true;
    }
    match cmd_base {
        "npx" | "npm" | "node" => name_lower == "node" || name_lower.starts_with("node@"),
        "uvx" | "uv" => name_lower == "uv",
        "python" | "python3" | "pip" | "pip3" => {
            name_lower == "python" || name_lower == "python3" || name_lower.starts_with("python@")
        }
        "cargo" | "rustc" => name_lower == "rust" || name_lower == "rustup",
        "deno" => name_lower == "deno",
        "bun" | "bunx" => name_lower == "bun",
        _ => false,
    }
}

fn resolve_owner_project<'a>(
    projects: &'a [ProjectSummary],
    asset_path: &str,
    project_name: Option<&str>,
) -> Option<&'a ProjectSummary> {
    let by_path = projects
        .iter()
        .filter(|p| {
            let prefix = p.path.trim_end_matches('/');
            !prefix.is_empty()
                && (asset_path == prefix
                    || asset_path
                        .strip_prefix(prefix)
                        .is_some_and(|rest| rest.starts_with('/')))
        })
        .max_by_key(|p| p.path.len());

    if by_path.is_some() {
        return by_path;
    }

    if let Some(name) = project_name {
        let matching: Vec<_> = projects.iter().filter(|p| p.name == name).collect();
        if matching.len() == 1 {
            return Some(matching[0]);
        }
    }
    None
}

fn launch_agent_matches_component(program: Option<&str>, label: &str, comp: &Component) -> bool {
    if let (Some(prog), Some(src_path)) = (program, comp.source_path.as_deref()) {
        let src_clean = src_path.trim_end_matches('/');
        if src_clean.ends_with(".app")
            && (prog == src_clean
                || prog
                    .strip_prefix(src_clean)
                    .is_some_and(|rest| rest.starts_with('/')))
        {
            return true;
        }
    }

    if let Some(bid) = comp.bundle_id.as_deref() {
        let label_lower = label.to_ascii_lowercase();
        let bid_lower = bid.to_ascii_lowercase();
        if !bid_lower.is_empty()
            && (label_lower == bid_lower
                || label_lower
                    .strip_prefix(&bid_lower)
                    .is_some_and(|rest| rest.starts_with('.')))
        {
            return true;
        }
    }

    false
}

/// Builds a deterministic Tier 1 workstation relationship graph offline from a `Snapshot`.
pub fn build_workstation_graph(snapshot: &Snapshot, scope: GraphScope) -> WorkstationGraph {
    let mut all_nodes: BTreeMap<String, GraphNode> = BTreeMap::new();
    let mut edges_set: BTreeSet<GraphEdge> = BTreeSet::new();

    // Index components (inserted on demand when linked by edges or findings)
    let mut comp_nodes: BTreeMap<String, GraphNode> = BTreeMap::new();
    for c in &snapshot.components {
        let id = c.entity_id();
        let mut metadata = BTreeMap::new();
        metadata.insert("kind".into(), c.kind.as_slug().into());
        metadata.insert("source".into(), c.source.as_slug().into());
        if let Some(ref v) = c.version {
            metadata.insert("version".into(), v.clone());
        }
        if let Some(ref p) = c.source_path {
            metadata.insert("source_path".into(), p.clone());
        }
        if let Some(ref b) = c.bundle_id {
            metadata.insert("bundle_id".into(), b.clone());
        }
        comp_nodes.insert(
            id.clone(),
            GraphNode {
                id,
                kind: GraphNodeKind::Component,
                label: c.name.clone(),
                subtitle: c
                    .version
                    .clone()
                    .or_else(|| Some(c.source.as_slug().into())),
                severity: None,
                metadata,
            },
        );
    }

    // Projects
    for proj in &snapshot.projects {
        let id = proj.entity_id();
        let mut metadata = BTreeMap::new();
        metadata.insert("path".into(), proj.path.clone());
        metadata.insert("ecosystem".into(), proj.ecosystem.clone());
        if !proj.lockfiles.is_empty() {
            metadata.insert("lockfiles".into(), proj.lockfiles.join(", "));
        }
        all_nodes.insert(
            id.clone(),
            GraphNode {
                id,
                kind: GraphNodeKind::Project,
                label: proj.name.clone(),
                subtitle: Some(proj.ecosystem.clone()),
                severity: None,
                metadata,
            },
        );
    }

    // AI Clients & MCP Servers + invokes + owns
    for mcp in &snapshot.mcp_servers {
        let client_id = format!("ai_client:{}", mcp.client);
        all_nodes
            .entry(client_id.clone())
            .or_insert_with(|| GraphNode {
                id: client_id.clone(),
                kind: GraphNodeKind::AiClient,
                label: mcp.client.clone(),
                subtitle: Some("AI Client".into()),
                severity: None,
                metadata: BTreeMap::new(),
            });

        let mcp_id = mcp.entity_id();
        let mut metadata = BTreeMap::new();
        metadata.insert("client".into(), mcp.client.clone());
        metadata.insert("transport".into(), mcp.transport.clone());
        metadata.insert("scope".into(), mcp.scope.as_slug().into());
        metadata.insert("config_path".into(), mcp.config_path.clone());
        if let Some(ref cmd) = mcp.command {
            metadata.insert("command".into(), cmd.clone());
        }
        if !mcp.inline_secret_keys.is_empty() {
            metadata.insert(
                "inline_secret_keys".into(),
                mcp.inline_secret_keys.join(", "),
            );
        }
        all_nodes.insert(
            mcp_id.clone(),
            GraphNode {
                id: mcp_id.clone(),
                kind: GraphNodeKind::McpServer,
                label: mcp.name.clone(),
                subtitle: Some(format!("{} · {}", mcp.client, mcp.transport)),
                severity: None,
                metadata,
            },
        );

        edges_set.insert(GraphEdge {
            source: client_id,
            target: mcp_id.clone(),
            kind: GraphEdgeKind::Configures,
        });

        if let Some(cmd_base) = mcp.command.as_deref().and_then(command_basename) {
            for comp in &snapshot.components {
                if runtime_component_matches(&cmd_base, comp) {
                    let comp_id = comp.entity_id();
                    if let Some(node) = comp_nodes.get(&comp_id) {
                        all_nodes
                            .entry(comp_id.clone())
                            .or_insert_with(|| node.clone());
                    }
                    edges_set.insert(GraphEdge {
                        source: mcp_id.clone(),
                        target: comp_id,
                        kind: GraphEdgeKind::Invokes,
                    });
                }
            }
        }

        if mcp.scope == Scope::Project
            && let Some(owner) =
                resolve_owner_project(&snapshot.projects, &mcp.config_path, mcp.project.as_deref())
        {
            edges_set.insert(GraphEdge {
                source: owner.entity_id(),
                target: mcp_id,
                kind: GraphEdgeKind::Owns,
            });
        }
    }

    // Agent skills, hook files, instruction files -> Project ownership
    for skill in &snapshot.agent_skills {
        let id = skill.entity_id();
        let mut metadata = BTreeMap::new();
        metadata.insert("scope".into(), skill.scope.as_slug().into());
        metadata.insert("path".into(), skill.path.clone());
        all_nodes.insert(
            id.clone(),
            GraphNode {
                id: id.clone(),
                kind: GraphNodeKind::AgentSkill,
                label: skill.name.clone(),
                subtitle: Some(skill.scope.as_slug().into()),
                severity: None,
                metadata,
            },
        );
        if skill.scope == Scope::Project
            && let Some(owner) =
                resolve_owner_project(&snapshot.projects, &skill.path, skill.project.as_deref())
        {
            edges_set.insert(GraphEdge {
                source: owner.entity_id(),
                target: id,
                kind: GraphEdgeKind::Owns,
            });
        }
    }

    for hook in &snapshot.hook_files {
        let id = hook.entity_id();
        let mut metadata = BTreeMap::new();
        metadata.insert("scope".into(), hook.scope.as_slug().into());
        metadata.insert("path".into(), hook.path.clone());
        let label = Path::new(&hook.path)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or(&hook.path)
            .to_string();
        all_nodes.insert(
            id.clone(),
            GraphNode {
                id: id.clone(),
                kind: GraphNodeKind::HookFile,
                label,
                subtitle: Some(hook.path.clone()),
                severity: None,
                metadata,
            },
        );
        if hook.scope == Scope::Project
            && let Some(owner) =
                resolve_owner_project(&snapshot.projects, &hook.path, hook.project.as_deref())
        {
            edges_set.insert(GraphEdge {
                source: owner.entity_id(),
                target: id,
                kind: GraphEdgeKind::Owns,
            });
        }
    }

    for instr in &snapshot.instruction_files {
        let id = instr.entity_id();
        let mut metadata = BTreeMap::new();
        metadata.insert("scope".into(), instr.scope.as_slug().into());
        metadata.insert("path".into(), instr.path.clone());
        let label = Path::new(&instr.path)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or(&instr.path)
            .to_string();
        all_nodes.insert(
            id.clone(),
            GraphNode {
                id: id.clone(),
                kind: GraphNodeKind::InstructionFile,
                label,
                subtitle: Some(instr.path.clone()),
                severity: None,
                metadata,
            },
        );
        if instr.scope == Scope::Project
            && let Some(owner) =
                resolve_owner_project(&snapshot.projects, &instr.path, instr.project.as_deref())
        {
            edges_set.insert(GraphEdge {
                source: owner.entity_id(),
                target: id,
                kind: GraphEdgeKind::Owns,
            });
        }
    }

    // LaunchAgents -> Components (launches)
    for la in &snapshot.launch_agents {
        let la_id = la.entity_id();
        let mut matched_any = false;
        for comp in &snapshot.components {
            if launch_agent_matches_component(la.program.as_deref(), &la.label, comp) {
                matched_any = true;
                let comp_id = comp.entity_id();
                if let Some(node) = comp_nodes.get(&comp_id) {
                    all_nodes
                        .entry(comp_id.clone())
                        .or_insert_with(|| node.clone());
                }
                edges_set.insert(GraphEdge {
                    source: la_id.clone(),
                    target: comp_id,
                    kind: GraphEdgeKind::Launches,
                });
            }
        }
        if matched_any || scope == GraphScope::Apps {
            let mut metadata = BTreeMap::new();
            metadata.insert("scope".into(), la.scope.as_slug().into());
            metadata.insert("plist_path".into(), la.plist_path.clone());
            if let Some(ref prog) = la.program {
                metadata.insert("program".into(), prog.clone());
            }
            all_nodes.insert(
                la_id.clone(),
                GraphNode {
                    id: la_id,
                    kind: GraphNodeKind::LaunchAgent,
                    label: la.label.clone(),
                    subtitle: Some(la.scope.as_slug().into()),
                    severity: None,
                    metadata,
                },
            );
        }
    }

    // Audit Findings -> Target Entity (flags)
    for (idx, finding) in snapshot.findings.iter().enumerate() {
        let finding_id = finding_entity_id(idx);
        let mut metadata = BTreeMap::new();
        metadata.insert("rule_id".into(), finding.rule_id.clone());
        metadata.insert("category".into(), finding.category.clone());
        metadata.insert("target".into(), finding.target.clone());
        metadata.insert("message".into(), finding.message.clone());
        if let Some(ref rem) = finding.remediation {
            metadata.insert("remediation".into(), rem.clone());
        }
        all_nodes.insert(
            finding_id.clone(),
            GraphNode {
                id: finding_id.clone(),
                kind: GraphNodeKind::AuditFinding,
                label: finding.rule_id.clone(),
                subtitle: Some(finding.target.clone()),
                severity: Some(finding.severity),
                metadata,
            },
        );

        if let Some(target_id) = resolve_finding_target_id(snapshot, finding) {
            if !all_nodes.contains_key(&target_id)
                && let Some(comp_node) = comp_nodes.get(&target_id)
            {
                all_nodes.insert(target_id.clone(), comp_node.clone());
            }
            if all_nodes.contains_key(&target_id) {
                edges_set.insert(GraphEdge {
                    source: finding_id,
                    target: target_id,
                    kind: GraphEdgeKind::Flags,
                });
            }
        }
    }

    // Build adjacency list for scope filtering
    let mut neighbors: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    for e in &edges_set {
        neighbors
            .entry(e.source.as_str())
            .or_default()
            .insert(e.target.as_str());
        neighbors
            .entry(e.target.as_str())
            .or_default()
            .insert(e.source.as_str());
    }

    let kept_ids: BTreeSet<String> = match scope {
        GraphScope::All => all_nodes.keys().cloned().collect(),
        GraphScope::Ai => {
            let mut seeds: BTreeSet<String> = all_nodes
                .values()
                .filter(|n| matches!(n.kind, GraphNodeKind::AiClient | GraphNodeKind::McpServer))
                .map(|n| n.id.clone())
                .collect();
            let extra: Vec<String> = seeds
                .iter()
                .flat_map(|id| {
                    neighbors
                        .get(id.as_str())
                        .into_iter()
                        .flat_map(|set| set.iter().copied())
                })
                .map(str::to_string)
                .collect();
            seeds.extend(extra);
            seeds
        }
        GraphScope::Apps => {
            let mut seeds: BTreeSet<String> = all_nodes
                .values()
                .filter(|n| {
                    matches!(
                        n.kind,
                        GraphNodeKind::LaunchAgent
                            | GraphNodeKind::Component
                            | GraphNodeKind::PkgReceipt
                    )
                })
                .map(|n| n.id.clone())
                .collect();
            let extra: Vec<String> = seeds
                .iter()
                .flat_map(|id| {
                    neighbors
                        .get(id.as_str())
                        .into_iter()
                        .flat_map(|set| set.iter().copied())
                })
                .filter(|nid| {
                    all_nodes
                        .get(*nid)
                        .is_some_and(|n| n.kind == GraphNodeKind::AuditFinding)
                })
                .map(str::to_string)
                .collect();
            seeds.extend(extra);
            seeds
        }
        GraphScope::Projects => {
            let mut seeds: BTreeSet<String> = all_nodes
                .values()
                .filter(|n| n.kind == GraphNodeKind::Project)
                .map(|n| n.id.clone())
                .collect();
            let extra: Vec<String> = seeds
                .iter()
                .flat_map(|id| {
                    neighbors
                        .get(id.as_str())
                        .into_iter()
                        .flat_map(|set| set.iter().copied())
                })
                .map(str::to_string)
                .collect();
            seeds.extend(extra);
            seeds
        }
        GraphScope::Risks => {
            let mut kept: BTreeSet<String> = all_nodes
                .values()
                .filter(|n| n.kind == GraphNodeKind::AuditFinding)
                .map(|n| n.id.clone())
                .collect();
            // 1-hop and 2-hop neighbors around findings
            for _ in 0..2 {
                let frontier: Vec<String> = kept
                    .iter()
                    .flat_map(|id| {
                        neighbors
                            .get(id.as_str())
                            .into_iter()
                            .flat_map(|set| set.iter().copied())
                    })
                    .map(str::to_string)
                    .collect();
                kept.extend(frontier);
            }
            kept
        }
    };

    let nodes: Vec<GraphNode> = all_nodes
        .into_iter()
        .filter(|(id, _)| kept_ids.contains(id))
        .map(|(_, node)| node)
        .collect();

    let edges: Vec<GraphEdge> = edges_set
        .into_iter()
        .filter(|e| kept_ids.contains(&e.source) && kept_ids.contains(&e.target))
        .collect();

    let finding_count = nodes
        .iter()
        .filter(|n| n.kind == GraphNodeKind::AuditFinding)
        .count();
    let stats = GraphStats {
        node_count: nodes.len(),
        edge_count: edges.len(),
        finding_count,
    };

    WorkstationGraph {
        scope,
        nodes,
        edges,
        stats,
    }
}

#[cfg(test)]
mod tests {
    use chrono::Utc;

    use super::*;
    use crate::model::{
        AgentSkill, AuditFinding, ComponentKind, HostInfo, InstallSource, LaunchAgent,
        LaunchdScope, McpServer,
    };

    #[test]
    fn builds_deterministic_graph_connecting_ai_runtime_projects_launchd_and_findings() {
        let mut snap = Snapshot::new(HostInfo::default(), Utc::now());
        snap.components.push(Component {
            name: "node".into(),
            kind: ComponentKind::BrewFormula,
            source: InstallSource::BrewFormula,
            version: Some("22.0.0".into()),
            bundle_id: None,
            source_path: None,
            has_auto_updater: Some(true),
            metadata: BTreeMap::new(),
        });
        snap.components.push(Component {
            name: "DemoApp".into(),
            kind: ComponentKind::OsApp,
            source: InstallSource::Manual,
            version: Some("1.0.0".into()),
            bundle_id: Some("com.example.demo".into()),
            source_path: Some("/Applications/DemoApp.app".into()),
            has_auto_updater: Some(false),
            metadata: BTreeMap::new(),
        });
        snap.launch_agents.push(LaunchAgent {
            label: "com.example.demo.helper".into(),
            scope: LaunchdScope::UserAgent,
            plist_path: "~/Library/LaunchAgents/com.example.demo.helper.plist".into(),
            program: Some("/Applications/DemoApp.app/Contents/MacOS/Helper".into()),
            run_at_load: true,
            disabled: false,
        });
        snap.projects.push(ProjectSummary {
            name: "demo".into(),
            path: "~/apps/demo".into(),
            ecosystem: "rust".into(),
            lockfiles: vec!["Cargo.lock".into()],
            dependency_count: Some(5),
        });
        snap.mcp_servers.push(McpServer {
            name: "fs".into(),
            client: "claude".into(),
            scope: Scope::Global,
            config_path: "~/.claude.json".into(),
            project: None,
            transport: "stdio".into(),
            command: Some("/opt/homebrew/bin/npx".into()),
            args: vec!["-y".into(), "@mcp/fs".into()],
            url: None,
            env_keys: vec![],
            inline_secret_keys: vec![],
            disabled: false,
        });
        snap.agent_skills.push(AgentSkill {
            name: "lint".into(),
            scope: Scope::Project,
            path: "~/apps/demo/.agents/skills/lint/SKILL.md".into(),
            project: Some("demo".into()),
        });
        snap.findings.push(AuditFinding {
            rule_id: "ai:unpinned_mcp_version".into(),
            severity: Severity::Medium,
            category: "ai_agent".into(),
            target: "mcp:fs (~/.claude.json)".into(),
            message: "unpinned".into(),
            remediation: None,
        });
        snap.normalize();

        let g1 = build_workstation_graph(&snap, GraphScope::All);
        let g2 = build_workstation_graph(&snap, GraphScope::All);
        assert_eq!(g1, g2);

        assert!(g1.edges.iter().any(|e| {
            e.kind == GraphEdgeKind::Configures
                && e.source == "ai_client:claude"
                && e.target == "mcp:global:claude:fs:~/.claude.json"
        }));
        assert!(g1.edges.iter().any(|e| {
            e.kind == GraphEdgeKind::Invokes
                && e.source == "mcp:global:claude:fs:~/.claude.json"
                && e.target == "component:brew_formula:brew_formula:node:"
        }));
        assert!(g1.edges.iter().any(|e| {
            e.kind == GraphEdgeKind::Owns
                && e.source == "project:~/apps/demo"
                && e.target == "skill:project:lint:~/apps/demo/.agents/skills/lint/SKILL.md"
        }));
        assert!(g1.edges.iter().any(|e| {
            e.kind == GraphEdgeKind::Launches
                && e.target == "component:os_app:manual:DemoApp:/Applications/DemoApp.app"
        }));
        assert!(g1.edges.iter().any(|e| {
            e.kind == GraphEdgeKind::Flags
                && e.source == "finding:0"
                && e.target == "mcp:global:claude:fs:~/.claude.json"
        }));
    }

    #[test]
    fn resolves_same_named_projects_by_longest_path_prefix() {
        let mut snap = Snapshot::new(HostInfo::default(), Utc::now());
        snap.projects.push(ProjectSummary {
            name: "demo".into(),
            path: "~/personal/demo".into(),
            ecosystem: "rust".into(),
            lockfiles: vec![],
            dependency_count: None,
        });
        snap.projects.push(ProjectSummary {
            name: "demo".into(),
            path: "~/work/demo".into(),
            ecosystem: "rust".into(),
            lockfiles: vec![],
            dependency_count: None,
        });
        snap.agent_skills.push(AgentSkill {
            name: "lint".into(),
            scope: Scope::Project,
            path: "~/work/demo/.agents/skills/lint".into(),
            project: Some("demo".into()),
        });
        snap.normalize();

        let g = build_workstation_graph(&snap, GraphScope::Projects);
        assert!(g.edges.iter().any(|e| {
            e.kind == GraphEdgeKind::Owns
                && e.source == "project:~/work/demo"
                && e.target == "skill:project:lint:~/work/demo/.agents/skills/lint"
        }));
        assert!(
            !g.edges
                .iter()
                .any(|e| e.source == "project:~/personal/demo")
        );
    }

    #[test]
    fn handles_empty_snapshot_gracefully() {
        let snap = Snapshot::new(HostInfo::default(), Utc::now());
        let g = build_workstation_graph(&snap, GraphScope::All);
        assert!(g.nodes.is_empty());
        assert!(g.edges.is_empty());
        assert_eq!(g.stats.node_count, 0);
    }
}
