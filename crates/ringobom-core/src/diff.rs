use std::collections::BTreeMap;

use crate::model::{DiffReport, McpServer, McpServerChange, Snapshot, VersionChange};

fn mcp_changed_fields(old: &McpServer, new: &McpServer) -> Vec<String> {
    let mut fields = Vec::new();
    if old.command != new.command {
        fields.push("command".to_string());
    }
    if old.args != new.args {
        fields.push("args".to_string());
    }
    if old.url != new.url {
        fields.push("url".to_string());
    }
    if old.env_keys != new.env_keys {
        fields.push("env_keys".to_string());
    }
    if old.inline_secret_keys != new.inline_secret_keys {
        fields.push("inline_secret_keys".to_string());
    }
    if old.disabled != new.disabled {
        fields.push("disabled".to_string());
    }
    fields
}

pub fn diff_snapshots(old: &Snapshot, new: &Snapshot) -> DiffReport {
    let mut report = DiffReport::default();

    let old_comps: BTreeMap<_, _> = old
        .components
        .iter()
        .map(|c| {
            (
                (
                    c.kind,
                    c.name.to_lowercase(),
                    c.source,
                    c.source_path.as_deref().unwrap_or(""),
                ),
                c,
            )
        })
        .collect();
    let new_comps: BTreeMap<_, _> = new
        .components
        .iter()
        .map(|c| {
            (
                (
                    c.kind,
                    c.name.to_lowercase(),
                    c.source,
                    c.source_path.as_deref().unwrap_or(""),
                ),
                c,
            )
        })
        .collect();

    for (key, new_c) in &new_comps {
        match old_comps.get(key) {
            None => report.added_components.push((*new_c).clone()),
            Some(old_c) if old_c.version != new_c.version => {
                report.updated_components.push(VersionChange {
                    name: new_c.name.clone(),
                    kind: new_c.kind,
                    source: new_c.source,
                    old_version: old_c.version.clone(),
                    new_version: new_c.version.clone(),
                });
            }
            Some(old_c) if new_c.kind == crate::model::ComponentKind::ContainerImage => {
                let old_id = old_c
                    .metadata
                    .get("digest")
                    .or_else(|| old_c.metadata.get("image_id"));
                let new_id = new_c
                    .metadata
                    .get("digest")
                    .or_else(|| new_c.metadata.get("image_id"));
                if old_id != new_id {
                    let fmt_ver = |ver: Option<&str>, id: Option<&String>| -> Option<String> {
                        let short_id = id.map(|s| s.chars().take(19).collect::<String>());
                        match (ver, short_id) {
                            (Some(v), Some(d)) => Some(format!("{v} ({d})")),
                            (Some(v), None) => Some(v.to_string()),
                            (None, Some(d)) => Some(d),
                            (None, None) => None,
                        }
                    };
                    report.updated_components.push(VersionChange {
                        name: new_c.name.clone(),
                        kind: new_c.kind,
                        source: new_c.source,
                        old_version: fmt_ver(old_c.version.as_deref(), old_id),
                        new_version: fmt_ver(new_c.version.as_deref(), new_id),
                    });
                }
            }
            _ => {}
        }
    }
    for (key, old_c) in &old_comps {
        if !new_comps.contains_key(key) {
            report.removed_components.push((*old_c).clone());
        }
    }

    let old_mcps: BTreeMap<_, _> = old
        .mcp_servers
        .iter()
        .map(|m| {
            (
                (
                    m.scope,
                    m.client.as_str(),
                    m.name.as_str(),
                    m.config_path.as_str(),
                ),
                m,
            )
        })
        .collect();
    let new_mcps: BTreeMap<_, _> = new
        .mcp_servers
        .iter()
        .map(|m| {
            (
                (
                    m.scope,
                    m.client.as_str(),
                    m.name.as_str(),
                    m.config_path.as_str(),
                ),
                m,
            )
        })
        .collect();

    for (key, new_m) in &new_mcps {
        match old_mcps.get(key) {
            None => report.added_mcp_servers.push((*new_m).clone()),
            Some(old_m) => {
                let changed = mcp_changed_fields(old_m, new_m);
                if !changed.is_empty() {
                    report.modified_mcp_servers.push(McpServerChange {
                        name: new_m.name.clone(),
                        client: new_m.client.clone(),
                        config_path: new_m.config_path.clone(),
                        changed_fields: changed,
                    });
                }
            }
        }
    }
    for (key, m) in &old_mcps {
        if !new_mcps.contains_key(key) {
            report.removed_mcp_servers.push((*m).clone());
        }
    }

    let old_hooks: BTreeMap<_, _> = old
        .hook_files
        .iter()
        .map(|h| ((h.scope, h.path.as_str()), h))
        .collect();
    let new_hooks: BTreeMap<_, _> = new
        .hook_files
        .iter()
        .map(|h| ((h.scope, h.path.as_str()), h))
        .collect();
    for (k, h) in &new_hooks {
        if !old_hooks.contains_key(k) {
            report.added_hook_files.push((*h).clone());
        }
    }
    for (k, h) in &old_hooks {
        if !new_hooks.contains_key(k) {
            report.removed_hook_files.push((*h).clone());
        }
    }

    let old_projs: BTreeMap<_, _> = old.projects.iter().map(|p| (p.path.as_str(), p)).collect();
    let new_projs: BTreeMap<_, _> = new.projects.iter().map(|p| (p.path.as_str(), p)).collect();
    for (k, p) in &new_projs {
        if !old_projs.contains_key(k) {
            report.added_projects.push((*p).clone());
        }
    }
    for (k, p) in &old_projs {
        if !new_projs.contains_key(k) {
            report.removed_projects.push((*p).clone());
        }
    }

    let old_pkgs: BTreeMap<_, _> = old
        .pkg_receipts
        .iter()
        .map(|r| {
            (
                (r.package_id.as_str(), r.version.as_deref().unwrap_or("")),
                r,
            )
        })
        .collect();
    let new_pkgs: BTreeMap<_, _> = new
        .pkg_receipts
        .iter()
        .map(|r| {
            (
                (r.package_id.as_str(), r.version.as_deref().unwrap_or("")),
                r,
            )
        })
        .collect();
    for (k, r) in &new_pkgs {
        if !old_pkgs.contains_key(k) {
            report.added_pkg_receipts.push((*r).clone());
        }
    }
    for (k, r) in &old_pkgs {
        if !new_pkgs.contains_key(k) {
            report.removed_pkg_receipts.push((*r).clone());
        }
    }

    let old_exts: BTreeMap<_, _> = old
        .editor_extensions
        .iter()
        .map(|e| {
            (
                (
                    e.editor.as_str(),
                    e.id.as_str(),
                    e.version.as_deref().unwrap_or(""),
                    e.path.as_str(),
                ),
                e,
            )
        })
        .collect();
    let new_exts: BTreeMap<_, _> = new
        .editor_extensions
        .iter()
        .map(|e| {
            (
                (
                    e.editor.as_str(),
                    e.id.as_str(),
                    e.version.as_deref().unwrap_or(""),
                    e.path.as_str(),
                ),
                e,
            )
        })
        .collect();
    for (k, e) in &new_exts {
        if !old_exts.contains_key(k) {
            report.added_editor_extensions.push((*e).clone());
        }
    }
    for (k, e) in &old_exts {
        if !new_exts.contains_key(k) {
            report.removed_editor_extensions.push((*e).clone());
        }
    }

    let old_findings: BTreeMap<_, _> = old
        .findings
        .iter()
        .map(|f| {
            (
                (
                    f.severity,
                    f.rule_id.as_str(),
                    f.target.as_str(),
                    f.message.as_str(),
                ),
                f,
            )
        })
        .collect();
    let new_findings: BTreeMap<_, _> = new
        .findings
        .iter()
        .map(|f| {
            (
                (
                    f.severity,
                    f.rule_id.as_str(),
                    f.target.as_str(),
                    f.message.as_str(),
                ),
                f,
            )
        })
        .collect();
    for (k, f) in &new_findings {
        if !old_findings.contains_key(k) {
            report.added_findings.push((*f).clone());
        }
    }
    for (k, f) in &old_findings {
        if !new_findings.contains_key(k) {
            report.resolved_findings.push((*f).clone());
        }
    }

    report
}

pub fn render_diff_text(report: &DiffReport) -> String {
    let mut lines = Vec::new();
    lines.push("# ringobom diff".to_string());
    lines.push(String::new());

    if !report.added_components.is_empty() {
        lines.push("## Added Components".to_string());
        for c in &report.added_components {
            lines.push(format!(
                "- + {} ({:?}, {})",
                c.name,
                c.source,
                c.version.as_deref().unwrap_or("-")
            ));
        }
        lines.push(String::new());
    }

    if !report.removed_components.is_empty() {
        lines.push("## Removed Components".to_string());
        for c in &report.removed_components {
            lines.push(format!(
                "- - {} ({:?}, {})",
                c.name,
                c.source,
                c.version.as_deref().unwrap_or("-")
            ));
        }
        lines.push(String::new());
    }

    if !report.updated_components.is_empty() {
        lines.push("## Updated Components".to_string());
        for u in &report.updated_components {
            lines.push(format!(
                "- ~ {} ({:?}): {} -> {}",
                u.name,
                u.source,
                u.old_version.as_deref().unwrap_or("-"),
                u.new_version.as_deref().unwrap_or("-")
            ));
        }
        lines.push(String::new());
    }

    if !report.added_projects.is_empty() || !report.removed_projects.is_empty() {
        lines.push("## Projects".to_string());
        for p in &report.added_projects {
            lines.push(format!("- + {} (`{}`) — `{}`", p.name, p.ecosystem, p.path));
        }
        for p in &report.removed_projects {
            lines.push(format!("- - {} (`{}`) — `{}`", p.name, p.ecosystem, p.path));
        }
        lines.push(String::new());
    }

    if !report.added_mcp_servers.is_empty()
        || !report.removed_mcp_servers.is_empty()
        || !report.modified_mcp_servers.is_empty()
    {
        lines.push("## MCP Servers".to_string());
        for m in &report.added_mcp_servers {
            lines.push(format!("- + {} [{}] ({})", m.name, m.client, m.config_path));
        }
        for m in &report.removed_mcp_servers {
            lines.push(format!("- - {} [{}] ({})", m.name, m.client, m.config_path));
        }
        for m in &report.modified_mcp_servers {
            lines.push(format!(
                "- ~ {} [{}] ({}) changed: {}",
                m.name,
                m.client,
                m.config_path,
                m.changed_fields.join(", ")
            ));
        }
        lines.push(String::new());
    }

    if !report.added_hook_files.is_empty() || !report.removed_hook_files.is_empty() {
        lines.push("## Hook Files".to_string());
        for h in &report.added_hook_files {
            lines.push(format!("- + ({:?}) `{}`", h.scope, h.path));
        }
        for h in &report.removed_hook_files {
            lines.push(format!("- - ({:?}) `{}`", h.scope, h.path));
        }
        lines.push(String::new());
    }

    if !report.added_editor_extensions.is_empty() || !report.removed_editor_extensions.is_empty() {
        lines.push("## Editor Extensions".to_string());
        for e in &report.added_editor_extensions {
            lines.push(format!(
                "- + [{}] {} ({})",
                e.editor,
                e.id,
                e.version.as_deref().unwrap_or("-")
            ));
        }
        for e in &report.removed_editor_extensions {
            lines.push(format!(
                "- - [{}] {} ({})",
                e.editor,
                e.id,
                e.version.as_deref().unwrap_or("-")
            ));
        }
        lines.push(String::new());
    }

    if !report.added_pkg_receipts.is_empty() || !report.removed_pkg_receipts.is_empty() {
        lines.push("## macOS Installer Receipts (.pkg)".to_string());
        for r in &report.added_pkg_receipts {
            lines.push(format!(
                "- + {} ({})",
                r.package_id,
                r.version.as_deref().unwrap_or("-")
            ));
        }
        for r in &report.removed_pkg_receipts {
            lines.push(format!(
                "- - {} ({})",
                r.package_id,
                r.version.as_deref().unwrap_or("-")
            ));
        }
        lines.push(String::new());
    }

    if !report.added_findings.is_empty() || !report.resolved_findings.is_empty() {
        lines.push("## Audit Findings".to_string());
        for f in &report.added_findings {
            lines.push(format!(
                "- + [{:?}] {} — {}",
                f.severity, f.target, f.message
            ));
        }
        for f in &report.resolved_findings {
            lines.push(format!(
                "- resolved [{:?}] {} — {}",
                f.severity, f.target, f.message
            ));
        }
        lines.push(String::new());
    }

    if lines.len() <= 2 {
        lines.push("No changes detected.".to_string());
    }

    lines.join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{
        Component, ComponentKind, EditorExtension, HookFile, HostInfo, InstallSource, PkgReceipt,
        ProjectSummary, Scope,
    };
    use chrono::Utc;
    use std::collections::BTreeMap;

    #[test]
    fn detects_component_project_mcp_hook_editor_and_pkg_diffs() {
        let mut old = Snapshot::new(HostInfo::default(), Utc::now());
        old.components.push(Component {
            name: "ripgrep".into(),
            kind: ComponentKind::BrewFormula,
            source: InstallSource::BrewFormula,
            version: Some("14.0.0".into()),
            bundle_id: None,
            source_path: None,
            has_auto_updater: Some(true),
            metadata: BTreeMap::new(),
        });
        old.mcp_servers.push(McpServer {
            name: "docs".into(),
            client: "codex".into(),
            scope: Scope::Global,
            config_path: "~/.codex/config.toml".into(),
            project: None,
            transport: "stdio".into(),
            command: Some("npx".into()),
            args: vec!["@example/docs@1.0.0".into()],
            url: None,
            env_keys: vec![],
            inline_secret_keys: vec![],
            disabled: false,
        });

        let mut new = old.clone();
        new.components[0].version = Some("14.1.0".into());
        new.mcp_servers[0].args = vec!["@example/docs@2.0.0".into()];
        new.hook_files.push(HookFile {
            scope: Scope::Global,
            path: "~/.claude/settings.json".into(),
            project: None,
        });
        new.projects.push(ProjectSummary {
            name: "ringobom".into(),
            path: "~/apps/ringobom".into(),
            ecosystem: "rust-cargo".into(),
            lockfiles: vec!["Cargo.lock".into()],
            dependency_count: None,
        });
        new.editor_extensions.push(EditorExtension {
            editor: "vscode".into(),
            id: "rust-lang.rust-analyzer".into(),
            version: Some("0.3.2000".into()),
            path: "~/.vscode/extensions/extensions.json".into(),
        });
        new.pkg_receipts.push(PkgReceipt {
            package_id: "us.zoom.pkg.videomeeting".into(),
            version: Some("6.2.1".into()),
            install_time: None,
        });

        let report = diff_snapshots(&old, &new);
        assert_eq!(report.updated_components.len(), 1);
        assert_eq!(report.modified_mcp_servers.len(), 1);
        assert_eq!(report.modified_mcp_servers[0].changed_fields, vec!["args"]);
        assert_eq!(report.added_hook_files.len(), 1);
        assert_eq!(report.added_projects.len(), 1);
        assert_eq!(report.added_editor_extensions.len(), 1);
        assert_eq!(report.added_pkg_receipts.len(), 1);

        let rendered = render_diff_text(&report);
        assert!(rendered.contains("## Projects"));
        assert!(rendered.contains("## Hook Files"));
        assert!(rendered.contains("## Editor Extensions"));
        assert!(rendered.contains("## macOS Installer Receipts (.pkg)"));
        assert!(rendered.contains("changed: args"));
    }
}
