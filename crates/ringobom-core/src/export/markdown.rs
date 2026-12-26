use crate::model::{ComponentKind, Snapshot};

fn escape_md_cell(s: &str) -> String {
    s.replace('|', "\\|").replace(['\r', '\n'], " ")
}

/// Renders a deterministic, git-diff-friendly `INVENTORY.md`.
pub fn to_markdown(snapshot: &Snapshot) -> String {
    let mut out = Vec::new();
    out.push("# Workstation Software Inventory (`ringobom`)".to_string());
    out.push(String::new());
    out.push(format!(
        "- Schema: `v{}` | Host: `{}/{}` | Generated: `{}`",
        snapshot.schema_version,
        snapshot.host.os,
        snapshot.host.arch,
        snapshot.generated_at.to_rfc3339()
    ));
    out.push(format!(
        "- Summary: **{}** components | **{}** projects | **{}** MCP servers | **{}** skills | **{}** hooks | **{}** editor extensions | **{}** .pkg receipts | **{}** findings",
        snapshot.components.len(),
        snapshot.projects.len(),
        snapshot.mcp_servers.len(),
        snapshot.agent_skills.len(),
        snapshot.hook_files.len(),
        snapshot.editor_extensions.len(),
        snapshot.pkg_receipts.len(),
        snapshot.findings.len()
    ));
    out.push(String::new());

    if !snapshot.coverage.is_empty() {
        out.push("## Scan Coverage".to_string());
        out.push(String::new());
        out.push("| Collector | Status | Items | Detail |".to_string());
        out.push("| :--- | :--- | ---: | :--- |".to_string());
        for cov in &snapshot.coverage {
            out.push(format!(
                "| `{}` | `{}` | {} | {} |",
                escape_md_cell(&cov.collector),
                escape_md_cell(&cov.status),
                cov.item_count,
                escape_md_cell(cov.detail.as_deref().unwrap_or("-"))
            ));
        }
        out.push(String::new());
    }

    if !snapshot.warnings.is_empty() {
        out.push("## Warnings".to_string());
        out.push(String::new());
        for w in &snapshot.warnings {
            out.push(format!("- {}", escape_md_cell(w)));
        }
        out.push(String::new());
    }

    if !snapshot.findings.is_empty() {
        out.push("## Audit Findings".to_string());
        out.push(String::new());
        out.push("| Severity | Rule | Target | Message |".to_string());
        out.push("| :--- | :--- | :--- | :--- |".to_string());
        for f in &snapshot.findings {
            out.push(format!(
                "| {:?} | `{}` | `{}` | {} |",
                f.severity,
                escape_md_cell(&f.rule_id),
                escape_md_cell(&f.target),
                escape_md_cell(&f.message)
            ));
        }
        out.push(String::new());
    }

    let os_apps: Vec<_> = snapshot
        .components
        .iter()
        .filter(|c| matches!(c.kind, ComponentKind::OsApp | ComponentKind::BrewCask))
        .collect();
    if !os_apps.is_empty() {
        out.push("## Applications (OS & Brew Casks)".to_string());
        out.push(String::new());
        out.push("| Name | Version | Source | Path |".to_string());
        out.push("| :--- | :--- | :--- | :--- |".to_string());
        for c in os_apps {
            out.push(format!(
                "| {} | {} | {:?} | {} |",
                escape_md_cell(&c.name),
                escape_md_cell(c.version.as_deref().unwrap_or("-")),
                c.source,
                escape_md_cell(c.source_path.as_deref().unwrap_or("-"))
            ));
        }
        out.push(String::new());
    }

    let cli_tools: Vec<_> = snapshot
        .components
        .iter()
        .filter(|c| {
            matches!(
                c.kind,
                ComponentKind::BrewFormula | ComponentKind::GlobalCli
            )
        })
        .collect();
    if !cli_tools.is_empty() {
        out.push("## CLI Packages & Global Tools".to_string());
        out.push(String::new());
        out.push("| Name | Version | Source |".to_string());
        out.push("| :--- | :--- | :--- |".to_string());
        for c in cli_tools {
            out.push(format!(
                "| {} | {} | {:?} |",
                escape_md_cell(&c.name),
                escape_md_cell(c.version.as_deref().unwrap_or("-")),
                c.source
            ));
        }
        out.push(String::new());
    }

    let stray_bins: Vec<_> = snapshot
        .components
        .iter()
        .filter(|c| c.kind == ComponentKind::StrayBinary)
        .collect();
    if !stray_bins.is_empty() {
        out.push("## Unmanaged PATH Binaries".to_string());
        out.push(String::new());
        out.push("| Name | Path | Symlink Target |".to_string());
        out.push("| :--- | :--- | :--- |".to_string());
        for c in stray_bins {
            out.push(format!(
                "| `{}` | `{}` | {} |",
                escape_md_cell(&c.name),
                escape_md_cell(c.source_path.as_deref().unwrap_or("-")),
                escape_md_cell(
                    c.metadata
                        .get("symlink_target")
                        .map(String::as_str)
                        .unwrap_or("-")
                )
            ));
        }
        out.push(String::new());
    }

    let container_images: Vec<_> = snapshot
        .components
        .iter()
        .filter(|c| c.kind == ComponentKind::ContainerImage)
        .collect();
    if !container_images.is_empty() {
        out.push("## Container Images".to_string());
        out.push(String::new());
        out.push("| Repository | Tag | Runtime | Digest / ID | Size |".to_string());
        out.push("| :--- | :--- | :--- | :--- | :--- |".to_string());
        for c in container_images {
            let id_or_digest = c
                .metadata
                .get("digest")
                .or_else(|| c.metadata.get("image_id"))
                .map(String::as_str)
                .unwrap_or("-");
            out.push(format!(
                "| `{}` | {} | {:?} | `{}` | {} |",
                escape_md_cell(&c.name),
                escape_md_cell(c.version.as_deref().unwrap_or("-")),
                c.source,
                escape_md_cell(id_or_digest),
                escape_md_cell(c.metadata.get("size").map(String::as_str).unwrap_or("-"))
            ));
        }
        out.push(String::new());
    }

    if !snapshot.projects.is_empty() {
        out.push("## Dev Projects".to_string());
        out.push(String::new());
        out.push("| Project | Ecosystem | Lockfiles | Path |".to_string());
        out.push("| :--- | :--- | :--- | :--- |".to_string());
        for p in &snapshot.projects {
            out.push(format!(
                "| {} | `{}` | {} | `{}` |",
                escape_md_cell(&p.name),
                escape_md_cell(&p.ecosystem),
                escape_md_cell(&p.lockfiles.join(", ")),
                escape_md_cell(&p.path)
            ));
        }
        out.push(String::new());
    }

    if !snapshot.mcp_servers.is_empty() {
        out.push("## MCP Servers".to_string());
        out.push(String::new());
        out.push(
            "| Name | Scope | Client | Transport | Command / URL | Env Keys | Config |".to_string(),
        );
        out.push("| :--- | :--- | :--- | :--- | :--- | :--- | :--- |".to_string());
        for m in &snapshot.mcp_servers {
            let endpoint = m.url.as_deref().or(m.command.as_deref()).unwrap_or("-");
            let envs = if m.env_keys.is_empty() {
                "-".to_string()
            } else {
                m.env_keys.join(", ")
            };
            out.push(format!(
                "| {} | {:?} | {} | {} | `{}` | {} | `{}` |",
                escape_md_cell(&m.name),
                m.scope,
                escape_md_cell(&m.client),
                escape_md_cell(&m.transport),
                escape_md_cell(endpoint),
                escape_md_cell(&envs),
                escape_md_cell(&m.config_path)
            ));
        }
        out.push(String::new());
    }

    if !snapshot.agent_skills.is_empty() {
        out.push("## Agent Skills".to_string());
        out.push(String::new());
        for s in &snapshot.agent_skills {
            out.push(format!(
                "- `{}` ({:?}) — `{}`",
                escape_md_cell(&s.name),
                s.scope,
                escape_md_cell(&s.path)
            ));
        }
        out.push(String::new());
    }

    if !snapshot.hook_files.is_empty() {
        out.push("## Hook Files".to_string());
        out.push(String::new());
        for h in &snapshot.hook_files {
            out.push(format!("- `{}` ({:?})", escape_md_cell(&h.path), h.scope));
        }
        out.push(String::new());
    }

    if !snapshot.instruction_files.is_empty() {
        out.push("## Instruction Files".to_string());
        out.push(String::new());
        for f in &snapshot.instruction_files {
            out.push(format!("- `{}` ({:?})", escape_md_cell(&f.path), f.scope));
        }
        out.push(String::new());
    }

    if !snapshot.editor_extensions.is_empty() {
        out.push("## Editor Extensions".to_string());
        out.push(String::new());
        out.push("| Editor | Extension ID | Version |".to_string());
        out.push("| :--- | :--- | :--- |".to_string());
        for ext in &snapshot.editor_extensions {
            out.push(format!(
                "| `{}` | `{}` | {} |",
                escape_md_cell(&ext.editor),
                escape_md_cell(&ext.id),
                escape_md_cell(ext.version.as_deref().unwrap_or("-"))
            ));
        }
        out.push(String::new());
    }

    if !snapshot.launch_agents.is_empty() {
        out.push("## LaunchAgents & LaunchDaemons".to_string());
        out.push(String::new());
        for a in &snapshot.launch_agents {
            out.push(format!(
                "- `{}` ({:?}, run_at_load={}, disabled={}) — `{}`",
                escape_md_cell(&a.label),
                a.scope,
                a.run_at_load,
                a.disabled,
                escape_md_cell(a.program.as_deref().unwrap_or("-"))
            ));
        }
        out.push(String::new());
    }

    if !snapshot.pkg_receipts.is_empty() {
        out.push("## macOS Installer Receipts (.pkg)".to_string());
        out.push(String::new());
        out.push("| Package ID | Version |".to_string());
        out.push("| :--- | :--- |".to_string());
        for r in &snapshot.pkg_receipts {
            out.push(format!(
                "| `{}` | {} |",
                escape_md_cell(&r.package_id),
                escape_md_cell(r.version.as_deref().unwrap_or("-"))
            ));
        }
        out.push(String::new());
    }

    out.join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{
        AuditFinding, CollectorCoverage, EditorExtension, HookFile, HostInfo, InstructionFile,
        PkgReceipt, Scope, Severity,
    };
    use chrono::Utc;

    #[test]
    fn renders_hooks_instructions_warnings_coverage_and_escapes_cells() {
        let mut snap = Snapshot::new(HostInfo::default(), Utc::now());
        snap.coverage.push(CollectorCoverage {
            collector: "brew".into(),
            status: "ok".into(),
            item_count: 10,
            detail: None,
        });
        snap.hook_files.push(HookFile {
            scope: Scope::Global,
            path: "~/.claude/settings.json".into(),
            project: None,
        });
        snap.instruction_files.push(InstructionFile {
            scope: Scope::Project,
            path: "~/apps/demo/AGENTS.md".into(),
            project: Some("demo".into()),
        });
        snap.editor_extensions.push(EditorExtension {
            editor: "vscode".into(),
            id: "rust-lang.rust-analyzer".into(),
            version: Some("0.3.2000".into()),
            path: "~/.vscode/extensions/extensions.json".into(),
        });
        snap.pkg_receipts.push(PkgReceipt {
            package_id: "us.zoom.pkg.videomeeting".into(),
            version: Some("6.2.1".into()),
            install_time: None,
        });
        snap.warnings.push("trivy failed | retry\nlater".into());
        snap.findings.push(AuditFinding {
            rule_id: "ai:test".into(),
            severity: Severity::Medium,
            category: "ai_agent".into(),
            target: "mcp:a|b".into(),
            message: "line1\nline2 | pipe".into(),
            remediation: None,
        });

        let md = to_markdown(&snap);
        assert!(md.contains("## Scan Coverage"));
        assert!(md.contains("## Warnings"));
        assert!(md.contains("## Hook Files"));
        assert!(md.contains("~/.claude/settings.json"));
        assert!(md.contains("## Instruction Files"));
        assert!(md.contains("~/apps/demo/AGENTS.md"));
        assert!(md.contains("## Editor Extensions"));
        assert!(md.contains("rust-lang.rust-analyzer"));
        assert!(md.contains("## macOS Installer Receipts (.pkg)"));
        assert!(md.contains("us.zoom.pkg.videomeeting"));
        assert!(md.contains("mcp:a\\|b"));
        assert!(md.contains("line1 line2 \\| pipe"));
    }
}
