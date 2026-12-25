use std::collections::BTreeMap;
use std::path::PathBuf;

use chrono::Utc;
use ringobom_core::audit::{resolve_finding_target_id, run_static_audit};
use ringobom_core::diff::diff_snapshots;
use ringobom_core::graph::{GraphScope, build_workstation_graph};
use ringobom_core::model::{
    AuditFinding, Component, ComponentKind, EditorExtension, HostInfo, InstallSource, LaunchAgent,
    LaunchdScope, McpServer, PkgReceipt, ProjectSummary, Scope, Severity, Snapshot,
};
use ringobom_core::search::{SearchLayer, search_snapshot};

#[test]
fn redteam_graph_apps_scope_must_be_subset_of_all_scope() {
    // An unmatched LaunchAgent (no matching Component by app path or bundle_id)
    // is currently omitted from GraphScope::All but included in GraphScope::Apps.
    let mut snap = Snapshot::new(HostInfo::default(), Utc::now());
    snap.launch_agents.push(LaunchAgent {
        label: "com.orphan.helper".into(),
        scope: LaunchdScope::UserAgent,
        plist_path: "~/Library/LaunchAgents/com.orphan.helper.plist".into(),
        program: Some("/usr/local/bin/orphan-helper".into()),
        run_at_load: true,
        disabled: false,
    });
    snap.normalize();

    let all_graph = build_workstation_graph(&snap, GraphScope::All);
    let apps_graph = build_workstation_graph(&snap, GraphScope::Apps);

    let all_ids: std::collections::BTreeSet<_> =
        all_graph.nodes.iter().map(|n| n.id.as_str()).collect();
    let apps_ids: std::collections::BTreeSet<_> =
        apps_graph.nodes.iter().map(|n| n.id.as_str()).collect();

    assert!(
        apps_ids.is_subset(&all_ids),
        "GraphScope::Apps ({apps_ids:?}) must be a subset of GraphScope::All ({all_ids:?})"
    );
}

#[test]
fn redteam_cve_finding_target_must_check_path_boundary_for_same_named_projects() {
    // Two projects share name "demo": ~/work/demo and ~/work/demo-extra.
    // A naive lockfile.starts_with(&p.path) falsely matches both projects.
    let mut snap = Snapshot::new(HostInfo::default(), Utc::now());
    snap.projects.push(ProjectSummary {
        name: "demo".into(),
        path: "~/work/demo".into(),
        ecosystem: "rust".into(),
        lockfiles: vec![],
        dependency_count: Some(10),
    });
    snap.projects.push(ProjectSummary {
        name: "demo".into(),
        path: "~/work/demo-extra".into(),
        ecosystem: "rust".into(),
        lockfiles: vec![],
        dependency_count: Some(20),
    });
    snap.findings.push(AuditFinding {
        rule_id: "cve:RUSTSEC-2026-0001".into(),
        severity: Severity::Critical,
        category: "vulnerability".into(),
        target: "demo:serde (~/work/demo-extra/Cargo.lock)".into(),
        message: "critical vuln".into(),
        remediation: None,
    });
    snap.normalize();

    let resolved = resolve_finding_target_id(&snap, &snap.findings[0]);
    assert_eq!(
        resolved.as_deref(),
        Some("project:~/work/demo-extra"),
        "project path prefix check must respect '/' boundary so ~/work/demo does not match ~/work/demo-extra/Cargo.lock; got {resolved:?}"
    );
}

#[test]
fn redteam_global_search_should_match_inline_secret_key_names() {
    // An MCP server with an inline secret key not duplicated in env_keys
    // must still be discoverable when searching for that key name.
    let mut snap = Snapshot::new(HostInfo::default(), Utc::now());
    snap.mcp_servers.push(McpServer {
        name: "billing".into(),
        client: "claude".into(),
        scope: Scope::Global,
        config_path: "~/.claude.json".into(),
        project: None,
        transport: "stdio".into(),
        command: Some("node".into()),
        args: vec!["server.js".into()],
        url: None,
        env_keys: vec![],
        inline_secret_keys: vec!["STRIPE_SECRET_KEY".into()],
        disabled: false,
    });
    snap.normalize();

    let res = search_snapshot(&snap, "STRIPE_SECRET_KEY", Some(&[SearchLayer::McpServer]));
    assert_eq!(
        res.total, 1,
        "global search for inline_secret_keys entry 'STRIPE_SECRET_KEY' should return the MCP server hit"
    );
}

#[test]
fn redteam_diff_must_detect_pkg_ext_version_upgrades_and_finding_severity_escalation() {
    let mut old = Snapshot::new(HostInfo::default(), Utc::now());
    old.pkg_receipts.push(PkgReceipt {
        package_id: "com.example.agent".into(),
        version: Some("1.0.0".into()),
        install_time: Some(1_700_000_000),
    });
    old.editor_extensions.push(EditorExtension {
        editor: "vscode".into(),
        id: "ms-python.python".into(),
        version: Some("2025.1.0".into()),
        path: "~/.vscode/extensions".into(),
    });
    old.findings.push(AuditFinding {
        rule_id: "cve:TEST-1".into(),
        severity: Severity::Low,
        category: "vulnerability".into(),
        target: "demo:pkg (Cargo.lock)".into(),
        message: "affected dependency".into(),
        remediation: None,
    });
    old.normalize();

    let mut new = old.clone();
    new.pkg_receipts[0].version = Some("2.0.0".into());
    new.editor_extensions[0].version = Some("2026.2.0".into());
    new.findings[0].severity = Severity::Critical;
    new.normalize();

    let report = diff_snapshots(&old, &new);
    let any_pkg_change =
        !report.added_pkg_receipts.is_empty() || !report.removed_pkg_receipts.is_empty();
    let any_ext_change =
        !report.added_editor_extensions.is_empty() || !report.removed_editor_extensions.is_empty();
    let any_finding_change =
        !report.added_findings.is_empty() || !report.resolved_findings.is_empty();

    assert!(
        any_pkg_change,
        "diff_snapshots silently ignored .pkg receipt version upgrade 1.0.0 -> 2.0.0"
    );
    assert!(
        any_ext_change,
        "diff_snapshots silently ignored editor extension version upgrade 2025.1.0 -> 2026.2.0"
    );
    assert!(
        any_finding_change,
        "diff_snapshots silently ignored audit finding severity escalation LOW -> CRITICAL"
    );
}

#[test]
fn redteam_static_audit_npx_rule_must_not_match_command_suffix_lookalike() {
    // A binary named "my-npx" is not "npx"; cmd.ends_with("npx") produces a false positive.
    let home = PathBuf::from("/tmp/ringobom_redteam_nonexistent_home_npx");
    let mut snap = Snapshot::new(HostInfo::default(), Utc::now());
    snap.mcp_servers.push(McpServer {
        name: "custom-tool".into(),
        client: "claude".into(),
        scope: Scope::Global,
        config_path: "~/.claude.json".into(),
        project: None,
        transport: "stdio".into(),
        command: Some("/usr/local/bin/my-npx".into()),
        args: vec!["-y".into(), "some-local-flag".into()],
        url: None,
        env_keys: vec![],
        inline_secret_keys: vec![],
        disabled: true,
    });
    run_static_audit(&mut snap, &home);

    assert!(
        !snap
            .findings
            .iter()
            .any(|f| f.rule_id == "ai:unpinned_mcp_version"),
        "ai:unpinned_mcp_version must match executable basename 'npx', not arbitrary suffix 'my-npx'"
    );
}

#[test]
fn redteam_global_search_layer_starvation_under_total_hit_cap() {
    // Documents whether early high-volume layers (components, launchd, pkg, ext)
    // completely starve later layers (finding) when MAX_TOTAL_HITS is hit.
    let mut snap = Snapshot::new(HostInfo::default(), Utc::now());
    for i in 0..60 {
        snap.components.push(Component {
            name: format!("acme-comp-{i:03}"),
            kind: ComponentKind::BrewFormula,
            source: InstallSource::BrewFormula,
            version: Some("1.0.0".into()),
            bundle_id: None,
            source_path: None,
            has_auto_updater: None,
            metadata: BTreeMap::new(),
        });
        snap.launch_agents.push(LaunchAgent {
            label: format!("com.acme.agent.{i:03}"),
            scope: LaunchdScope::UserAgent,
            plist_path: format!("~/Library/LaunchAgents/com.acme.{i:03}.plist"),
            program: None,
            run_at_load: false,
            disabled: false,
        });
        snap.pkg_receipts.push(PkgReceipt {
            package_id: format!("com.acme.pkg.{i:03}"),
            version: Some("1.0.0".into()),
            install_time: None,
        });
        snap.editor_extensions.push(EditorExtension {
            editor: "vscode".into(),
            id: format!("acme.ext-{i:03}"),
            version: Some("1.0.0".into()),
            path: "~/.vscode/extensions".into(),
        });
    }
    snap.findings.push(AuditFinding {
        rule_id: "ai:inline_secret".into(),
        severity: Severity::Critical,
        category: "ai_agent".into(),
        target: "mcp:acme-billing (~/.claude.json)".into(),
        message: "critical acme secret".into(),
        remediation: None,
    });
    snap.normalize();

    let res = search_snapshot(&snap, "acme", None);
    assert!(res.truncated);
    assert_eq!(res.total, 200);
    // Verify starvation defect explicitly: the sole CRITICAL finding is invisible in unfiltered search.
    assert!(
        res.groups.contains_key(&SearchLayer::Finding),
        "global search for 'acme' silently starved SearchLayer::Finding (0 hits) behind 4 earlier 50-hit layers"
    );
}
