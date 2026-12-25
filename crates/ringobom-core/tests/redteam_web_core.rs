use std::collections::BTreeMap;
use std::path::PathBuf;

use chrono::Utc;
use ringobom_core::audit::{
    AuditFilter, filter_findings, resolve_finding_target_id, run_static_audit,
};
use ringobom_core::graph::{GraphEdgeKind, GraphScope, build_workstation_graph};
use ringobom_core::model::{
    Component, ComponentKind, HostInfo, InstallSource, McpServer, ProjectSummary, Scope, Snapshot,
};
use ringobom_core::query::{ComponentFilter, ComponentSortBy, SortOrder, query_components};
use ringobom_core::search::search_snapshot;

#[test]
fn redteam_finding_target_and_graph_must_resolve_mcp_config_paths_containing_parentheses() {
    // Directories with parentheses like "~/apps/client (v2)/..." are common on macOS.
    let home = PathBuf::from("/tmp/ringobom_redteam_nonexistent_home");
    let mut snap = Snapshot::new(HostInfo::default(), Utc::now());
    snap.mcp_servers.push(McpServer {
        name: "github".into(),
        client: "claude".into(),
        scope: Scope::Project,
        config_path: "~/apps/project (client)/mcp.json".into(),
        project: Some("project (client)".into()),
        transport: "stdio".into(),
        command: Some("npx".into()),
        args: vec!["-y".into(), "@mcp/github@latest".into()],
        url: None,
        env_keys: vec!["GITHUB_TOKEN".into()],
        inline_secret_keys: vec!["GITHUB_TOKEN".into()],
        disabled: false,
    });
    run_static_audit(&mut snap, &home);
    snap.normalize();

    let secret_finding = snap
        .findings
        .iter()
        .find(|f| f.rule_id == "ai:inline_secret")
        .expect("expected inline_secret finding");

    let expected_id = snap.mcp_servers[0].entity_id();
    let resolved = resolve_finding_target_id(&snap, secret_finding);
    assert_eq!(
        resolved.as_deref(),
        Some(expected_id.as_str()),
        "finding target '{}' must resolve even when config_path contains ' ('",
        secret_finding.target
    );

    let graph = build_workstation_graph(&snap, GraphScope::All);
    assert!(
        graph
            .edges
            .iter()
            .any(|e| e.kind == GraphEdgeKind::Flags && e.target == expected_id),
        "graph must connect AuditFinding -> McpServer even when config_path contains parentheses"
    );
}

#[test]
fn redteam_unicode_search_and_query_sorting_resilience() {
    let mut snap = Snapshot::new(HostInfo::default(), Utc::now());
    snap.components.push(Component {
        name: "Café App 日本語".into(),
        kind: ComponentKind::OsApp,
        source: InstallSource::Manual,
        version: Some("2.0.0-beta.1".into()),
        bundle_id: Some("com.example.cafe".into()),
        source_path: Some("/Applications/Café App 日本語.app".into()),
        has_auto_updater: Some(false),
        metadata: BTreeMap::new(),
    });
    snap.components.push(Component {
        name: "café helper".into(),
        kind: ComponentKind::StrayBinary,
        source: InstallSource::UnmanagedBinary,
        version: Some("2.0.0".into()),
        bundle_id: None,
        source_path: Some("~/.local/bin/café".into()),
        has_auto_updater: None,
        metadata: BTreeMap::new(),
    });
    snap.components.push(Component {
        name: "no-ver-app".into(),
        kind: ComponentKind::OsApp,
        source: InstallSource::Manual,
        version: None,
        bundle_id: None,
        source_path: None,
        has_auto_updater: None,
        metadata: BTreeMap::new(),
    });
    snap.projects.push(ProjectSummary {
        name: "日本語プロジェクト".into(),
        path: "~/apps/日本語プロジェクト".into(),
        ecosystem: "rust".into(),
        lockfiles: vec!["Cargo.lock".into()],
        dependency_count: Some(0),
    });
    snap.normalize();

    // Unicode case-insensitive search (CAFÉ matches Café and café)
    let res = search_snapshot(&snap, "CAFÉ", None);
    assert_eq!(res.total, 2);

    let res_jp = search_snapshot(&snap, "日本語", None);
    assert_eq!(res_jp.total, 2);

    // Semantic prerelease sort: 2.0.0-beta.1 < 2.0.0, and None sorts last even on Desc
    let asc = query_components(
        &snap.components,
        &ComponentFilter::default(),
        ComponentSortBy::Version,
        SortOrder::Asc,
    );
    let asc_names: Vec<_> = asc.iter().map(|c| c.name.as_str()).collect();
    assert_eq!(
        asc_names,
        vec!["Café App 日本語", "café helper", "no-ver-app"]
    );

    let desc = query_components(
        &snap.components,
        &ComponentFilter::default(),
        ComponentSortBy::Version,
        SortOrder::Desc,
    );
    let desc_names: Vec<_> = desc.iter().map(|c| c.name.as_str()).collect();
    assert_eq!(
        desc_names,
        vec!["café helper", "Café App 日本語", "no-ver-app"]
    );

    // Empty/whitespace audit filters should behave as unfiltered
    let audit = filter_findings(
        &snap,
        &AuditFilter {
            severity: None,
            min_severity: None,
            category: Some("   ".into()),
            rule_id: Some(" \t ".into()),
        },
    );
    assert_eq!(audit.summary.total, snap.findings.len());
}
