## ADDED Requirements

### Requirement: Canonical Deterministic Entity Identifiers
`ringobom-core` SHALL provide pure-library helper functions that compute stable, deterministic string identifiers (`entity_id`) for every `Snapshot` collection item (`Component`, `LaunchAgent`, `PkgReceipt`, `EditorExtension`, `ProjectSummary`, `McpServer`, `AgentSkill`, `HookFile`, `InstructionFile`, and `AuditFinding`) without altering `Snapshot` JSON `schema_version` (`1`) or serialized fields.

#### Scenario: Producing Identical Entity IDs Across Repeated Calls
- **GIVEN** a normalized `Snapshot` containing components, MCP servers, projects, and findings
- **WHEN** canonical entity IDs are computed twice for the same snapshot
- **THEN** every entity produces the exact same stable `entity_id` string on both calls

### Requirement: Shared Structured Audit Filtering and Summary
`ringobom-core::audit` SHALL provide reusable `AuditFilter` (`min_severity`, `category`, `rule_id`), `AuditSummary` (counts per `Severity` plus `total`), and `filter_findings(&Snapshot, &AuditFilter) -> AuditQueryResult` so both `ringobom-cli` and `ringobom-web` evaluate severity summaries and finding filters identically.

#### Scenario: Filtering Audit Findings by Category and Severity While Preserving Scoped Summary
- **GIVEN** a `Snapshot` containing one `HIGH` `ai_agent` finding, one `LOW` `ai_agent` finding, and one `HIGH` `os_app` finding
- **WHEN** `filter_findings` is called with `category = Some("ai_agent")` and `min_severity = Some(Severity::Medium)`
- **THEN** `summary` counts 1 `HIGH` and 1 `LOW` (`total = 2`), `findings` contains only the `HIGH` `ai_agent` finding, and `hidden_count` equals `1`

### Requirement: Deterministic Component Sorting and Serializable Update Reports
`ringobom-core::query` SHALL support deterministic sorting of filtered components by `default`, `name`, `kind`, `source`, or semantic `version` (`asc` or `desc`, reusing `updates::compare_version_order`), and `ringobom-core::updates::UpdateReport` SHALL implement `serde::Serialize`.

#### Scenario: Sorting Components Semantically by Version
- **GIVEN** components with versions `"1.10.0"`, `"1.2.0"`, and `None`
- **WHEN** components are sorted by `version` ascending
- **THEN** `"1.2.0"` precedes `"1.10.0"` and `None` sorts deterministically at the end

### Requirement: Deterministic Cross-Layer Snapshot Search
`ringobom-core` SHALL provide a pure-library search API (`search_snapshot`) that performs case-insensitive substring matching across `components`, `launch_agents`, `pkg_receipts`, `editor_extensions`, `projects`, `mcp_servers`, `agent_skills`, `hook_files`, `instruction_files`, and `findings` with optional layer filtering and bounded result counts (at most 50 hits per layer and 200 hits total), returning deterministically ordered, layer-grouped hits containing canonical `entity_id` values without exposing unredacted secrets.

#### Scenario: Cross-Layer Search Across Snapshot Collections
- **GIVEN** a normalized `Snapshot` containing a Homebrew formula `ripgrep`, a project `ripgrep-demo`, and an audit finding mentioning `ripgrep`
- **WHEN** `search_snapshot(&snapshot, "ripgrep", None)` is called
- **THEN** all three matches are returned in deterministic order grouped by their respective layer types, each carrying its canonical `entity_id`

#### Scenario: Empty or Whitespace-Only Search Query
- **GIVEN** any normalized `Snapshot`
- **WHEN** `search_snapshot(&snapshot, "   ", None)` is called
- **THEN** the response returns `total = 0`, `truncated = false`, and empty layer groups

### Requirement: Deterministic Tier 1 Relationship Graph Builder
`ringobom-core` SHALL provide a pure-library graph builder (`build_workstation_graph(&Snapshot, GraphScope)`) that derives a deterministic `WorkstationGraph` (`nodes` sorted by `id`, `edges` sorted by `(source, target, kind)`) linking:
- AI clients to MCP servers (`configures`),
- MCP servers to matched local runtime/CLI components (`invokes`, via command basename and explicit runtime aliases such as `npx`/`npm` -> `node`, `uvx` -> `uv`, `python3` -> `python`),
- Projects to project-local AI assets (`owns`, preferring longest `project.path` prefix match before unique project-name fallback),
- LaunchAgents/Daemons to matched app components (`launches`, via `.app` `source_path` prefix or `bundle_id` prefix),
- Audit findings to their target entities (`flags`, leaving unmatched findings as valid orphan nodes).

Graph construction MUST remain offline, read-only, and deterministic.

#### Scenario: Deriving Deterministic Nodes and Edges from a Snapshot
- **GIVEN** a normalized `Snapshot` containing an MCP server (`client = "claude"`, `command = "npx"`), a `Component` (`name = "node"`), a `ProjectSummary` owning a local `AgentSkill`, and an `AuditFinding` targeting that MCP server
- **WHEN** `build_workstation_graph(&snapshot, GraphScope::All)` is executed twice
- **THEN** both calls produce identical, deterministically sorted `nodes` and `edges` representing `configures`, `invokes`, `owns`, and `flags` relationships

#### Scenario: Resolving Project Ownership Without Same-Name Collisions
- **GIVEN** two projects named `"demo"` at `"~/personal/demo"` and `"~/work/demo"` and a project-scoped `AgentSkill` at `"~/work/demo/.agents/skills/lint"`
- **WHEN** `build_workstation_graph(&snapshot, GraphScope::Projects)` is executed
- **THEN** the `owns` edge connects `"~/work/demo"` (and not `"~/personal/demo"`) to the skill node
