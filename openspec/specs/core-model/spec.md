## Requirements

### Requirement: Unified Snapshot Schema and Versioning
`ringobom-core` MUST define a unified `Snapshot` model with a `schema_version` field that stores the OS/app layer, developer projects layer, AI agent layer, and audit findings in a single structured document (SHALL).

#### Scenario: Snapshot Normalization and Versioning
- **GIVEN** unsorted items across multiple categories returned by collectors
- **WHEN** `Snapshot::normalize()` is executed and serialized to `snapshot.json`
- **THEN** `schema_version` is emitted as `1` and all collections are sorted by stable deterministic keys (such as `(category, name, source_path)`)

### Requirement: Deterministic Output for Clean Git Diffs
Running a scan twice consecutively against an unchanged system state MUST produce byte-for-byte identical `snapshot.json` and `INVENTORY.md` files, excluding timestamp metadata fields such as `generated_at`.

#### Scenario: Suppressing Noisy Diffs on Re-scan
- **GIVEN** no changes to installed software or configuration files
- **WHEN** `ringobom scan` is executed twice
- **THEN** no ordering drift occurs and no diff appears outside `generated_at`

### Requirement: Zero-Config Operation and Config Overrides
`ringobom-core` SHALL operate out of the box without a configuration file using standard paths (`/Applications`, `~/Library/LaunchAgents`, and default AI client config paths). When `~/.config/ringobom/config.toml` exists, it SHALL override project search roots and exclusion settings.

#### Scenario: First Scan Without a Config File
- **GIVEN** `~/.config/ringobom/config.toml` does not exist
- **WHEN** `Config::load_or_default()` is called
- **THEN** default settings are returned without error and all standard collectors are enabled

### Requirement: Snapshot Diff Computation
`ringobom-core` SHALL compare two `Snapshot` instances and produce a `DiffReport` classifying additions, removals, version updates, and MCP or hook configuration changes.

#### Scenario: Detecting Added Apps and Updated Versions
- **GIVEN** an older snapshot and a newer snapshot containing one added app and one package version update
- **WHEN** `diff_snapshots(&old, &new)` is executed
- **THEN** `added` records the new app and `updated` records the old/new version pair

### Requirement: Scan Coverage Tracking and Visibility
`ringobom-core` SHALL record each collector's execution status, item count, and skip/error details in `Snapshot.coverage`, and render them as a summary table in `INVENTORY.md`.

#### Scenario: Recording Coverage for All Collectors
- **GIVEN** `run_scan_with_runner` has executed
- **WHEN** the scan finishes
- **THEN** each collector's name, status, and collected item count appear in `snapshot.coverage` and under `## Scan Coverage` in `INVENTORY.md`

### Requirement: Backward Compatibility with v0.1 Snapshots
`ringobom-core` MUST provide defaults for fields added in v0.2 (`pkg_receipts`, `editor_extensions`, `coverage`, `LaunchAgent.scope`) so v0.1 `snapshot.json` files deserialize cleanly for `diff`, `audit`, and `export`.

#### Scenario: Deserializing a v0.1 Snapshot
- **GIVEN** a v0.1 `snapshot.json` without `pkg_receipts`, `editor_extensions`, or `coverage`
- **WHEN** deserialized via `serde_json::from_str::<Snapshot>`
- **THEN** deserialization succeeds and the new collection fields initialize as empty vectors

### Requirement: Canonical Deterministic Entity Identifiers
`ringobom-core` SHALL provide pure-library helper functions that compute stable, deterministic string identifiers (`entity_id`) for every `Snapshot` collection item (`Component`, `LaunchAgent`, `PkgReceipt`, `EditorExtension`, `ProjectSummary`, `McpServer`, `AgentSkill`, `HookFile`, `InstructionFile`, and `AuditFinding`) without altering `Snapshot` JSON `schema_version` (`1`) or serialized fields.

#### Scenario: Producing Identical Entity IDs Across Repeated Calls
- **GIVEN** a normalized `Snapshot` containing components, MCP servers, projects, and findings
- **WHEN** canonical entity IDs are computed twice for the same snapshot
- **THEN** every entity produces the exact same stable `entity_id` string on both calls

### Requirement: Shared Structured Audit Filtering and Summary
`ringobom-core::audit` SHALL provide reusable `AuditFilter` (`severity`, `min_severity`, `category`, `rule_id`), `AuditSummary` (counts per `Severity` plus `total`), and `filter_findings(&Snapshot, &AuditFilter) -> AuditQueryResult` so both `ringobom-cli` and `ringobom-web` evaluate severity summaries and finding filters identically.

#### Scenario: Filtering Audit Findings by Category and Severity While Preserving Scoped Summary
- **GIVEN** a `Snapshot` containing one `HIGH` `ai_agent` finding, one `LOW` `ai_agent` finding, and one `HIGH` `os_app` finding
- **WHEN** `filter_findings` is called with `category = Some("ai_agent")` and `min_severity = Some(Severity::Medium)`
- **THEN** `summary` counts 1 `HIGH` and 1 `LOW` (`total = 2`), `findings` contains only the `HIGH` `ai_agent` finding, and `hidden_count` equals `1`

#### Scenario: Filtering Audit Findings by Exact Severity While Preserving Scoped Summary
- **GIVEN** a `Snapshot` containing one `HIGH` `ai_agent` finding and one `LOW` `ai_agent` finding
- **WHEN** `filter_findings` is called with `severity = Some(Severity::Low)` and `category = Some("ai_agent")`
- **THEN** `summary` counts 1 `HIGH` and 1 `LOW` (`total = 2`), `findings` contains only the `LOW` finding, and `hidden_count` equals `1`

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
`ringobom-core` SHALL provide a pure-library graph builder (`build_workstation_graph(&Snapshot, GraphScope)`) that derives a deterministic `WorkstationGraph` (`nodes` sorted by `id`, `edges` sorted by `(source, target, kind)`) linking AI clients to MCP servers (`configures`), MCP servers to matched local runtime/CLI components (`invokes`), projects to project-local AI assets (`owns`, preferring longest `project.path` prefix match before unique project-name fallback), LaunchAgents/Daemons to matched app components (`launches`), and audit findings to their target entities (`flags`). Graph construction MUST remain offline, read-only, and deterministic.

#### Scenario: Deriving Deterministic Nodes and Edges from a Snapshot
- **GIVEN** a normalized `Snapshot` containing an MCP server (`client = "claude"`, `command = "npx"`), a `Component` (`name = "node"`), a `ProjectSummary` owning a local `AgentSkill`, and an `AuditFinding` targeting that MCP server
- **WHEN** `build_workstation_graph(&snapshot, GraphScope::All)` is executed twice
- **THEN** both calls produce identical, deterministically sorted `nodes` and `edges` representing `configures`, `invokes`, `owns`, and `flags` relationships

#### Scenario: Resolving Project Ownership Without Same-Name Collisions
- **GIVEN** two projects named `"demo"` at `"~/personal/demo"` and `"~/work/demo"` and a project-scoped `AgentSkill` at `"~/work/demo/.agents/skills/lint"`
- **WHEN** `build_workstation_graph(&snapshot, GraphScope::Projects)` is executed
- **THEN** the `owns` edge connects `"~/work/demo"` (and not `"~/personal/demo"`) to the skill node
