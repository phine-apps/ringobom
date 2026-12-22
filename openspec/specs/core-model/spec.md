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
