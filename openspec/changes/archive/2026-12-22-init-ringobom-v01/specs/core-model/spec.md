## ADDED Requirements

### Requirement: Unified Snapshot Schema and Versioning
`ringobom-core` MUST define a unified `Snapshot` model with a `schema_version` field holding the OS & apps layer, developer projects layer, AI agents layer, and audit findings in a single structured payload.

#### Scenario: Normalizing and Versioning a Snapshot
- **GIVEN** unsorted entries across multiple categories returned by collectors
- **WHEN** `Snapshot::normalize()` is called and serialized to `snapshot.json`
- **THEN** `schema_version` is emitted as `1` and all collections are sorted by stable keys such as `(category, name, source_path)`

### Requirement: Deterministic Outputs for Clean Git Diffs
Running two consecutive scans against an unchanged system state MUST produce byte-identical `snapshot.json` and `INVENTORY.md` outputs aside from timestamp metadata fields.

#### Scenario: Suppressing Noisy Diffs on Repeated Scans
- **GIVEN** no changes in installed software or configuration files
- **WHEN** `ringobom scan` is run twice
- **THEN** no ordering churn occurs and only `generated_at` differs

### Requirement: Zero-Config Defaults and Config File Overrides
`ringobom-core` SHALL work out of the box with standard paths (`/Applications`, `~/Library/LaunchAgents`, and default AI client locations) when no config file exists, and SHALL apply overrides from `~/.config/ringobom/config.toml` (such as project roots and exclude patterns) when present.

#### Scenario: First Scan Without a Config File
- **GIVEN** `~/.config/ringobom/config.toml` does not exist
- **WHEN** `Config::load_or_default()` is called
- **THEN** default settings are returned without error and all standard collectors are enabled

### Requirement: Diff Calculation Between Snapshots
`ringobom-core` SHALL compare two `Snapshot` instances and produce a `DiffReport` classifying additions, removals, version updates, and MCP or hook configuration changes.

#### Scenario: Detecting Added Apps and Version Updates
- **GIVEN** an old snapshot and a new snapshot containing 1 newly added app and 1 updated package version
- **WHEN** `diff_snapshots(&old, &new)` is called
- **THEN** 1 entry is recorded in `added` and 1 old/new version pair is recorded in `updated`
