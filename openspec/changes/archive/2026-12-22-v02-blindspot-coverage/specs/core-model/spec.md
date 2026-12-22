## ADDED Requirements

### Requirement: Recording and Rendering Scan Coverage
`ringobom-core` SHALL record each collector's execution outcome (status, item count, and warning/skip summary) in `Snapshot.coverage` and render it as a summary table in `INVENTORY.md`.

#### Scenario: Recording Coverage for All Collectors
- **GIVEN** `run_scan_with_runner` is executed
- **WHEN** the scan completes
- **THEN** each executed collector's name, status, and item count appear in `snapshot.coverage` and under `## Scan Coverage` in `INVENTORY.md`

### Requirement: Backward Compatibility with v0.1 Snapshots
`ringobom-core` MUST provide default values for fields introduced in v0.2 (`pkg_receipts`, `editor_extensions`, `coverage`, `LaunchAgent.scope`) so v0.1 `snapshot.json` files deserialize cleanly for `diff`, `audit`, and `export`.

#### Scenario: Deserializing a v0.1 Snapshot
- **GIVEN** a v0.1 `snapshot.json` omitting `pkg_receipts`, `editor_extensions`, and `coverage`
- **WHEN** deserialized via `serde_json::from_str::<Snapshot>`
- **THEN** deserialization succeeds and the newly added array fields default to empty vectors
