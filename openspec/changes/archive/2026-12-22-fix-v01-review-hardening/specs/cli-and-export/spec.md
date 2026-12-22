## MODIFIED Requirements

### Requirement: Core CLI Subcommands
`ringobom-cli` SHALL provide the following subcommands:
- `ringobom scan [--output-dir <DIR>] [--with-cve]`: Run a full-layer scan and generate `snapshot.json` and `INVENTORY.md`. Collection warnings SHALL be printed to `stderr`.
- `ringobom diff <OLD_SNAPSHOT> <NEW_SNAPSHOT>`: Display differences between two snapshots (components, projects, added/removed/changed MCP servers, hook changes, and findings).
- `ringobom audit [SNAPSHOT] [--fail-on <SEVERITY>]`: `--fail-on` MUST accept only valid severities (`critical|high|medium|low|info`) and exit non-zero on unknown values.
- `ringobom export <SNAPSHOT> --format <cyclonedx|markdown|json>`: Convert and output the snapshot in the specified format.

#### Scenario: Rejecting an Invalid --fail-on Value
- **GIVEN** any valid `snapshot.json`
- **WHEN** `ringobom audit snapshot.json --fail-on invalid_level` is executed
- **THEN** an error message is printed and the command exits with a non-zero status code

### Requirement: On-Demand Export to CycloneDX JSON
`cli-and-export` SHALL take `snapshot.json` as input and emit a document conforming to the CycloneDX 1.6 JSON Schema (`bomFormat: "CycloneDX"`, `specVersion: "1.6"`). Applications and packages SHALL be emitted in `components[]`, and MCP servers SHALL be emitted in top-level `services[]`.

#### Scenario: Separating Components and Services in CycloneDX 1.6
- **GIVEN** a `snapshot.json` containing 1 component and 1 MCP server
- **WHEN** `ringobom export snapshot.json --format cyclonedx` is executed
- **THEN** 1 component is emitted in `components` and 1 MCP server is emitted in top-level `services`
