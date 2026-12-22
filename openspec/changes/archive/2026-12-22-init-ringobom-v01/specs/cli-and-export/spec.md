## ADDED Requirements

### Requirement: Core CLI Subcommands
`ringobom-cli` SHALL provide the following subcommands:
- `ringobom scan [--output-dir <DIR>] [--with-cve]`: Run a full-layer scan and generate `snapshot.json` and `INVENTORY.md`
- `ringobom diff <OLD_SNAPSHOT> <NEW_SNAPSHOT>`: Display differences between two snapshots in human-readable form or with `--json`
- `ringobom audit [SNAPSHOT] [--fail-on <SEVERITY>]`: Display audit findings (plaintext secrets, unpinned MCPs, CVEs, etc.) and exit non-zero if any finding meets or exceeds the threshold
- `ringobom export <SNAPSHOT> --format <cyclonedx|markdown|json>`: Convert and output the snapshot in the specified format

#### Scenario: Generating Outputs with scan
- **GIVEN** a valid output directory `./out`
- **WHEN** `ringobom scan --output-dir ./out` is executed
- **THEN** `./out/snapshot.json` and `./out/INVENTORY.md` are created and the command exits with code `0`

#### Scenario: Exiting Non-Zero When audit Exceeds Threshold
- **GIVEN** a `snapshot.json` containing at least one `HIGH` or higher `AuditFinding`
- **WHEN** `ringobom audit snapshot.json --fail-on high` is executed
- **THEN** matching findings are displayed and the command exits with code `1`

### Requirement: On-Demand Export to CycloneDX JSON
`cli-and-export` SHALL take `snapshot.json` as input and emit valid CycloneDX 1.6 JSON (`bomFormat: "CycloneDX"`, `specVersion: "1.6"`).

#### Scenario: Exporting CycloneDX JSON
- **GIVEN** a `snapshot.json` containing multiple components
- **WHEN** `ringobom export snapshot.json --format cyclonedx` is executed
- **THEN** valid JSON is emitted with `bomFormat` set to `"CycloneDX"`, `specVersion` set to `"1.6"`, and each component mapped into the `components` array
