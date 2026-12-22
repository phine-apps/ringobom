## Requirements

### Requirement: Core CLI Subcommands
`ringobom-cli` SHALL provide the following subcommands:
- `ringobom scan [--output-dir <DIR>] [--with-cve]`: Run a full-stack scan and write `snapshot.json` and `INVENTORY.md`. Collection warnings SHALL be written to `stderr`.
- `ringobom diff <OLD_SNAPSHOT> <NEW_SNAPSHOT>`: Display deterministic diffs between two snapshots (components, projects, MCP additions/removals/changes, hooks, editor extensions, `.pkg` receipts, and findings) in human-readable text or `--json`.
- `ringobom audit [SNAPSHOT] [--min-severity <SEVERITY>] [--category <CATEGORY>] [--fail-on <SEVERITY>]`: Print a severity count header (`Audit summary`) and display only findings at or above the display threshold (`--min-severity` if provided, otherwise `--fail-on`, otherwise `medium`). When `--category` is given, scope both summary and findings to that category. `--fail-on` MUST accept only valid severities (`critical|high|medium|low|info`) and exit non-zero on unknown values.
- `ringobom export <SNAPSHOT> --format <cyclonedx|markdown|json>`: Convert and print a snapshot in the requested format.
- `ringobom completions <SHELL>`: Generate a shell completion script (`bash`, `zsh`, `fish`, `elvish`, `powershell`) to `stdout`.

#### Scenario: Full Scan Output Generation
- **GIVEN** a valid output directory `./out`
- **WHEN** `ringobom scan --output-dir ./out` is executed
- **THEN** `./out/snapshot.json` and `./out/INVENTORY.md` are created and the command exits with code `0`

#### Scenario: Shell Completion Script Generation
- **GIVEN** any environment
- **WHEN** `ringobom completions zsh` or `ringobom completions bash` is executed
- **THEN** a completion script for the target shell is written to `stdout` and the command exits with code `0`

#### Scenario: Audit Summary and Non-Zero Exit on Threshold Breach
- **GIVEN** a `snapshot.json` containing at least one `HIGH` or higher `AuditFinding`
- **WHEN** `ringobom audit snapshot.json --fail-on high` is executed
- **THEN** the severity summary and `HIGH`+ findings are printed and the command exits with code `1`

#### Scenario: Folding Lower-Severity Findings in Audit Output
- **GIVEN** a `snapshot.json` containing only `LOW` and `INFO` `AuditFinding` entries
- **WHEN** `ringobom audit snapshot.json --fail-on high` is executed
- **THEN** only the severity summary and a notice that zero `HIGH`+ findings exist (with a hint to pass `--min-severity info`) are printed, exiting with code `0`

#### Scenario: Rejecting Invalid --fail-on Values
- **GIVEN** any `snapshot.json`
- **WHEN** `ringobom audit snapshot.json --fail-on invalid_level` is executed
- **THEN** an error message is printed and the command exits with a non-zero exit code

### Requirement: On-Demand CycloneDX JSON Export
`cli-and-export` SHALL convert `snapshot.json` into a CycloneDX 1.6 JSON document (`bomFormat: "CycloneDX"`, `specVersion: "1.6"`). Applications and packages SHALL be emitted under `components[]`, and MCP servers SHALL be emitted under top-level `services[]`.

#### Scenario: Separating Components and MCP Services in CycloneDX 1.6
- **GIVEN** a `snapshot.json` containing one component and one MCP server
- **WHEN** `ringobom export snapshot.json --format cyclonedx` is executed
- **THEN** `components` contains the component and top-level `services` contains the MCP server
