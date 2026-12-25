## Requirements

### Requirement: Core CLI Subcommands
`ringobom-cli` SHALL provide the following subcommands:
- `ringobom scan [--output-dir <DIR>] [--with-cve]`: Run a full-stack scan and write `snapshot.json` and `INVENTORY.md`. Collection warnings SHALL be written to `stderr`.
- `ringobom list [SNAPSHOT] [--kind <KIND>] [--source <SOURCE>] [-f|--filter <TEXT>] [--check-updates] [--json]`: Display installed components and their versions from `SNAPSHOT` or from a read-only live scan when `SNAPSHOT` is omitted (writing no files and printing live-scan warnings to `stderr`). Filtering SHALL support `--kind` (`app|cask|formula|cli|stray` and kebab-case aliases), `--source` (`manual|mas|brew-cask|brew-formula|uv-tool|npm-global|cargo|unmanaged-binary|unknown`), and case-insensitive substring `--filter` matching `name`, `bundle_id`, or `source_path`. When `--check-updates` is passed, `ringobom-cli` SHALL perform opt-in online latest-version lookups via `ringobom-core::updates` (Sparkle Appcast, Mac App Store Lookup API, `brew outdated`, and Homebrew Cask Catalog API), emit any lookup warnings to `stderr`, and render `LATEST` and `STATUS` (`up-to-date`, `outdated`, `ahead`, `unknown`) columns in table mode or structured `UpdateCheckResult` objects in `--json` mode. Without `--check-updates`, `ringobom list` MUST remain completely offline. Output SHALL preserve deterministic snapshot ordering and render missing versions or paths as `-` in table mode, printing `No matching components.` (or `[]` with `--json`) when empty.
- `ringobom diff <OLD_SNAPSHOT> <NEW_SNAPSHOT>`: Display deterministic diffs between two snapshots (components, projects, MCP additions/removals/changes, hooks, editor extensions, `.pkg` receipts, and findings) in human-readable text or `--json`.
- `ringobom audit [SNAPSHOT] [--min-severity <SEVERITY>] [--category <CATEGORY>] [--fail-on <SEVERITY>]`: Print a severity count header (`Audit summary`) and display only findings at or above the display threshold (`--min-severity` if provided, otherwise `--fail-on`, otherwise `medium`) using `ringobom-core::audit::filter_findings`. When `--category` is given, scope both summary and findings to that category. `--fail-on` MUST accept only valid severities (`critical|high|medium|low|info`) and exit non-zero on unknown values.
- `ringobom export <SNAPSHOT> --format <cyclonedx|markdown|json>`: Convert and print a snapshot in the requested format.
- `ringobom serve [SNAPSHOT] [--port <PORT>] [--open] [--no-live-scan]`: Start the local loopback-only (`127.0.0.1`) Web UI server backed by `ringobom-web`. `SNAPSHOT` accepts a single `snapshot.json` file; when provided, the server SHALL load it without scanning the host. When `SNAPSHOT` is omitted and `--no-live-scan` is not set, the server SHALL perform an initial offline read-only live scan in memory without writing files. When `SNAPSHOT` is omitted and `--no-live-scan` is set, the server SHALL start with an empty in-memory store awaiting snapshot upload and reject live scans. `--port` SHALL default to `7878` (`0` for an OS-assigned ephemeral port) and fail with a non-zero exit code if binding fails. The listening loopback URL (`http://127.0.0.1:<PORT>/`) SHALL be printed to `stdout` without exposing the session CSRF token, `--open` MAY launch the default system browser, and `SIGINT`/`SIGTERM` SHALL trigger graceful shutdown.
- `ringobom completions <SHELL>`: Generate a shell completion script (`bash`, `zsh`, `fish`, `elvish`, `powershell`) to `stdout`.

#### Scenario: Full Scan Output Generation
- **GIVEN** a valid output directory `./out`
- **WHEN** `ringobom scan --output-dir ./out` is executed
- **THEN** `./out/snapshot.json` and `./out/INVENTORY.md` are created and the command exits with code `0`

#### Scenario: Listing Manual macOS Apps with Versions from a Snapshot
- **GIVEN** a `snapshot.json` containing manually installed `/Applications/lghub.app` (`version = "2026.8.1050085"`) and a Mac App Store app
- **WHEN** `ringobom list snapshot.json --source manual` is executed
- **THEN** the aligned table output includes `lghub`, `2026.8.1050085`, `Manual`, and `/Applications/lghub.app`, excludes the Mac App Store app, and exits with code `0`

#### Scenario: Filtering Components and Exporting JSON
- **GIVEN** a `snapshot.json` containing `lghub` (`bundle_id = "com.logi.ghub"`) and other components
- **WHEN** `ringobom list snapshot.json --kind app --filter com.logi.ghub --json` is executed
- **THEN** `stdout` is a valid JSON array containing only `lghub` with its version and exits with code `0`

#### Scenario: Running Live Read-Only List Without Writing Files
- **GIVEN** a configured application directory containing `DemoApp.app` (`CFBundleShortVersionString = "1.2.3"`)
- **WHEN** `ringobom list --source manual` is executed without a snapshot path
- **THEN** `DemoApp` and `1.2.3` are printed to `stdout`, neither `snapshot.json` nor `INVENTORY.md` is created, and the command exits with code `0`

#### Scenario: Opt-In Update Check for Manual Apps with Ahead and Outdated Statuses
- **GIVEN** a `snapshot.json` containing manual apps `lghub` (`2026.8.1050085`, `com.logi.ghub`) and `Boom 3D` (`3.0.0`, `com.globaldelight.Boom3D`)
- **WHEN** `ringobom list snapshot.json --source manual --check-updates` is executed with Homebrew Cask catalog versions `2026.8.1032159` and `3.0.1`
- **THEN** `lghub` is reported as `ahead` and `Boom 3D` is reported as `outdated` with their `LATEST` versions displayed

#### Scenario: Opt-In Update Check JSON Output with Warnings Isolated to Stderr
- **GIVEN** a `snapshot.json` and an unreachable remote endpoint during `--check-updates --json`
- **WHEN** `ringobom list snapshot.json --check-updates --json` is executed
- **THEN** `stdout` remains valid JSON containing `status = "unknown"` entries and lookup warnings are written only to `stderr`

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

#### Scenario: Starting the Web UI from an Existing Snapshot File
- **GIVEN** a valid `snapshot.json` file
- **WHEN** `ringobom serve snapshot.json --port 7878` is executed
- **THEN** the server binds to `127.0.0.1:7878`, loads `snapshot.json` without running host collectors or writing files, and prints `http://127.0.0.1:7878/` to `stdout`

#### Scenario: Starting the Web UI with an In-Memory Live Scan
- **GIVEN** no `SNAPSHOT` path argument and no `--no-live-scan` flag are provided
- **WHEN** `ringobom serve --port 0` is executed
- **THEN** an offline read-only live scan runs in memory (writing neither `snapshot.json` nor `INVENTORY.md`), binds to an ephemeral port on `127.0.0.1`, and prints the listening loopback URL to `stdout`

#### Scenario: Starting the Web UI with --no-live-scan and No Snapshot File
- **GIVEN** `--no-live-scan` is passed without a `SNAPSHOT` argument
- **WHEN** `ringobom serve --no-live-scan --port 0` is executed
- **THEN** the server starts without running host collectors, reports `capabilities.live_scan = false` and `default_snapshot_id = null` on `/api/health`, and rejects `POST /api/scan` with HTTP `403 Forbidden`

### Requirement: On-Demand CycloneDX JSON Export
`cli-and-export` SHALL convert `snapshot.json` into a CycloneDX 1.6 JSON document (`bomFormat: "CycloneDX"`, `specVersion: "1.6"`). Applications and packages SHALL be emitted under `components[]`, and MCP servers SHALL be emitted under top-level `services[]`.

#### Scenario: Separating Components and MCP Services in CycloneDX 1.6
- **GIVEN** a `snapshot.json` containing one component and one MCP server
- **WHEN** `ringobom export snapshot.json --format cyclonedx` is executed
- **THEN** `components` contains the component and top-level `services` contains the MCP server
