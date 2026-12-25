## MODIFIED Requirements

### Requirement: Core CLI Subcommands
`ringobom-cli` SHALL provide the following subcommands:
- `ringobom scan [--output-dir <DIR>] [--with-cve]`: Run a full-stack scan and write `snapshot.json` and `INVENTORY.md`. Collection warnings SHALL be written to `stderr`.
- `ringobom list [SNAPSHOT] [--kind <KIND>] [--source <SOURCE>] [-f|--filter <TEXT>] [--check-updates] [--json]`: Display installed components and their versions from `SNAPSHOT` or from a read-only live scan when `SNAPSHOT` is omitted (writing no files and printing live-scan warnings to `stderr`). Filtering SHALL support `--kind` (`app|cask|formula|cli|stray` and kebab-case aliases), `--source` (`manual|mas|brew-cask|brew-formula|uv-tool|npm-global|cargo|unmanaged-binary|unknown`), and case-insensitive substring `--filter` matching `name`, `bundle_id`, or `source_path`. When `--check-updates` is passed, `ringobom-cli` SHALL perform opt-in online latest-version lookups via `ringobom-core::updates` (Sparkle Appcast, Mac App Store Lookup API, `brew outdated`, and Homebrew Cask Catalog API), emit any lookup warnings to `stderr`, and render `LATEST` and `STATUS` (`up-to-date`, `outdated`, `ahead`, `unknown`) columns in table mode or structured `UpdateCheckResult` objects in `--json` mode. Without `--check-updates`, `ringobom list` MUST remain completely offline. Output SHALL preserve deterministic snapshot ordering and render missing versions or paths as `-` in table mode, printing `No matching components.` (or `[]` with `--json`) when empty.
- `ringobom diff <OLD_SNAPSHOT> <NEW_SNAPSHOT>`: Display deterministic diffs between two snapshots (components, projects, MCP additions/removals/changes, hooks, editor extensions, `.pkg` receipts, and findings) in human-readable text or `--json`.
- `ringobom audit [SNAPSHOT] [--min-severity <SEVERITY>] [--category <CATEGORY>] [--fail-on <SEVERITY>]`: Print a severity count header (`Audit summary`) and display only findings at or above the display threshold (`--min-severity` if provided, otherwise `--fail-on`, otherwise `medium`) using `ringobom-core::audit::filter_findings`. When `--category` is given, scope both summary and findings to that category. `--fail-on` MUST accept only valid severities (`critical|high|medium|low|info`) and exit non-zero on unknown values.
- `ringobom export <SNAPSHOT> --format <cyclonedx|markdown|json>`: Convert and print a snapshot in the requested format.
- `ringobom serve [SNAPSHOT] [--port <PORT>] [--open] [--no-live-scan]`: Start the local loopback-only (`127.0.0.1`) Web UI server backed by `ringobom-web`. `SNAPSHOT` accepts a single `snapshot.json` file; when provided, the server SHALL load it without scanning the host. When `SNAPSHOT` is omitted and `--no-live-scan` is not set, the server SHALL perform an initial offline read-only live scan in memory without writing files. When `SNAPSHOT` is omitted and `--no-live-scan` is set, the server SHALL start with an empty in-memory store awaiting snapshot upload and reject live scans. `--port` SHALL default to `7878` (`0` for an OS-assigned ephemeral port) and fail with a non-zero exit code if binding fails. The listening loopback URL (`http://127.0.0.1:<PORT>/`) SHALL be printed to `stdout` without exposing the session CSRF token, `--open` MAY launch the default system browser, and `SIGINT`/`SIGTERM` SHALL trigger graceful shutdown.
- `ringobom completions <SHELL>`: Generate a shell completion script (`bash`, `zsh`, `fish`, `elvish`, `powershell`) to `stdout`.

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
