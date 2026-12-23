## MODIFIED Requirements

### Requirement: Core CLI Subcommands
`ringobom-cli` SHALL provide the following subcommands:
- `ringobom scan [--output-dir <DIR>] [--with-cve]`: Run a full-stack scan and write `snapshot.json` and `INVENTORY.md`. Collection warnings SHALL be written to `stderr`.
- `ringobom list [SNAPSHOT] [--kind <KIND>] [--source <SOURCE>] [-f|--filter <TEXT>] [--json]`: Display installed components and their versions from `SNAPSHOT` or from a read-only live scan when `SNAPSHOT` is omitted (writing no files and printing live-scan warnings to `stderr`). Filtering SHALL support `--kind` (`app|cask|formula|cli|stray` and kebab-case aliases), `--source` (`manual|mas|brew-cask|brew-formula|uv-tool|npm-global|cargo|unmanaged-binary|unknown`), and case-insensitive substring `--filter` matching `name`, `bundle_id`, or `source_path`. Output SHALL preserve deterministic snapshot ordering and render missing versions or paths as `-` in table mode, printing `No matching components.` (or `[]` with `--json`) when empty.
- `ringobom diff <OLD_SNAPSHOT> <NEW_SNAPSHOT>`: Display deterministic diffs between two snapshots (components, projects, MCP additions/removals/changes, hooks, editor extensions, `.pkg` receipts, and findings) in human-readable text or `--json`.
- `ringobom audit [SNAPSHOT] [--min-severity <SEVERITY>] [--category <CATEGORY>] [--fail-on <SEVERITY>]`: Print a severity count header (`Audit summary`) and display only findings at or above the display threshold (`--min-severity` if provided, otherwise `--fail-on`, otherwise `medium`). When `--category` is given, scope both summary and findings to that category. `--fail-on` MUST accept only valid severities (`critical|high|medium|low|info`) and exit non-zero on unknown values.
- `ringobom export <SNAPSHOT> --format <cyclonedx|markdown|json>`: Convert and print a snapshot in the requested format.
- `ringobom completions <SHELL>`: Generate a shell completion script (`bash`, `zsh`, `fish`, `elvish`, `powershell`) to `stdout`.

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
