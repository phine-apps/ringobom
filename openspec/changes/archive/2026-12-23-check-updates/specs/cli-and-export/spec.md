## MODIFIED Requirements

### Requirement: Core CLI Subcommands
`ringobom-cli` SHALL provide the following subcommands:
- `ringobom scan [--output-dir <DIR>] [--with-cve]`: Run a full-stack scan and write `snapshot.json` and `INVENTORY.md`. Collection warnings SHALL be written to `stderr`.
- `ringobom list [SNAPSHOT] [--kind <KIND>] [--source <SOURCE>] [-f|--filter <TEXT>] [--check-updates] [--json]`: Display installed components and their versions from `SNAPSHOT` or from a read-only live scan when `SNAPSHOT` is omitted (writing no files and printing live-scan warnings to `stderr`). Filtering SHALL support `--kind` (`app|cask|formula|cli|stray` and kebab-case aliases), `--source` (`manual|mas|brew-cask|brew-formula|uv-tool|npm-global|cargo|unmanaged-binary|unknown`), and case-insensitive substring `--filter` matching `name`, `bundle_id`, or `source_path`. When `--check-updates` is passed, `ringobom-cli` SHALL perform opt-in online latest-version lookups via `ringobom-core::updates` (Sparkle Appcast, Mac App Store Lookup API, `brew outdated`, and Homebrew Cask Catalog API), emit any lookup warnings to `stderr`, and render `LATEST` and `STATUS` (`up-to-date`, `outdated`, `ahead`, `unknown`) columns in table mode or structured `UpdateCheckResult` objects in `--json` mode. Without `--check-updates`, `ringobom list` MUST remain completely offline.
- `ringobom diff <OLD_SNAPSHOT> <NEW_SNAPSHOT>`: Display deterministic diffs between two snapshots (components, projects, MCP additions/removals/changes, hooks, editor extensions, `.pkg` receipts, and findings) in human-readable text or `--json`.
- `ringobom audit [SNAPSHOT] [--min-severity <SEVERITY>] [--category <CATEGORY>] [--fail-on <SEVERITY>]`: Print a severity count header (`Audit summary`) and display only findings at or above the display threshold (`--min-severity` if provided, otherwise `--fail-on`, otherwise `medium`). When `--category` is given, scope both summary and findings to that category. `--fail-on` MUST accept only valid severities (`critical|high|medium|low|info`) and exit non-zero on unknown values.
- `ringobom export <SNAPSHOT> --format <cyclonedx|markdown|json>`: Convert and print a snapshot in the requested format.
- `ringobom completions <SHELL>`: Generate a shell completion script (`bash`, `zsh`, `fish`, `elvish`, `powershell`) to `stdout`.

#### Scenario: Opt-In Update Check for Manual Apps with Ahead and Outdated Statuses
- **GIVEN** a `snapshot.json` containing manual apps `lghub` (`2026.8.1050085`, `com.logi.ghub`) and `Boom 3D` (`3.0.0`, `com.globaldelight.Boom3D`)
- **WHEN** `ringobom list snapshot.json --source manual --check-updates` is executed with Homebrew Cask catalog versions `2026.8.1032159` and `3.0.1`
- **THEN** `lghub` is reported as `ahead` and `Boom 3D` is reported as `outdated` with their `LATEST` versions displayed

#### Scenario: Opt-In Update Check JSON Output with Warnings Isolated to Stderr
- **GIVEN** a `snapshot.json` and an unreachable remote endpoint during `--check-updates --json`
- **WHEN** `ringobom list snapshot.json --check-updates --json` is executed
- **THEN** `stdout` remains valid JSON containing `status = "unknown"` entries and lookup warnings are written only to `stderr`
