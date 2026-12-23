# Proposal: cli-list-subcommand

## Why
`ringobom` already collects version metadata for macOS `.app` bundles (from `Contents/Info.plist`), Homebrew formulae/casks, global CLI tools, and unmanaged PATH binaries into `snapshot.json` and `INVENTORY.md`. However, viewing or searching component versions from the terminal currently requires opening `INVENTORY.md` or writing ad-hoc `jq` queries against `snapshot.json`.

## What Changes
- **Core Component Query (`ringobom-core::query`)**: Add `ComponentFilter` and `filter_components` to filter components by `ComponentKind`, `InstallSource`, and case-insensitive substring match across `name`, `bundle_id`, and `source_path` while preserving deterministic snapshot ordering.
- **CLI `ringobom list` Subcommand (`ringobom-cli`)**: Add `ringobom list [SNAPSHOT] [--kind <KIND>] [--source <SOURCE>] [-f|--filter <TEXT>] [--json]`:
  - Reads an existing `snapshot.json` when `SNAPSHOT` is provided, or runs a read-only live scan without writing files when omitted (mirroring `ringobom audit [SNAPSHOT]`).
  - Renders matching components as an aligned `NAME / VERSION / SOURCE / PATH` table or pretty-printed JSON (`--json`).
  - Emits live-scan warnings to `stderr` so `stdout` stays clean for piping.

## Non-Goals
- Interactive TUI pickers or pagination.
- Modifying `ringobom scan` file-output behavior or `ringobom audit` finding messages.
- Adding new external crate dependencies.

## Impact
- Affected capabilities: `cli-and-export`.
- Affected crates: `ringobom-core` (`query.rs`, `lib.rs`), `ringobom-cli` (`main.rs`, `tests/cli_integration.rs`), and documentation (`openspec/specs/cli-and-export/spec.md`, `README.md`).
- Snapshot schema remains unchanged (`schema_version = 1`).
