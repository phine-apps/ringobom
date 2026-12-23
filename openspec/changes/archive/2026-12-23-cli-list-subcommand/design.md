# Design: cli-list-subcommand

## Architecture & Boundary
- **Preserve Core / CLI Separation**: Put pure filtering logic (`ComponentFilter`, `filter_components`) in `crates/ringobom-core/src/query.rs` with zero `clap` or `stdout` dependencies so future UIs (Web UI / Tauri) can reuse the same query semantics. Keep `ValueEnum` wrappers and terminal table/JSON rendering in `crates/ringobom-cli/src/main.rs`.
- **Read-Only Live Scan Guarantee**: When `SNAPSHOT` is omitted, `ringobom list` invokes `Config::load_or_default()` and `run_scan(&config)` without writing `snapshot.json` or `INVENTORY.md`. Live-scan warnings go to `stderr` so `stdout` remains valid JSON under `--json`.

## Approaches & Trade-offs
1. **Dedicated `ringobom list [SNAPSHOT]` subcommand (Selected)**:
   - Mirrors `ringobom audit [SNAPSHOT]` conventions, cleanly separates read/query inspection from file-generating `scan` and risk-focused `audit`, and supports composable filters (`--kind`, `--source`, `-f/--filter`, `--json`).
2. **Add `--print` / `--list` flags to `ringobom scan` (Rejected)**:
   - Mixes file-generation side effects with ad-hoc terminal version lookups.
3. **Append versions only to `ringobom audit` findings (Rejected)**:
   - Only surfaces components that trigger audit findings, omitting Mac App Store apps, Brew casks, and formulae.

## Core Query Semantics (`crates/ringobom-core/src/query.rs`)
- `ComponentFilter { kind: Option<ComponentKind>, source: Option<InstallSource>, query: Option<String> }`
- `filter_components<'a>(components: &'a [Component], filter: &ComponentFilter) -> Vec<&'a Component>`:
  - Matches `kind` and `source` when specified.
  - Trims `query`; ignores whitespace-only queries; otherwise matches case-insensitively (`to_lowercase()`) against `name`, `bundle_id`, or `source_path`.
  - Preserves input slice order (already deterministically sorted by `Snapshot::normalize()`).

## CLI Surface & Rendering (`crates/ringobom-cli/src/main.rs`)
- `--kind`: `app` (alias `os-app`), `cask` (alias `brew-cask`), `formula` (alias `brew-formula`), `cli` (alias `global-cli`), `stray` (alias `stray-binary`).
- `--source`: `manual`, `mas` (alias `mac-app-store`), `brew-cask`, `brew-formula`, `uv-tool`, `npm-global`, `cargo`, `unmanaged-binary`, `unknown`.
- Table format: columns `NAME`, `VERSION`, `SOURCE`, `PATH` separated by two spaces; missing `version` or `source_path` renders as `-`; `\r`/`\n` in cell values are normalized to spaces; column widths use `chars().count()` to avoid UTF-8 byte-length drift; final column has no trailing whitespace.
- Empty match set: prints `No matching components.` in table mode or `[]` in `--json` mode, exiting with code `0`.
