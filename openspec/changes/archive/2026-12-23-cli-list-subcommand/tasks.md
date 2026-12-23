# Tasks: cli-list-subcommand

## 1. Core Query Module (`ringobom-core`)
- [x] 1.1 `crates/ringobom-core/src/query.rs` & `lib.rs`: Add `ComponentFilter` and `filter_components` supporting `kind`, `source`, and case-insensitive substring search across `name`, `bundle_id`, and `source_path`
- [x] 1.2 Add unit tests in `query.rs` covering kind/source combinations, case-insensitive matching, whitespace-only queries, missing optional fields, and empty match sets

## 2. CLI `list` Subcommand (`ringobom-cli`)
- [x] 2.1 `crates/ringobom-cli/src/main.rs`: Add `ComponentKindArg`, `InstallSourceArg`, `Commands::List`, live-or-snapshot loading with `stderr` warnings, `render_components_table`, and `--json` output
- [x] 2.2 Add table formatting unit tests (Unicode char-count alignment, newline sanitization, `-` placeholders, no trailing whitespace) and CLI integration tests in `crates/ringobom-cli/tests/cli_integration.rs` (filters, JSON, empty matches, invalid args, live scan without writing files, shell completions)

## 3. Documentation & OpenSpec Sync
- [x] 3.1 Update `openspec/specs/cli-and-export/spec.md` and `README.md` with `ringobom list` specification and usage examples
- [x] 3.2 Archive the completed change under `openspec/changes/archive/2026-12-23-cli-list-subcommand/`

## 4. Verification
- [x] 4.1 Verify `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, and `cargo test --workspace`
- [x] 4.2 Run the built `ringobom list` binary against `snapshot.json` to empirically verify real output
