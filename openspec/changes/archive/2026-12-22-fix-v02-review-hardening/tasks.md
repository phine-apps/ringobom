# Tasks: fix-v02-review-hardening

- [x] 1. `redact.rs`: Add recursive `flag=url` masking, URL `#fragment` masking, `Header: Value` and `-H` / `--header` next-arg masking, and unit tests
- [x] 2. `collectors/pkg_receipt.rs`: Prefer `as_date()` conversion for `InstallDate` (with `as_signed_integer()` fallback) and add a real macOS `<date>` plist test
- [x] 3. `lib.rs` & `collectors/editor_ext.rs`: Implement single-pass injection via `ScanOptions` (`extra_collectors`, `extra_editor_providers`), multi-warning summaries, and `added_items` recording on `Err`
- [x] 4. `collectors/ai_agent.rs`: Record warnings (with normalized paths) when reading or parsing MCP configs fails, with tests
- [x] 5. `audit.rs`: Resolve project-local MCP `base_dir` via longest matching project path for `config_path` (falling back to parent directory) and add a same-name project collision test
- [x] 6. `collectors/path_bin.rs` & `cli_integration.rs`: Implement managed-path checks against `canonicalize(home_dir)`, symlink exclusion/recording tests, and explicit `binary_dirs = []` in `cli_integration.rs`
- [x] 7. Verify `cargo fmt --all`, `cargo clippy --workspace --all-targets -- -D warnings`, and `cargo test --workspace`
