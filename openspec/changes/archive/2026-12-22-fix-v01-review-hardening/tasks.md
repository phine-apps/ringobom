# Tasks: fix-v01-review-hardening

## 1. Redaction & Path Normalization
- [x] 1.1 `redact.rs`: Implement embedded home-path replacement in `normalize_home_path` (with boundary checks), strict env-var reference detection, case-insensitive `bearer ` matching, and `redact_arg_or_url` / `redact_args`

## 2. Collectors & CommandRunner
- [x] 2.1 `collectors/mod.rs`: Implement `CommandError` (`NotFound` / `TimedOut` / `Failed`) and execution with timeouts
- [x] 2.2 `collectors/brew.rs`: Implement `target`-priority extraction and `file_name()` handling in `extract_cask_app_names`
- [x] 2.3 `collectors/project.rs`: Implement strict version detection in `parse_uv_tool_list` and valid JSON parsing when `npm` exits with code 1
- [x] 2.4 `collectors/ai_agent.rs` & `rules/ai_clients.yaml`: Implement Codex TOML parsing, VS Code rules, global `hook_files`, and `args`/`url`/non-string `env` redaction

## 3. Audit, Scanners & Core Orchestration
- [x] 3.1 `scanners/mod.rs`: Implement `osv-scanner` fallback and `ScanOutcome` separation
- [x] 3.2 `audit.rs`: Implement `ai:missing_mcp_target` (static existence checks for commands and local script targets)
- [x] 3.3 `lib.rs`: Implement CVE loop continuation on per-project errors, home-path normalization for `warnings`, and config validation

## 4. Model, Diff & Exporters
- [x] 4.1 `model.rs` & `diff.rs`: Implement MCP config change and `hook_files` diffing, project add/remove output, collision-resistant keys, and `normalize()` tie-breaking plus deduplication
- [x] 4.2 `export/cyclonedx.rs`: Emit MCP servers in CycloneDX 1.6 top-level `services[]`
- [x] 4.3 `export/markdown.rs`: Render `hook_files`, `instruction_files`, and `warnings`, with Markdown table cell escaping

## 5. CLI & Tests
- [x] 5.1 `ringobom-cli/src/main.rs`: Implement strict `--fail-on` validation (`ValueEnum`) and print scan `warnings` to `stderr`
- [x] 5.2 Use unique temp directories across all unit/integration tests and add `crates/ringobom-cli/tests/cli_integration.rs`
- [x] 5.3 Verify `cargo fmt --all`, `cargo clippy --workspace --all-targets -- -D warnings`, and `cargo test --workspace`
