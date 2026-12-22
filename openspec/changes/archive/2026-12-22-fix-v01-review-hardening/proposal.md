# Change: v0.1 Code Review Hardening and Spec Alignment

## Why

The v0.1 code review identified improvements needed in secret protection (MCP `args`/`url`, embedded home paths, environment variable reference detection), implementation gaps against the v0.1 specs (Codex TOML, VS Code, global hooks, missing MCP target checks, `osv-scanner` fallback, MCP/hook diffs), CycloneDX 1.6 schema compliance, and real-world edge cases (`uv tool list` with zero tools, `npm` exit code 1, command timeouts, and strict `--fail-on` validation).

Addressing these issues together ensures v0.1 quality and spec compliance are solid before starting v0.2 development.

## What Changes

- **Stronger Secret Protection & Path Normalization**: Implement MCP `args`/`url` credential masking, embedded home-path normalization, strict environment variable reference exemptions, and case-insensitive `bearer ` detection in `redact.rs`.
- **Expanded AI Agent Collection**: Add Codex TOML parsing, VS Code global MCP definitions, global `hook_files` collection, and non-string `env`/`headers` handling.
- **Improved Audit & CVE Scanning**: Implement missing `stdio` MCP target checks (`ai:missing_mcp_target`), path normalization for `warnings`, `osv-scanner` fallback, and continued scanning on per-project errors.
- **More Accurate Diffing & Normalization**: Add MCP config change and `hook_files` diff detection/rendering, project addition/removal output, collision-resistant keys for components and findings, and tie-breaking plus deduplication in `normalize()`.
- **CycloneDX 1.6 Compliance**: Emit MCP servers in top-level `services[]`.
- **Collector Hardening, CLI Polish & Isolated Tests**: Fix `uv`/`npm`/Cask edge cases, add command timeouts and `NotFound` distinction, enforce strict `--fail-on` validation, render all sections with escaping in `INVENTORY.md`, use unique temp directories in tests, and add CLI integration tests.

## Impact

- Affected specs: `redaction-and-safety`, `cli-and-export` (clarifications and updates)
- Affected code: `crates/ringobom-core/**`, `crates/ringobom-cli/**`
