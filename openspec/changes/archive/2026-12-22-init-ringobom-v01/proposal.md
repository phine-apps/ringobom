# Change: ringobom v0.1 (MVP) Core Architecture and Initial Implementation

## Why

A personal macOS developer workstation contains not only software managed by Homebrew or the Mac App Store, but also manually installed `.app` bundles, language-specific global tools, dependencies across multiple local repositories (`uv.lock`, etc.), and AI agent MCP servers, skills, and hooks.

Existing tools cover fragmented slices of this landscape, leaving no single CLI to inventory and diff an entire personal workstation:

- **Installory**: Great for visualizing macOS apps and AI configs, but GUI-only with no project lockfile discovery, CVE integration, or CLI automation.
- **Hornwork / Snyk Agent Scan**: Focused on AI agent auditing, outside the OS/Homebrew/`.app` layer.
- **Trivy / OSV-Scanner / Syft**: Strong at lockfile dependency analysis and CVE detection, with no concept of macOS apps or MCP/skills.

This change introduces `ringobom` v0.1, an open-source Rust CLI unifying all three layers with **read-only execution, automatic secret redaction, and deterministic outputs**.

## What Changes

- **Cargo Workspace Structure**: Split into a pure library crate (`crates/ringobom-core`) and a thin CLI wrapper (`crates/ringobom-cli`) to support future UIs (local Web UI / Tauri v2).
- **Unified Data Model & Output Formats**: Use normalized JSON (`snapshot.json`) as the source of truth, alongside deterministic Markdown (`INVENTORY.md`) and on-demand CycloneDX JSON export.
- **Three-Layer Collectors**:
  1. OS & Apps layer (Homebrew Formula/Cask, `/Applications/*.app` `Info.plist` parsing with deduplication, `~/Library/LaunchAgents`)
  2. Developer Projects layer (lockfile discovery under configured roots for `uv.lock` / `package-lock.json` / `Cargo.lock`, plus optional `trivy` / `osv-scanner` CVE integration)
  3. AI Agent layer (static parsing of global and project-local MCP servers, skills, hooks, and instruction files via declarative `rules/ai_clients.yaml`)
- **Safety & Privacy Guarantees**: Parse-time secret redaction, `~` home-path normalization, and strict non-execution of MCP servers.
- **CLI Subcommands**: Implement `scan`, `diff`, `audit`, and `export`.

## Capabilities

- `core-model`: Unified snapshot model, configuration loading, diff engine, and deterministic serialization
- `os-apps-collector`: Collection and deduplication of Homebrew, macOS `.app` bundles, and LaunchAgents
- `dev-projects-collector`: Project lockfile discovery and optional external CVE scanner integration
- `ai-agents-collector`: Static collection of MCP servers, skills, hooks, and instruction files via declarative rules
- `redaction-and-safety`: Automatic secret redaction, home-path normalization, and read-only / non-execution policy
- `cli-and-export`: CLI subcommands (`scan` / `diff` / `audit` / `export`) and Markdown / CycloneDX exporters

## Impact

- Affected specs: `core-model`, `os-apps-collector`, `dev-projects-collector`, `ai-agents-collector`, `redaction-and-safety`, `cli-and-export` (all newly added)
- Affected code: `Cargo.toml`, `crates/ringobom-core/**`, `crates/ringobom-cli/**`, `tests/fixtures/**`
