# Design: ringobom v0.1 Architecture

## Context

`ringobom` is an open-source CLI that unifies three layers of an individual macOS developer workstation—OS & apps, developer projects, and AI agents (MCP servers, skills, hooks)—into a single inventory tool. While v0.1 ships as a standalone CLI, it is structured from day one so v0.2+ can add a local Web UI (`ringobom ui`) or a native desktop app (Tauri v2).

## Goals / Non-Goals

### Goals
- **Single binary, zero runtime dependencies**: Build with Rust for single-command installation (e.g., via Homebrew Tap or `cargo install`).
- **Strict Core / UI separation**: `ringobom-core` has zero dependency on stdout or CLI argument parsing and returns pure `serde::Serialize` / `Deserialize` models.
- **Git-diff friendly**: Emit both `snapshot.json` and `INVENTORY.md` in deterministic order so repeated scans produce no noisy diffs.
- **Privacy by design**: Discard secret values at parse time so they are never written to any output file.
- **Declarative extensibility**: Externalize AI client config paths into `rules/ai_clients.yaml` so new clients can be added via PR without code changes.

### Non-Goals (Out of Scope for v0.1)
- Installing, removing, or updating apps or packages (strictly read-only).
- Live probing of MCP servers (e.g., launching servers to call `tools/list`); static analysis only for safety.
- Windows / Linux desktop app collectors (though project/AI collectors and test fixtures are designed to run cross-platform).
- GUI or Web UI implementation (deferred to v0.2+).

## Architecture

```text
ringobom/
├── Cargo.toml                  # Workspace root
├── openspec/                   # OpenSpec 2.x specifications and change archives
├── crates/
│   ├── ringobom-core/          # Pure library crate (reusable by Web UI / Tauri)
│   │   ├── rules/
│   │   │   └── ai_clients.yaml # Embedded default rules (include_str! + user override)
│   │   └── src/
│   │       ├── lib.rs
│   │       ├── model.rs        # Snapshot, Component, Finding, DiffReport
│   │       ├── config.rs       # Config (~/.config/ringobom/config.toml)
│   │       ├── redact.rs       # Redactor (secret redaction & ~ normalization)
│   │       ├── collectors/
│   │       │   ├── mod.rs      # Collector trait
│   │       │   ├── brew.rs
│   │       │   ├── macos_app.rs
│   │       │   ├── launchd.rs
│   │       │   ├── project.rs
│   │       │   └── ai_agent.rs
│   │       ├── scanners/
│   │       │   └── mod.rs      # trivy / osv-scanner adapter
│   │       ├── diff.rs
│   │       ├── audit.rs
│   │       └── export/
│   │           ├── json.rs
│   │           ├── markdown.rs
│   │           └── cyclonedx.rs
│   └── ringobom-cli/           # Thin CLI wrapper (clap)
│       └── src/main.rs
└── tests/fixtures/             # Shared mock fixtures for Linux CI & macOS
```

## Key Technical Decisions

### 1. Use a Dedicated Normalized JSON Schema Instead of CycloneDX as the Source of Truth
- **Rationale**: Packing `LaunchAgents`, MCP launch commands/args/env keys, skill locations, and Brew-vs-`.app` deduplication metadata into CycloneDX 1.6 `properties` severely hurts readability and makes `git diff` hard to follow.
- **Decision**: Use a lightweight normalized JSON format (`snapshot.json`, `schema_version: 1`) as the source of truth, render deterministic `INVENTORY.md` for humans, and convert on demand via `ringobom export --format cyclonedx` when external SBOM interoperability is needed.

### 2. Optional External Integration for CVE Scanning
- **Rationale**: Maintaining a custom vulnerability database sync and matcher carries high maintenance cost, whereas `trivy` and `osv-scanner` natively support `uv.lock`, `package-lock.json`, and other lockfiles.
- **Decision**: When `ringobom scan --with-cve` (or config) is enabled, invoke `trivy` or `osv-scanner` and normalize `HIGH` / `CRITICAL` findings into `AuditFinding`. If neither scanner is installed, emit a single warning and complete the inventory scan normally.

### 3. Parse `/Applications/*.app` Directly via `Info.plist`
- **Rationale**: `mdls` and `system_profiler` depend on Spotlight indexing state and are slow. Reading `Contents/Info.plist` directly via the Rust `plist` crate is fast, offline, deterministic, extracts `CFBundleName`, `CFBundleShortVersionString`, `CFBundleIdentifier`, and `SUFeedURL` (Sparkle auto-updater presence), and makes fixture testing straightforward.

### 4. Parse-Time Secret Redaction Instead of Pre-Save Filtering
- When reading MCP `env` or headers (such as `Authorization`), pass values through `redact.rs` so **raw values are never stored in structs** (only key names and `has_inline_secret: true` flags). This structurally prevents secret leakage regardless of what exporters are added later.

### 5. Future UI Extension Path
- Keep clean library boundaries such as `ringobom_core::run_scan(&Config) -> Result<Snapshot>`.
- v0.2A (Local Web UI): Add `crates/ringobom-web` (`axum` + `rust-embed`) and serve `http://127.0.0.1:PORT` via `ringobom ui`.
- v0.2B (Native App): Add `apps/desktop` (Tauri v2) depending directly on `ringobom-core`.

## Risks & Trade-offs

- **Frequent changes to AI client config formats**: Isolate config paths and JSON keys in `rules/ai_clients.yaml` and allow user overrides/extensions via `~/.config/ringobom/ai_clients.yaml` to minimize maintenance friction.
- **Homebrew execution cost**: Running `brew info --json=v2 --installed` takes tens to hundreds of milliseconds, so abstract command execution behind a `CommandRunner` trait for fast fixture testing.
