# Proposal: web-ui

## Why
`ringobom` currently exposes its full workstation inventory, update checks, diffs, audits, and exports only through CLI tables and static Markdown/JSON files. Inspecting hundreds of apps, blind spots, projects, AI agent configs, relationships, and audit findings—or comparing snapshots interactively—is faster and clearer in a local browser UI.

## What Changes
- **Local Web Server Crate (`crates/ringobom-web`)**: Add an `axum`-based loopback-only (`127.0.0.1`) HTTP server calling `ringobom-core` directly and serving embedded, zero-CDN, zero-build static ES modules (single-binary distribution, offline and read-only by default).
- **CLI Entrypoint (`ringobom serve`)**: Launch the local Web UI from an optional single `snapshot.json` file or an in-memory offline live scan, with `--port <PORT>` (default `7878`, `0` for ephemeral), `--open`, and `--no-live-scan`.
- **Full CLI Feature Parity in Browser**:
  - **Overview & Live Scan**: KPI summary, Scan Coverage table, warnings, and on-demand read-only rescan (`with_cve` opt-in, single-flight guarded).
  - **Components & Update Checker**: Filterable/sortable explorer (`kind`, `source`, search, semantic version sort), detail drawer, and explicit opt-in online update check (`ringobom-core::updates`).
  - **All Inventory Layers**: Dedicated views for LaunchAgents/LaunchDaemons, `.pkg` receipts, Editor Extensions, Developer Projects, and AI Agents (MCP servers, skills, hooks, instructions) preserving parse-time secret redaction and `~/` normalization.
  - **Audit Workbench**: Severity/category/rule filtering via shared `ringobom-core::audit` helpers, remediation guidance, and jump-to-target links.
  - **Snapshot Diff**: Side-by-side comparison between loaded or uploaded snapshots (`ringobom-core::diff`).
  - **Export**: Preview and download CycloneDX 1.6 JSON, `INVENTORY.md`, and `snapshot.json`.
- **Web-Native Enhancements**:
  - **Cross-Layer Global Search (`ringobom-core::search`)**: Deterministic search across all snapshot layers with canonical entity IDs.
  - **Interactive Relationship Graph (`ringobom-core::graph`)**: Deterministic Tier 1 relationship graph connecting AI clients, MCP servers, local runtimes, projects, launch agents, and audit findings, delivered in the same release while degrading gracefully when empty.

## Non-Goals
- Hosting a multi-user service or binding to non-loopback interfaces.
- Mutating host packages/configs, writing hidden disk caches, or executing discovered binaries/MCP servers.
- Requiring external CDNs or a Node.js/npm build or runtime toolchain.
- Parsing live package dependency trees (`brew deps` / lockfile DAGs, deferred to a future Tier 2 change).

## Impact
- Affected capabilities: `web-ui` (new), `cli-and-export` (modified), `core-model` (modified).
- Affected crates: `crates/ringobom-core`, `crates/ringobom-web` (new), `crates/ringobom-cli`.
- `schema_version` remains `1`; existing CLI behavior and snapshot compatibility are preserved.
