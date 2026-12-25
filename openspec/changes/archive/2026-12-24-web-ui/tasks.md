# Tasks: web-ui

## 1. Core Library Extensions & Deduplication (`crates/ringobom-core`, `crates/ringobom-cli`)
- [x] 1.1 `crates/ringobom-core/src/model.rs`: Add canonical deterministic `entity_id` helper functions for all `Snapshot` item types (keeping `schema_version = 1` unchanged) with unit tests
- [x] 1.2 `crates/ringobom-core/src/audit.rs` & `crates/ringobom-cli/src/main.rs`: Extract `AuditFilter`, `AuditSummary`, `AuditQueryResult`, and `filter_findings` into `ringobom-core::audit` and migrate `ringobom audit` in `ringobom-cli` to call it, with unit tests
- [x] 1.3 `crates/ringobom-core/src/query.rs` & `updates.rs`: Add deterministic component sorting (`ComponentSortBy`, `SortOrder` reusing `compare_version_order`) and derive `Serialize` on `UpdateReport`, with unit tests
- [x] 1.4 `crates/ringobom-core/src/search.rs` & `lib.rs`: Implement bounded deterministic cross-layer `search_snapshot` across all `Snapshot` collections with unit tests
- [x] 1.5 `crates/ringobom-core/src/graph.rs` & `lib.rs`: Implement `WorkstationGraph`, `GraphNode`, `GraphEdge`, `GraphScope`, and deterministic `build_workstation_graph` (AI client -> MCP -> runtime aliases, longest-prefix project -> AI assets, launchd -> app, finding -> target) with unit tests

## 2. Local Web Server, Security & API (`crates/ringobom-web`)
- [x] 2.1 Add `crates/ringobom-web` to workspace `Cargo.toml` with minimal dependencies (`axum`, minimal `tokio` features `rt-multi-thread`/`net`/`signal`, `getrandom`, `tower` in dev-deps)
- [x] 2.2 Implement `AppState` (bounded 16-snapshot in-memory `SnapshotStore`, 16 MiB body cap, injectable `Arc<dyn CommandRunner>` & `Arc<dyn HttpClient>`, 32-byte CSPRNG session token, atomic RAII single-flight guards for scan/updates, `live_scan_enabled` flag) and uniform JSON `ApiError`
- [x] 2.3 Implement security middleware (strict single loopback `Host` validation with port check, `Origin`/`Sec-Fetch-Site` check with no permissive CORS, constant-time `X-Ringobom-Token` guard on `POST` routes, strict CSP / `nosniff` / `no-referrer` / `no-store` headers)
- [x] 2.4 Implement all HTTP API endpoints (`GET /api/health`, `GET /api/snapshots`, `GET /api/snapshot`, `POST /api/snapshots/upload`, `POST /api/scan` via `spawn_blocking`, `GET /api/components`, `POST /api/updates` via `spawn_blocking`, `GET /api/audit`, `POST /api/diff`, `GET /api/export`, `GET /api/search`, `GET /api/graph`) with stateless `?snapshot_id=` support

## 3. Embedded Zero-Build, Zero-CDN Frontend (`crates/ringobom-web/assets/`)
- [x] 3.1 Implement static `include_str!` asset allowlist router and base shell (`index.html` with `<meta name="ringobom-token">`, `styles.css`, `api.js`, `state.js`, `app.js`, navigation sidebar, snapshot switcher, `Cmd+K` / `/` global search modal, strict DOM `textContent` rendering)
- [x] 3.2 Implement core views with full CLI parity: Overview & Scan Coverage, Components Explorer + Detail Drawer + Opt-In Update Checker, OS & Blind Spots (LaunchAgents, `.pkg` Receipts, Editor Extensions), Projects, AI Agents (MCP, Skills, Hooks, Instructions), Audit Workbench (with jump-to-target), Diff Viewer, and Export panel
- [x] 3.3 Implement interactive Relationship Graph view (`views/graph.js`): zero-CDN SVG layout, subgraph scope filters (`all`, `ai`, `apps`, `projects`, `risks`), node search/focus, risk path highlighting, zoom/pan, side-drawer inspection, and clean empty-state handling

## 4. CLI Integration & Documentation (`crates/ringobom-cli`, `README.md`)
- [x] 4.1 `crates/ringobom-cli/src/main.rs`: Add `ringobom serve [SNAPSHOT] [--port <PORT>] [--open] [--no-live-scan]` delegating to `ringobom-web` on `127.0.0.1` with graceful `SIGINT`/`SIGTERM` shutdown
- [x] 4.2 Update shell completions tests and `README.md` with `ringobom serve` usage

## 5. Verification, Tests & OpenSpec Sync
- [x] 5.1 Add comprehensive in-memory `axum` router tests in `crates/ringobom-web` covering all 12 endpoints, security guards (bad/lookalike/duplicate `Host`, cross-origin `Origin`, missing/bad CSRF token, CSP/security headers, zero external CDN URLs in assets), upload size/schema validation, single-flight `409` concurrency, secret redaction preservation, offline default behavior, and `/api/graph` determinism
- [x] 5.2 Add CLI integration tests for `ringobom serve --help`, invalid args, and shell completions
- [x] 5.3 Run live runtime verification (`sibyl:masaoka-verify`) against a real `ringobom serve snapshot.json --port 0` process (checking HTML/assets, API flows, CSP headers, and clean shutdown)
- [x] 5.4 Run `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, and `cargo test --workspace`
- [x] 5.5 Sync delta specs into `openspec/specs/` and archive `openspec/changes/2026-12-24-web-ui/` upon implementation completion
