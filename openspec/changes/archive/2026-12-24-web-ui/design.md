# Design: web-ui

## Architecture & Crate Boundaries
To preserve the strict separation defined in `openspec/config.yaml`, the Cargo workspace expands from two crates to three while keeping CI pure Rust:

- `crates/ringobom-core` (pure library, zero HTTP/CLI/stdout coupling):
  - Reuses existing `run_scan_with_runner`, `query`, `updates`, `diff`, `audit`, and `export` modules directly.
  - Adds canonical deterministic entity ID helpers (without changing `Snapshot` JSON `schema_version = 1`) so Search, Audit jump-to-target, and Graph reference a single stable ID space.
  - Extracts `AuditFilter`, `AuditSummary`, and `filter_findings` into `audit.rs` and migrates `ringobom-cli` to call them (removing duplicated CLI filtering logic).
  - Extends `query.rs` with `ComponentSortBy` (`default`, `name`, `kind`, `source`, `version`) and `SortOrder` (`asc`, `desc`), reusing `updates::compare_version_order` for semantic version sorting.
  - Derives `Serialize` on `updates::UpdateReport`.
  - Adds `search.rs` (`search_snapshot`) for deterministic, bounded cross-layer search across all `Snapshot` collections.
  - Adds `graph.rs` (`WorkstationGraph`, `GraphNode`, `GraphEdge`, `GraphScope`, `build_workstation_graph`) to derive deterministic Tier 1 relationship graphs offline from a `Snapshot`.
- `crates/ringobom-web` (new library crate):
  - Built on `axum` + minimal `tokio` (`rt-multi-thread`, `net`, `signal`—no `full` feature) + `getrandom` (OS CSPRNG for session token), exposing `build_router(state: AppState) -> axum::Router` so all routes and security middleware can be tested in-memory via `tower::ServiceExt::oneshot` without binding sockets.
  - Embeds zero-build Vanilla ES modules and CSS from `crates/ringobom-web/assets/` via a static `include_str!` match table (strict allowlist, zero path-traversal risk, zero external CDN requests, zero Node/npm toolchain).
  - Depends on `ringobom-core` only; never invokes `ringobom-cli`.
- `crates/ringobom-cli` (thin `clap` wrapper):
  - Adds `ringobom serve [SNAPSHOT] [--port <PORT>] [--open] [--no-live-scan]`.
  - Binds strictly to `127.0.0.1:<PORT>` (default `7878`; `0` requests an OS-assigned ephemeral port). If an explicitly or implicitly chosen port is unavailable, exits with a clear error rather than silently changing ports.
  - Prints the listening `http://127.0.0.1:<actual_port>/` URL to `stdout` (never printing the session token), optionally opens it in the system browser (`open` on macOS, `xdg-open` on Linux, warning-only on failure), and shuts down gracefully on `SIGINT` / `SIGTERM`.

## Core Data Structures & Canonical Entity IDs
Without modifying serialized `Snapshot` fields, `ringobom-core` defines deterministic entity IDs derived from normalized fields:

- Component: `component:<kind>:<source>:<name>:<source_path_or_empty>`
- LaunchAgent: `launchd:<scope>:<label>:<plist_path>`
- PkgReceipt: `pkg:<package_id>`
- EditorExtension: `ext:<editor>:<id>:<path>`
- Project: `project:<path>`
- McpServer: `mcp:<scope>:<client>:<name>:<config_path>`
- AgentSkill: `skill:<scope>:<name>:<path>`
- HookFile: `hook:<scope>:<path>`
- InstructionFile: `instr:<scope>:<path>`
- AuditFinding: `finding:<index>` (over the normalized `snapshot.findings` order)

## Concurrency, Runtime Isolation & In-Memory Store
1. **Blocking Isolation**: `ringobom-core::run_scan_with_runner` and `ringobom-core::updates::check_updates_with_clients` execute blocking filesystem/process I/O (up to 20–25s per subprocess). Both `POST /api/scan` and `POST /api/updates` MUST execute inside `tokio::task::spawn_blocking` so `GET /api/health` and static/read endpoints stay responsive.
2. **Single-Flight Concurrency Guards**: `AppState` holds independent atomic in-flight flags (`scan_in_progress`, `updates_in_progress`) using RAII drop guards. Concurrent `POST /api/scan` or `POST /api/updates` calls fail fast with `409 Conflict` (`code: "conflict"`).
3. **Bounded In-Memory `SnapshotStore`**:
   - Stores loaded snapshots in `RwLock<SnapshotStore>` with immutable IDs (`snap-1`, `snap-2`, ...), metadata (`id`, `label`, `origin: file|live_scan|upload`, `generated_at`, layer counts), and a `default_snapshot_id`.
   - Enforces a maximum upload body size of **16 MiB** (`DefaultBodyLimit::max(16 * 1024 * 1024)`) and a maximum in-memory capacity of **16 snapshots** (evicting the oldest non-default snapshot or rejecting with `409` if pinned—specifically: FIFO eviction of the oldest snapshot that is not the current `default_snapshot_id`).
   - Validates `schema_version == 1` and runs `Snapshot::normalize()` on every uploaded snapshot before storing.
   - All read endpoints accept an optional `?snapshot_id=<id>` query parameter (defaulting to `default_snapshot_id`) so multiple browser tabs can inspect different snapshots without racing on server-side mutable selection state.

## Local Security & Safety Model
1. **Loopback-Only Binding**: Binds strictly to `127.0.0.1:<port>`. Non-loopback binding is unsupported.
2. **Strict `Host` Validation (DNS Rebinding Protection)**:
   - Middleware requires exactly one `Host` header (missing or duplicate `Host` headers are rejected with `403 Forbidden`).
   - Parses host and optional port; accepts only `127.0.0.1`, `localhost`, or `[::1]` (rejecting lookalikes such as `127.0.0.1.evil.com`, `localhost.evil.com`, or userinfo `evil@127.0.0.1`).
   - When `AppState` records a bound `listen_port`, requires the port (when specified) to match `listen_port`.
3. **CSRF, Origin & Fetch Metadata Protection**:
   - Startup generates a 32-byte CSPRNG token (`getrandom`, hex-encoded to 64 chars).
   - `GET /` injects the token into `<meta name="ringobom-token" content="...">` in `index.html`; `/assets/app.js` reads it from the meta tag (no inline `<script>`).
   - All `POST` endpoints require `X-Ringobom-Token` verified with constant-time byte comparison (`403 Forbidden` on missing/mismatch).
   - All `/api/*` endpoints reject requests carrying a non-loopback `Origin` header or `Sec-Fetch-Site: cross-site` with `403 Forbidden`, and emit **no** permissive CORS headers.
4. **Strict Security Headers & No Caching**:
   - `Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'`
   - `X-Content-Type-Options: nosniff`
   - `Referrer-Policy: no-referrer`
   - `Cache-Control: no-store` on `/` and `/api/*` so session tokens and workstation snapshots are not persisted in browser disk cache.
5. **Read-Only & Offline by Default**:
   - Viewing snapshots, filtering, searching, diffing, auditing, exporting, and building the graph execute zero external commands and zero network requests.
   - `POST /api/scan` runs read-only in-memory collection (writes no files) and defaults `with_cve = false`. When started with `--no-live-scan`, `POST /api/scan` returns `403 Forbidden`.
   - `POST /api/updates` executes only on explicit user action.
6. **Frontend DOM XSS Defense**:
   - All untrusted strings from snapshots (app names, paths, MCP args, lockfile names, CVE messages, warnings) MUST be rendered via `textContent` / DOM element builders; raw `innerHTML` interpolation of snapshot data is prohibited.

## HTTP API Surface
All error responses use a uniform JSON envelope:
```json
{ "error": { "code": "invalid_query|not_found|no_snapshot|conflict|forbidden|payload_too_large|invalid_snapshot|internal_error", "message": "..." } }
```

| Method | Path | Parameters / Request Body | Response / Offline Policy |
| --- | --- | --- | --- |
| `GET` | `/api/health` | — | `{ version, schema_version, default_snapshot_id, snapshot_count, capabilities: { live_scan, graph }, busy: { scan, updates } }` (Offline) |
| `GET` | `/api/snapshots` | — | `{ default_snapshot_id, snapshots: SnapshotMeta[] }` (Offline) |
| `GET` | `/api/snapshot` | `?snapshot_id=` | `{ meta: SnapshotMeta, snapshot: Snapshot }` (Offline) |
| `POST` | `/api/snapshots/upload` | Raw `Snapshot` JSON or `{ label?, snapshot }` (max 16 MiB) | Validates `schema_version == 1`, normalizes, stores; returns `201 Created` with `SnapshotMeta` (Offline) |
| `POST` | `/api/scan` | `{ with_cve?: bool }` (default `false`) | `403` if `--no-live-scan`, `409` if scan running; runs via `spawn_blocking`, stores & sets default, returns `201 Created` with `{ meta, warnings }` (Offline unless `with_cve: true`) |
| `GET` | `/api/components` | `?snapshot_id=&kind=&source=&q=&sort=default\|name\|kind\|source\|version&order=asc\|desc` | Accepts serde `snake_case` and CLI enum aliases (`app`, `mas`, etc.); invalid enum returns `400`. Returns `{ total, items: Component[] }` (Offline) |
| `POST` | `/api/updates` | `{ snapshot_id?, kind?, source?, q? }` | `409` if update check running; filters components and runs `check_updates_with_clients` via `spawn_blocking`, returns `UpdateReport` (`{ results, warnings }`) (Online opt-in) |
| `GET` | `/api/audit` | `?snapshot_id=&min_severity=&category=&rule_id=` | `min_severity` optional (omitted = all severities); returns `{ summary, findings, hidden_count }` via `ringobom-core::audit` (Offline) |
| `POST` | `/api/diff` | `{ base_id, target_id }` | Computes `diff_snapshots` between two stored snapshots (Offline) |
| `GET` | `/api/export` | `?snapshot_id=&format=cyclonedx\|cdx\|markdown\|md\|json&download=bool` | Returns exact `ringobom-core::export` output with appropriate MIME type (`application/json` or `text/markdown; charset=utf-8`) and `Content-Disposition` (`attachment` when `download=true`, `inline` otherwise) (Offline) |
| `GET` | `/api/search` | `?snapshot_id=&q=&layers=` | Comma-separated `layers` filter (invalid layer -> `400`); bounded deterministic `SearchResponse` (max 50/layer, 200 total) (Offline) |
| `GET` | `/api/graph` | `?snapshot_id=&scope=all\|ai\|apps\|projects\|risks` | Deterministic `WorkstationGraph` (`nodes`, `edges`, `stats`) via `ringobom-core::graph` (Offline) |

## Frontend UX & Feature Map (Zero-Build Vanilla ES Modules)
Embedded under `crates/ringobom-web/assets/` (`index.html`, `styles.css`, `app.js`, `api.js`, `state.js`, `views/*.js`):
- **Persistent Navigation & Global Search (`Cmd+K` / `/`)**: Switch views or jump directly to any matched entity across all layers via canonical `entity_id`.
- **Snapshot Switcher**: Shows active snapshot metadata (`origin`, `generated_at`, counts), switches active `snapshot_id` per browser tab, uploads additional `snapshot.json` files, or triggers a live rescan (disabled when `capabilities.live_scan == false`).
- **9 Views**:
  1. **Overview**: Layer KPI cards, Audit severity bar, Scan Coverage table, and scan warnings.
  2. **Components**: Filter pills (`kind`, `source`), search box, sortable table (`name`, `kind`, `source`, `version`), slide-over detail drawer, and explicit "Check Updates" action displaying `LATEST` / `STATUS` (`up-to-date`, `outdated`, `ahead`, `unknown`) and lookup warnings (cached in client state per `snapshot_id`).
  3. **OS & Blind Spots**: Sub-tabs for LaunchAgents/Daemons (`scope`, `run_at_load`, `disabled`), `.pkg` Receipts, and Editor Extensions grouped by editor.
  4. **Projects**: Repository table/cards with ecosystem badges, lockfiles, and dependency counts.
  5. **AI Agents**: Sub-tabs for MCP Servers (transport, command/URL, redacted `env_keys`, inline-secret risk badges), Skills, Hooks, and Instruction Files, filterable by `global` vs `project`.
  6. **Audit**: Severity summary cards, filters (`min_severity`, `category`, `rule_id`), remediation guidance, and jump-to-target links resolved by canonical `entity_id`.
  7. **Diff**: Select Base vs Target stored snapshot and inspect additions, removals, version changes, MCP config diffs, and added/resolved findings.
  8. **Export**: Preview and download CycloneDX 1.6 JSON, `INVENTORY.md`, or `snapshot.json`.
  9. **Graph**: Interactive zero-CDN SVG relationship explorer with subgraph filter (`all`, `ai`, `apps`, `projects`, `risks`), node search/focus, risk path highlighting, zoom/pan, and side-drawer metadata inspection. Degrades cleanly when the graph has zero edges or empty data.

## Tier 1 Relationship Graph Matching Rules (`ringobom-core::graph`)
Derived purely from `Snapshot` with zero new collectors and deterministic sorting (`nodes` by `id`, `edges` by `(source, target, kind)`):

- **Node Kinds**: `ai_client`, `mcp_server`, `component`, `launch_agent`, `pkg_receipt`, `project`, `agent_skill`, `hook_file`, `instruction_file`, `audit_finding`.
- **Deterministic Edge Rules**:
  1. `ai_client -> mcp_server` (`configures`): Create node `ai_client:<server.client>` for each distinct `server.client` and connect to `mcp:<...>`.
  2. `mcp_server -> component` (`invokes`): Extract basename of `server.command` (stripping path components). Match against `Component.name` case-insensitively, plus explicit small runtime aliases (`npx`/`npm` -> `node`, `uvx` -> `uv`, `python3` -> `python` or `python@*`). Emit deterministic edges to matched runtime/CLI components.
  3. `project -> mcp_server | agent_skill | hook_file | instruction_file` (`owns`): Match by **longest `project.path` prefix** on `config_path`/`path` first (preventing collisions between identically named repositories under different directories), falling back to `item.project` name only when a single project has that name.
  4. `launch_agent -> component` (`launches`): Match when `launch_agent.program` starts with `<component.source_path>/` for `.app` bundles, or when `launch_agent.label` equals or starts with `<component.bundle_id>.` (case-insensitive).
  5. `audit_finding -> target` (`flags`):
     - `target` matching `mcp:<name> (<config_path>)` -> matching `McpServer` node.
     - `target` matching `<project_name>:<pkg> (<lockfile>)` -> matching `Project` node (by unique name or lockfile path).
     - Exact match against `Component.source_path` or `Component.name` -> matching `Component` node.
     - Unmatched targets remain valid orphan `audit_finding` nodes without error.
- **Scope Filtering (`GraphScope`)**:
  - `all`: All nodes and edges (excluding isolated unconnected nodes only if explicitly requested; by default include all nodes participating in edges plus all findings/projects/MCP servers).
  - `ai`: `ai_client`, `mcp_server`, connected `component` runtimes, connected `project`/`agent_skill`/`hook_file`/`instruction_file`, and connected `audit_finding`.
  - `apps`: `launch_agent`, `component`, `pkg_receipt` (if linked), and connected `audit_finding`.
  - `projects`: `project`, owned AI assets, and connected `audit_finding`.
  - `risks`: All `audit_finding` nodes plus their 1-hop and 2-hop neighbors.

## Trade-offs & Rejected Alternatives
- **Embedded Local `axum` Server vs. Separate Node.js/Next.js Dev Server**:
  - *Chosen*: `axum` in `crates/ringobom-web` with minimal `tokio` features and embedded static assets. Preserves single-binary `cargo install`, pure Rust CI, and offline-by-default guarantees.
  - *Rejected*: Node/npm runtime or build pipeline breaks zero-config CLI ergonomics and adds supply-chain/CI maintenance overhead.
- **Zero-Build Vanilla ES Modules (`include_str!`) vs. Pre-Built JS Bundle / `rust-embed`**:
  - *Chosen*: Vanilla ES modules embedded via an explicit `include_str!` allowlist match table. Zero build step, zero extra proc-macro crate, zero path-traversal surface, and clean diffs.
  - *Rejected*: Committing minified JS bundles obscures code review and requires Node to edit UI code.
- **Single-File `SNAPSHOT` Argument vs. Directory Bulk-Load**:
  - *Chosen*: Single optional `snapshot.json` file argument on `ringobom serve`; additional snapshots are loaded via UI upload. Keeps CLI behavior unambiguous and minimal.
  - *Rejected*: Implicit directory scanning introduces file-ordering ambiguity and unexpected large memory consumption.
- **Upload Validation (`schema_version` + `normalize()`) vs. Re-Redacting Arbitrary External Files**:
  - *Chosen*: Validate `schema_version == 1`, cap body at 16 MiB and store at 16 snapshots, and run `Snapshot::normalize()`. Assumes uploaded files originate from `ringobom`'s parse-time redaction pipeline while guaranteeing deterministic ordering and bounded memory.
  - *Rejected*: Heuristic post-hoc re-redaction across already-serialized fields risks mangling legitimate metadata while giving false assurance on arbitrary hand-edited JSON.
- **`POST /api/diff` Using Stored Snapshot IDs vs. Inline Raw JSON Pair**:
  - *Chosen*: Reference stored `{ base_id, target_id }` only (upload first via `POST /api/snapshots/upload`). Single validation boundary and reusable loaded snapshots.
  - *Rejected*: Accepting two raw snapshots directly in `/api/diff` duplicates size/schema validation.
- **In-Memory Snapshot Store vs. Persistent Disk/SQLite Cache**:
  - *Chosen*: Bounded in-memory session store, preserving the strict read-only invariant (never writes hidden state files to disk).
