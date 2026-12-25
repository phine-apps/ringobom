## Requirements

### Requirement: Local Loopback-Only Web Server and Security Hardening
`ringobom-web` SHALL serve the Web UI and JSON API strictly on the loopback interface (`127.0.0.1`) using embedded, zero-build, zero-CDN static assets. The server MUST:
- Require exactly one valid loopback `Host` header (`127.0.0.1`, `localhost`, or `[::1]`, matching the bound port when configured) and reject missing, duplicate, or non-loopback `Host` values (including prefix/suffix lookalikes such as `127.0.0.1.evil.com`) with HTTP `403 Forbidden`.
- Generate a 32-byte CSPRNG per-process session token injected into `index.html` via `<meta name="ringobom-token" content="...">` (with no inline `<script>`), and require a constant-time matching `X-Ringobom-Token` header on every `POST` endpoint (`403 Forbidden` otherwise).
- Reject any `/api/*` request with a non-loopback `Origin` header or non-same-origin `Sec-Fetch-Site` (allowing only `same-origin` or `none`, rejecting `same-site` and `cross-site`) with HTTP `403 Forbidden`, and emit no permissive CORS headers.
- Emit strict security headers on responses: `Content-Security-Policy` restricting `default-src`, `script-src`, `style-src`, `connect-src`, and `form-action` to `'self'` (plus `img-src 'self' data:`, `object-src 'none'`, `base-uri 'none'`, `frame-ancestors 'none'`), `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, and `Cache-Control: no-store` on `/` and `/api/*`.
- Render all untrusted snapshot text in the browser via DOM text nodes (`textContent`), never raw `innerHTML` string interpolation.

#### Scenario: Rejecting DNS Rebinding via Non-Loopback or Lookalike Host Header
- **GIVEN** `ringobom-web` is listening on `127.0.0.1:7878`
- **WHEN** an HTTP request arrives with `Host: evil.example.com` or `Host: 127.0.0.1.evil.com:7878`
- **THEN** the server rejects the request with HTTP `403 Forbidden`

#### Scenario: Protecting Compute, Upload, and Network POST Endpoints with Session Token and Origin Check
- **GIVEN** a running `ringobom-web` router
- **WHEN** a `POST /api/updates`, `POST /api/scan`, `POST /api/diff`, or `POST /api/snapshots/upload` request is sent without a valid `X-Ringobom-Token` header or with `Origin: https://evil.example`
- **THEN** the server rejects the request with HTTP `403 Forbidden` and executes neither a scan, a store mutation, nor an external network request

#### Scenario: Offline-Only Static Asset Delivery with CSP Compliance
- **GIVEN** a running `ringobom-web` server with no internet access
- **WHEN** a client requests `GET /` and every referenced static asset under `/assets/*`
- **THEN** all HTML, CSS, and ES module assets return HTTP `200 OK` locally, contain zero external `http://` or `https://` asset/CDN URLs, inject the session token via `<meta name="ringobom-token">`, and include strict `Content-Security-Policy` headers

### Requirement: Bounded In-Memory Snapshot Store and Non-Blocking Concurrency
`ringobom-web` SHALL manage loaded snapshots in a bounded in-memory store (maximum 16 snapshots, 16 MiB upload body cap) without writing state files to disk. All read endpoints SHALL accept an optional `?snapshot_id=<id>` query parameter (defaulting to the latest/default snapshot). Blocking operations (`POST /api/scan` and `POST /api/updates`) MUST run inside `tokio::task::spawn_blocking` and enforce single-flight concurrency guards returning HTTP `409 Conflict` when an identical operation is already running.

#### Scenario: Validating and Normalizing Uploaded Snapshots Within Resource Caps
- **GIVEN** a running `ringobom-web` router
- **WHEN** an authenticated `POST /api/snapshots/upload` submits a valid unsorted `schema_version = 1` snapshot
- **THEN** the server normalizes the snapshot via `Snapshot::normalize()`, stores it in memory, and returns HTTP `201 Created` with its assigned `id` and metadata

#### Scenario: Rejecting Oversized or Unsupported-Schema Uploads
- **GIVEN** a running `ringobom-web` router
- **WHEN** an authenticated `POST /api/snapshots/upload` exceeds 16 MiB or specifies `schema_version = 99`
- **THEN** the server rejects the request with HTTP `413 Payload Too Large` (for oversized payloads) or HTTP `400 Bad Request` / `422 Unprocessable Entity` (for invalid schema) with a structured JSON error envelope

#### Scenario: Preventing Concurrent Overlapping Live Scans
- **GIVEN** a `POST /api/scan` request is currently executing in `spawn_blocking`
- **WHEN** a second authenticated `POST /api/scan` arrives while the first is in flight
- **THEN** `GET /api/health` remains responsive reporting `busy.scan = true`, and the second `POST /api/scan` fails fast with HTTP `409 Conflict`

### Requirement: Full CLI Feature Parity in the Web UI
`ringobom-web` SHALL expose HTTP API endpoints and corresponding zero-CDN browser views providing full feature parity with all `ringobom-cli` workflows:
- **Overview & Live Scan**: Display host info, layer counts, `Scan Coverage`, and `warnings` (`GET /api/snapshot`); support on-demand read-only live rescans (`POST /api/scan`) with `with_cve` disabled by default (disabled with `403` when `--no-live-scan` is active).
- **Components Explorer & Opt-In Update Check**: Support filtering by `kind`, `source`, and case-insensitive text query plus sorting (`GET /api/components`), inspecting full component metadata, and triggering opt-in online update checks (`POST /api/updates`) returning `UpdateReport` (`results` + `warnings`) with `up_to_date`, `outdated`, `ahead`, and `unknown` statuses without performing network calls on page load.
- **All Inventory Layers**: Display `launch_agents` (with `scope`, `run_at_load`, `disabled`), `pkg_receipts`, `editor_extensions`, `projects` (with `ecosystem`, `lockfiles`, `dependency_count`), and AI agent assets (`mcp_servers`, `agent_skills`, `hook_files`, `instruction_files`) while preserving parse-time secret redaction and `~/` path normalization.
- **Audit Workbench**: Support filtering findings by exact `severity`, threshold `min_severity`, `category`, and `rule_id` (`GET /api/audit`, showing all severities when both `severity` and `min_severity` are omitted) via `ringobom-core::audit`, displaying severity counts, remediation guidance, and jump-to-target navigation. Clicking a severity count chip in Overview or Audit SHALL apply exact-severity filtering matching the displayed chip count (toggling off when clicked again in Audit).
- **Snapshot Diff**: Compute and display deterministic `DiffReport` comparisons (`POST /api/diff` with `{ base_id, target_id }`) between any two snapshots stored in session memory.
- **Export**: Serve on-demand previews and downloads (`GET /api/export?format=cyclonedx|markdown|json&download=bool`) matching `ringobom-core::export` output exactly.

#### Scenario: Filtering Components and Running Opt-In Update Checks via API
- **GIVEN** a loaded snapshot containing manual and Homebrew components and a mocked `HttpClient`
- **WHEN** `GET /api/components?source=manual&sort=version&order=desc` is called followed by an authenticated `POST /api/updates` with `{ "source": "manual" }`
- **THEN** `GET /api/components` returns only manual components sorted semantically without invoking `HttpClient`, and `POST /api/updates` returns deterministic `UpdateReport` entries with `latest_version`, `status`, and `warnings`

#### Scenario: Exporting CycloneDX 1.6 JSON from the Web API
- **GIVEN** a loaded snapshot containing at least one component and one MCP server
- **WHEN** `GET /api/export?format=cyclonedx&download=true` is requested
- **THEN** the response returns HTTP `200 OK` with `application/json`, `Content-Disposition: attachment`, and body identical to `ringobom_core::export::cyclonedx::to_cyclonedx_json`

#### Scenario: Computing a Snapshot Diff Between Two Stored Snapshots
- **GIVEN** two snapshots loaded in session memory (`snap-1` and `snap-2`) where one app was added and one package version changed
- **WHEN** an authenticated `POST /api/diff` is submitted with `{ "base_id": "snap-1", "target_id": "snap-2" }`
- **THEN** the response returns HTTP `200 OK` with a `DiffReport` listing the added component and updated version pair

#### Scenario: Preserving Secret Redaction Across All API Responses
- **GIVEN** a snapshot scanned from an MCP config containing an inline API key
- **WHEN** `GET /api/snapshot`, `GET /api/search`, `GET /api/graph`, or `GET /api/export` is called
- **THEN** the raw secret value never appears in any response body and only key names / `<REDACTED>` markers are returned

### Requirement: Cross-Layer Global Search and Interactive Navigation
`ringobom-web` SHALL provide a cross-layer search endpoint (`GET /api/search?q=<query>&layers=<csv>`) and browser search modal (`Cmd+K` / `/`) that matches across all snapshot layers, returning canonical `entity_id` values so users can jump directly to matching items and inspect linked audit findings.

#### Scenario: Finding Related Items Across Multiple Layers
- **GIVEN** a snapshot containing a component, a launch agent, and an audit finding referencing `logi`
- **WHEN** `GET /api/search?q=logi` is requested
- **THEN** the response returns deterministically ordered matches grouped by layer containing all three entries with their canonical `entity_id` values

### Requirement: Interactive Relationship Graph
`ringobom-web` SHALL provide an interactive relationship graph endpoint (`GET /api/graph?scope=all|ai|apps|projects|risks`) and zero-CDN SVG browser view visualizing relationships derived offline from the active snapshot (AI clients to MCP servers, MCP servers to invoked local runtimes, projects to owned AI assets, launch agents to apps, and audit findings to flagged targets). The graph view MUST degrade cleanly when a snapshot has zero inferred relationships without impairing any other view.

#### Scenario: Serving a Deterministic Relationship Graph Offline
- **GIVEN** a snapshot containing a Claude MCP server invoking `npx`, a `node` component, a project owning a local skill, and an audit finding targeting that MCP server
- **WHEN** `GET /api/graph?scope=all` is requested
- **THEN** the server returns HTTP `200 OK` with deterministically sorted `nodes` and `edges` connecting client -> MCP server -> runtime/finding and project -> skill, with zero external network calls

#### Scenario: Graceful Operation When Snapshot Has Zero Inferred Relationships
- **GIVEN** a minimal snapshot with zero inferred relationships
- **WHEN** `GET /api/graph` is requested
- **THEN** the server returns HTTP `200 OK` with empty `edges` and the rest of the Web UI continues operating normally
