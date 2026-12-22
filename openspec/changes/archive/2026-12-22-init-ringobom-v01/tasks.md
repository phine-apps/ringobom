# Tasks: init-ringobom-v01

## 1. Workspace & Core Model
- [x] 1.1 Set up the `Cargo.toml` workspace with `ringobom-core` and `ringobom-cli` crates
- [x] 1.2 Define `Snapshot`, `Component`, `ComponentKind`, `ProjectSummary`, `McpServer`, `AgentSkill`, `AuditFinding`, and `DiffReport` in `model.rs`, and implement `normalize()` for deterministic sorting
- [x] 1.3 Implement zero-config defaults and `~/.config/ringobom/config.toml` loading in `config.rs`
- [x] 1.4 Implement `~` home-path normalization, secret key/value detection, and parse-time redaction in `redact.rs` with unit tests

## 2. Collectors (Layer 1: OS & Apps)
- [x] 2.1 Define `CommandRunner` and `Collector` traits in `collectors/mod.rs`
- [x] 2.2 Implement `collectors/brew.rs` (`brew info --json=v2 --installed` parsing, Formula/Cask separation, graceful skip when missing)
- [x] 2.3 Implement `collectors/macos_app.rs` (`/Applications` and `~/Applications` `Info.plist` parsing, Sparkle detection, Brew Cask deduplication)
- [x] 2.4 Implement `collectors/launchd.rs` (`~/Library/LaunchAgents` plist parsing)
- [x] 2.5 Add fixture-based unit tests for Layer 1 collectors

## 3. Collectors (Layer 2: Dev Projects & CVE Integration)
- [x] 3.1 Implement `collectors/project.rs` (configured root traversal, exclude patterns, `uv.lock` / `package-lock.json` / `Cargo.lock` detection and metadata extraction)
- [x] 3.2 Implement global developer tool collection (`uv tool list` / `npm list -g` / `cargo install --list`)
- [x] 3.3 Implement optional `trivy` invocation and `HIGH` / `CRITICAL` vulnerability normalization into `AuditFinding` in `scanners/mod.rs`
- [x] 3.4 Add fixture tests for Layer 2 collectors and scanner parsers

## 4. Collectors (Layer 3: AI Agents, MCP & Skills)
- [x] 4.1 Create `rules/ai_clients.yaml` covering major clients (Claude Desktop/Code, Cursor, VS Code, Gemini CLI, Codex, and project-local `.agents/` / `.mcp.json`)
- [x] 4.2 Implement `collectors/ai_agent.rs` (static parsing of MCP servers, skills, hooks, and instruction files with zero process execution)
- [x] 4.3 Route all MCP config parsing through `redact.rs` and emit findings for plaintext secrets and unpinned `@latest` / `npx -y` servers
- [x] 4.4 Add fixture tests for Layer 3 collectors (including secret non-leakage assertions)

## 5. Diff, Audit & Exporters
- [x] 5.1 Implement the snapshot diff engine in `diff.rs` (additions, removals, version updates, MCP/hook changes)
- [x] 5.2 Implement risk rule aggregation in `audit.rs` (plaintext secrets, unpinned MCPs, manual-update apps)
- [x] 5.3 Implement deterministic `snapshot.json` in `export/mod.rs` and deterministic `INVENTORY.md` in `export/markdown.rs`
- [x] 5.4 Implement CycloneDX 1.6 JSON export in `export/cyclonedx.rs`

## 6. CLI & Verification
- [x] 6.1 Implement `scan`, `diff`, `audit`, and `export` subcommands in `ringobom-cli` using `clap`
- [x] 6.2 Add end-to-end integration tests verifying determinism, diffing, and zero secret leakage
- [x] 6.3 Verify `cargo fmt --check`, `cargo clippy -- -D warnings`, and `cargo test` all pass
- [x] 6.4 Set up `README.md` and GitHub Actions CI
