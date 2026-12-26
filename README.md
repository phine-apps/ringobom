<p align="center">
  <img src="assets/icon.png" alt="ringobom icon" width="128" />
</p>

<h1 align="center">ringobom</h1>

<p align="center"><strong>Unified Workstation BOM &amp; Inventory CLI for macOS developers.</strong></p>

`ringobom` is an open-source, read-only, deterministic CLI that inventories three layers of a macOS developer workstation—plus common blind spots—into a single structured snapshot:

1. **OS, Apps & Blind-Spot Layer**:
   - Homebrew (`formula` / `cask`) and manually installed `.app` bundles under `/Applications` (direct `Info.plist` parsing with Homebrew Cask deduplication)
   - User and system `LaunchAgents` / `LaunchDaemons` (`com.apple.*` excluded by default)
   - Unmanaged `$PATH` binaries under `~/.local/bin`, `~/bin`, and `/usr/local/bin` (automatically excluding Homebrew and known toolchains)
   - Local container images from Docker (`docker images`) and Podman (`podman images`), with static audit checks for `:latest` and dangling images
   - macOS `.pkg` installer receipts (`pkgutil` + `/var/db/receipts/*.plist`, non-Apple packages only)
   - Editor / IDE extensions (VS Code, Cursor, Windsurf, Antigravity, Zed, and user-defined editors via YAML)
2. **Developer Projects Layer**:
   - Lockfiles across local repositories (`uv.lock`, `package-lock.json`, `Cargo.lock`, etc.) and global developer toolchains (`uv tool`, `npm -g`, `cargo`)
   - Optional CVE scanning via `trivy` (`trivy fs` for projects with automatic fallback to `osv-scanner`, plus `trivy image --image-src <docker|podman>` for local container images)
3. **AI Agent Layer**:
   - Static inspection of global (Claude Desktop, Claude Code, Codex TOML, Cursor, VS Code) and project-local (`.agents/`, etc.) MCP servers, skills, hooks, and instruction files
   - Static risk checks for unpinned versions (`npx -y`, `@latest`), missing local MCP targets (`ai:missing_mcp_target`), and inline secrets

## Safety Guarantees

- **Read-only & Offline by default**: Never modifies system state, never runs package managers with mutations, and never executes discovered MCP servers or unmanaged binaries.
- **Parse-time Secret Redaction**: Credentials in MCP `env`, `headers`, `args` (`-H`, `--header`, `--flag=value`), and `url` (userinfo, query, fragment) are dropped or replaced with `<REDACTED>` during parsing.
- **Home Path Normalization**: Home directory paths in outputs and warnings are normalized to `~/`.
- **Scan Coverage**: `INVENTORY.md` starts with a Scan Coverage table showing each collector's status and item count so gaps or skipped sources are immediately visible.

## Install

```bash
cargo install --path crates/ringobom-cli
```

Ensure `~/.cargo/bin` is on your `PATH`.

## Usage

```bash
# 1. Run a full workstation scan and write snapshot.json + INVENTORY.md
ringobom scan --output-dir ./inventory

# 2. Include CVE checks via Trivy (or OSV-Scanner fallback)
ringobom scan --output-dir ./inventory --with-cve

# 3. List installed apps/packages/container images and their versions (from snapshot or live scan)
ringobom list ./inventory/snapshot.json --source manual
ringobom list --kind app --filter logi --json
ringobom list --kind image --source docker

# 4. Opt-in online check for latest versions (Sparkle, Mac App Store, Homebrew, Cask API)
ringobom list ./inventory/snapshot.json --source manual --check-updates

# 5. Show deterministic diff between two snapshots (backward-compatible with v0.1)
ringobom diff ./inventory/old.json ./inventory/snapshot.json

# 6. Audit findings (exits with code 1 if any finding is HIGH or above)
ringobom audit ./inventory/snapshot.json --fail-on high

# 7. Show lower-severity findings or filter by category
ringobom audit ./inventory/snapshot.json --min-severity low
ringobom audit ./inventory/snapshot.json --category vulnerability

# 8. Export to CycloneDX 1.6 JSON (components[] + MCP services[])
ringobom export ./inventory/snapshot.json --format cyclonedx > sbom.cdx.json

# 9. Launch the local loopback-only Web UI (127.0.0.1, zero CDN, offline by default)
ringobom serve ./inventory/snapshot.json --port 7878 --open
# Or run an in-memory offline live scan and browse immediately (writes no files)
ringobom serve
```

### Shell Completions (bash / zsh)

**zsh** — append to `~/.zshrc`:

```zsh
source <(ringobom completions zsh)
```

Or save to a directory in `fpath` (before `compinit`):

```zsh
mkdir -p ~/.zfunc
ringobom completions zsh > ~/.zfunc/_ringobom
```

**bash** — append to `~/.bashrc` (or `~/.bash_profile` on macOS):

```bash
source <(ringobom completions bash)
```

## Configuration & Extensibility

`ringobom` works with zero configuration. To override search roots or defaults, create `~/.config/ringobom/config.toml`:

```toml
project_roots = ["~/apps", "~/src"]
exclude_apple_launchd = true
binary_dirs = ["~/.local/bin", "~/bin", "/usr/local/bin"]
with_cve = false
cve_min_severity = "HIGH"
```

### Adding Custom Editors / IDEs (`~/.config/ringobom/editors.yaml`)

Add custom editor/IDE extension checks without recompiling (merged on top of built-in rules by editor name). Supported formats are `vscode_json`, `zed_index_json`, and `dir_entries`:

```yaml
editors:
  - name: neovim-lazy
    format: dir_entries
    manifest_path: "~/.local/share/nvim/lazy"
```

For programmatic extensions in Rust, `ringobom-core` exposes the `EditorExtensionProvider` trait and `run_scan_with_options(&config, home_dir, &runner, ScanOptions { extra_collectors, extra_editor_providers })`.

## Architecture & Spec-Driven Development

- `crates/ringobom-core`: Pure library crate (reusable from the local Web UI or a future Tauri v2 app)
- `crates/ringobom-web`: Local loopback-only `axum` Web UI and JSON API with embedded zero-CDN assets
- `crates/ringobom-cli`: Thin CLI wrapper built with `clap`
- `openspec/`: Spec-driven development (SDD) specifications managed with OpenSpec 2.x

## License

MIT
