# Design: v02-blindspot-coverage

## Architecture & Compatibility
- **Preserve Core / CLI Separation**: Add all new collectors as `Collector` trait implementations under `ringobom-core/src/collectors/`, keeping changes in `ringobom-cli` minimal.
- **Backward Schema Compatibility**: Mark new `Snapshot` fields (`pkg_receipts`, `editor_extensions`, `coverage`) with `#[serde(default)]` so v0.1 `snapshot.json` files can be passed directly to `ringobom diff`.
- **Strict Read-Only & Non-Execution Guarantee**:
  - Never execute stray binaries (do not run `--version`; inspect only filename, resolved path, symlink target, and permissions statically).
  - Never invoke `code --list-extensions`; read `extensions.json` / `index.json` manifests directly.
  - Collect `.pkg` receipts via read-only `pkgutil --pkgs` combined with direct parsing of `/var/db/receipts/*.plist`.

## Collector Execution Order
Extend `run_scan_with_runner` to run collectors in the following order:
1. `BrewCollector` (Formula / Cask and managed app/binary metadata)
2. `MacOsAppCollector` (`/Applications`, `~/Applications`, with Brew Cask deduplication)
3. `LaunchdCollector` (`~/Library/LaunchAgents`, `/Library/LaunchAgents`, `/Library/LaunchDaemons`)
4. `ProjectCollector` (developer projects and `uv` / `npm` / `cargo` global CLIs)
5. `PathBinaryCollector` (runs after Brew and Project collectors to exclude known managed tools and surface unmanaged binaries)
6. `PkgReceiptCollector` (non-Apple `.pkg` installer receipts)
7. `EditorExtensionCollector` (VS Code / Cursor / Zed / custom editor extensions)
8. `AiAgentCollector` (MCP servers, skills, hooks, and instruction files)

## Data Model Additions (`model.rs`)
- `ComponentKind`: add `StrayBinary`.
- `InstallSource`: add `UnmanagedBinary`.
- `LaunchdScope`: `UserAgent` (default), `GlobalAgent`, `GlobalDaemon`. Add `#[serde(default)] pub scope: LaunchdScope` to `LaunchAgent`.
- `PkgReceipt`: `{ package_id: String, version: Option<String>, install_time: Option<i64> }`
- `EditorExtension`: `{ editor: String, id: String, version: Option<String>, path: String }`
- `CollectorCoverage`: `{ collector: String, status: String, item_count: usize, detail: Option<String> }` (records what each collector inspected, found, or skipped)

## Deduplication Strategy for `PathBinaryCollector`
- Inspect regular files and symlinks inside configured directories (default: `~/.local/bin`, `~/bin`, `/usr/local/bin`) with executable permission bits set (`mode & 0o111 != 0`).
- Treat an entry as managed and skip it when any of the following holds:
  1. Its canonicalized symlink target (`fs::canonicalize`) resides under `/opt/homebrew/`, `/usr/local/Cellar/`, or `/usr/local/Caskroom/`
  2. Its lowercase name matches a `BrewFormula` or `GlobalCli` (`uv` / `npm` / `cargo`) already registered in `snapshot.components`
  3. Its resolved target resides under a managed toolchain directory such as `~/.cargo/bin/`, `~/.local/share/uv/`, or `~/.nvm/`

## Extensible Editor Extension Architecture (`EditorExtensionCollector`)
To avoid hardcoding every editor/IDE, adopt the same **two-layer extension model** as `ai_clients.yaml`:

1. **Declarative Rule Extensions (No Recompilation Required)**:
   - Bundle `crates/ringobom-core/rules/editors.yaml` as the built-in default ruleset; when `~/.config/ringobom/editors.yaml` (`config.editors_override`) exists, **merge user entries on top of built-in rules** (adding new editors or overriding matching names).
   - Provide three generic `format` parsers so new editors/IDEs can be supported with a few YAML lines:
     - `vscode_json`: VS Code-compatible `extensions.json` array (VS Code, Cursor, Windsurf, Antigravity, VSCodium, etc.)
     - `zed_index_json`: Zed `index.json` (`extensions` object format)
     - `dir_entries`: Directory listing of plugin subdirectories/files (generic fallback for JetBrains, Neovim, etc.)
2. **Programmatic Extension Points (Traits & Collector Injection)**:
   - Expose `pub trait EditorExtensionProvider: Send + Sync` for custom formats (e.g., SQLite-backed plugin registries).
   - Expose `run_scan_with_options` (with `extra_collectors: Vec<Box<dyn Collector>>` and `extra_editor_providers`) so additional checks can be plugged in cleanly.

## Audit & Diff Extensions
- **Audit**:
  - `os:unmanaged_path_binary` (`Severity::Info`): report unmanaged `$PATH` binaries as an informational blind-spot checklist.
- **Diff**:
  - Add `added_pkg_receipts` / `removed_pkg_receipts` and `added_editor_extensions` / `removed_editor_extensions` to `DiffReport` and render them in `render_diff_text`.
- **Markdown (`INVENTORY.md`)**:
  - Place a `## Scan Coverage` table at the top showing each collector's status and item count.
  - Add `## Unmanaged PATH Binaries`, `## Editor Extensions`, and `## macOS Installer Receipts (.pkg)` sections.
