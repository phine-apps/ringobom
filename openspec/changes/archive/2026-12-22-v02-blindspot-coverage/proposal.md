# Proposal: v02-blindspot-coverage

## Why
While v0.1 covers Homebrew, `/Applications`, `~/Library/LaunchAgents`, developer projects, and AI agent configurations, several common workstation blind spots remain uninventoried:

1. **Unmanaged PATH binaries** installed via `curl | sh` or manual placement under `~/.local/bin`, `~/bin`, and `/usr/local/bin`
2. **`.pkg` installer receipts** for drivers, VPNs, and vendor CLIs that do not leave an `.app` bundle in `/Applications` (`pkgutil`)
3. System-wide **`/Library/LaunchAgents` and `/Library/LaunchDaemons`**
4. **Editor / IDE extensions** across VS Code, Cursor, Zed, and user-defined editors
5. **Scan coverage visibility** showing at a glance which sources were scanned, skipped, or produced warnings

## What Changes
- **System Launchd Expansion**: Extend `LaunchdCollector` to `/Library/LaunchAgents` and `/Library/LaunchDaemons`, excluding `com.apple.*` by default and recording scope (`user_agent` / `global_agent` / `global_daemon`).
- **Unmanaged PATH Binary Detection (`PathBinaryCollector`)**: Statically scan executable files under `~/.local/bin`, `~/bin`, and `/usr/local/bin`, excluding Homebrew symlinks and known `uv` / `cargo` / `npm` tools, and recording remaining items as `ComponentKind::StrayBinary`.
- **macOS `.pkg` Receipt Collection (`PkgReceiptCollector`)**: Collect non-Apple `.pkg` installation receipts into `pkg_receipts` via `pkgutil --pkgs` and static parsing of `/var/db/receipts/*.plist`.
- **Extensible Editor Extension Collection (`EditorExtensionCollector`)**: Avoid hardcoding editors by providing a two-layer architecture: declarative rules (built-in `rules/editors.yaml` + user overrides/additions in `~/.config/ringobom/editors.yaml`) and the `EditorExtensionProvider` trait. Statically parse VS Code-compatible manifests, Zed `index.json`, and generic plugin directories without spawning editor binaries.
- **Coverage Table, Diff & Audit Enhancements**: Add a `Scan Coverage` table and blind-spot sections to `INVENTORY.md`, track `pkg_receipts` and `editor_extensions` in `diff`, and add the `os:unmanaged_path_binary` audit rule.

## Non-Goals (Deferred to v0.3+)
- Local Web UI (`ringobom ui`) or Tauri desktop app (preserve clean `ringobom-core` boundaries for future integration)
- Browser extensions or Docker image collection
- Dynamically probing executables with `--version` (strictly preserve the read-only, non-execution guarantee)

## Impact
- Keep `schema_version` at `1`; mark all newly added fields with `#[serde(default, skip_serializing_if = "Vec::is_empty")]` to preserve backward compatibility with v0.1 snapshots (e.g., `ringobom diff`).
- Affected areas: `ringobom-core` (`model.rs`, `config.rs`, `collectors/`, `audit.rs`, `diff.rs`, `export/`, `lib.rs`) and test suites.
