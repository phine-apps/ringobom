# Tasks: v02-blindspot-coverage

## 1. Model & Config Extensions
- [x] 1.1 `model.rs`: Add `ComponentKind::StrayBinary`, `InstallSource::UnmanagedBinary`, `LaunchdScope`, `PkgReceipt`, `EditorExtension`, and `CollectorCoverage`, with `#[serde(default)]` for v0.1 backward compatibility and `Snapshot::normalize()` support
- [x] 1.2 `config.rs`: Add `/Library/LaunchAgents` and `/Library/LaunchDaemons` to `launch_agent_dirs`, plus `exclude_apple_launchd`, `binary_dirs`, and `editors_override` config fields

## 2. Blind-Spot Collectors
- [x] 2.1 `collectors/launchd.rs`: Implement `LaunchdScope` classification and `com.apple.*` filtering
- [x] 2.2 `collectors/path_bin.rs`: Implement static executable scanning under `~/.local/bin`, `~/bin`, and `/usr/local/bin` with Homebrew and known toolchain deduplication
- [x] 2.3 `collectors/pkg_receipt.rs`: Implement non-Apple `.pkg` receipt collection from `pkgutil --pkgs` and `/var/db/receipts/*.plist`
- [x] 2.4 `rules/editors.yaml` & `collectors/editor_ext.rs`: Implement declarative rules (built-in + user override merge, `vscode_json` / `zed_index_json` / `dir_entries`) and the `EditorExtensionProvider` trait extension point

## 3. Orchestration, Audit, Diff & Export
- [x] 3.1 `lib.rs`: Wire new collectors in dependency order, expose extra `Collector` injection, and record `snapshot.coverage`
- [x] 3.2 `audit.rs`: Add the `os:unmanaged_path_binary` audit rule for unmanaged `$PATH` binaries
- [x] 3.3 `diff.rs`: Add `pkg_receipts` and `editor_extensions` diff tracking and text rendering
- [x] 3.4 `export/markdown.rs` & `export/cyclonedx.rs`: Render `Scan Coverage`, unmanaged binaries, editor extensions, and `.pkg` receipts in `INVENTORY.md`, and support `StrayBinary` in CycloneDX export

## 4. Verification
- [x] 4.1 Add unit tests for each collector, v0.1 JSON backward-compatibility tests, and E2E integration tests
- [x] 4.2 Verify `cargo fmt --all`, `cargo clippy --workspace --all-targets -- -D warnings`, and `cargo test --workspace`
