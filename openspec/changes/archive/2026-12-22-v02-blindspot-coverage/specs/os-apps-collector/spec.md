## MODIFIED Requirements

### Requirement: LaunchAgents and LaunchDaemons Collection
`os-apps-collector` SHALL statically parse `.plist` files not only under `~/Library/LaunchAgents`, but also under system-wide `/Library/LaunchAgents` and `/Library/LaunchDaemons`, recording scope (`user_agent` / `global_agent` / `global_daemon`), label, executable path, and enabled state (`Disabled` / `RunAtLoad`). Entries prefixed with `com.apple.*` SHALL be excluded by default.

#### Scenario: Detecting System Daemons and Excluding Apple Entries
- **GIVEN** `/Library/LaunchDaemons/com.vendor.vpn.plist` and `/Library/LaunchDaemons/com.apple.system.plist` exist
- **WHEN** the Launchd collector runs with default settings
- **THEN** `com.vendor.vpn` is collected with `scope = global_daemon`, and `com.apple.system` is excluded

## ADDED Requirements

### Requirement: Static Detection of Unmanaged PATH Binaries
`os-apps-collector` SHALL statically inspect executables under configured binary directories (default: `~/.local/bin`, `~/bin`, `/usr/local/bin`) without running them, excluding Homebrew symlinks (Cellar/Caskroom) and known global CLIs (`uv` / `npm` / `cargo`), and recording unmanaged executables as `ComponentKind::StrayBinary` / `InstallSource::UnmanagedBinary`.

#### Scenario: Excluding Homebrew Symlinks and Detecting Stray Binaries
- **GIVEN** `~/.local/bin/my-custom-script` (regular executable) and `/usr/local/bin/rg` (symlink into `/opt/homebrew/Cellar/ripgrep/...`)
- **WHEN** `PathBinaryCollector` runs
- **THEN** only `my-custom-script` is collected as `StrayBinary`, while `rg` is excluded as Homebrew-managed

### Requirement: macOS .pkg Installer Receipt Collection
`os-apps-collector` SHALL collect third-party `.pkg` installation receipts (excluding `com.apple.*`) into `pkg_receipts` via `pkgutil --pkgs` and static parsing of `/var/db/receipts/*.plist`. When `pkgutil` is unavailable, it SHALL record a warning and skip gracefully.

#### Scenario: Collecting Non-Apple .pkg Receipts
- **GIVEN** `pkgutil --pkgs` outputs `com.apple.pkg.Core` and `us.zoom.pkg.videomeeting`
- **WHEN** `PkgReceiptCollector` runs
- **THEN** only `us.zoom.pkg.videomeeting` is recorded in `pkg_receipts`

### Requirement: Extensible Static Collection of Editor Extensions
`os-apps-collector` SHALL statically collect editor/IDE extensions into `editor_extensions` without launching editor binaries, using built-in declarative rules (`rules/editors.yaml`) merged with user overrides (`~/.config/ringobom/editors.yaml`) supporting `vscode_json`, `zed_index_json`, and `dir_entries` formats. `ringobom-core` SHALL also expose programmatic extension points (`EditorExtensionProvider` trait and extra `Collector` injection).

#### Scenario: Reading Extensions from VS Code extensions.json
- **GIVEN** `~/.vscode/extensions/extensions.json` lists `rust-lang.rust-analyzer` (`v0.3.2000`)
- **WHEN** `EditorExtensionCollector` runs
- **THEN** `editor = "vscode"`, `id = "rust-lang.rust-analyzer"`, and `version = Some("0.3.2000")` are collected

#### Scenario: Adding a Custom Editor via User editors.yaml
- **GIVEN** `~/.config/ringobom/editors.yaml` defines a custom editor (e.g., `my-ide`, `format: dir_entries`, `manifest_path: "~/my-ide/plugins"`)
- **WHEN** `EditorExtensionCollector` runs
- **THEN** plugins under `~/my-ide/plugins` are collected under `editor = "my-ide"` without recompiling
