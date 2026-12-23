## Requirements

### Requirement: Homebrew Formula and Cask Collection
`os-apps-collector` SHALL collect installed Homebrew Formulae and Casks (name, version, tap) via `brew info --json=v2 --installed`. When Homebrew is not installed, it SHALL record a warning/skip status and continue without failing the scan.

#### Scenario: Collecting on a System with Homebrew
- **GIVEN** `CommandRunner` returns valid JSON output from `brew info --json=v2 --installed`
- **WHEN** the Homebrew collector runs
- **THEN** Formulae and Casks are collected as distinct `Component` entries

#### Scenario: Graceful Skip When Homebrew Is Missing
- **GIVEN** the `brew` binary is not present
- **WHEN** the Homebrew collector runs
- **THEN** the overall scan succeeds and the skip reason is recorded in scan coverage metadata

### Requirement: Static Parsing and Deduplication of macOS .app Bundles
`os-apps-collector` SHALL directly parse `Contents/Info.plist` for `.app` bundles under `/Applications` and `~/Applications` to extract app name, version (`CFBundleShortVersionString`), bundle ID (`CFBundleIdentifier`), and Sparkle auto-updater presence (`SUFeedURL`). When `SUFeedURL` is a valid `http://` or `https://` URL containing no detected inline credentials, `os-apps-collector` SHALL also store the sanitized URL in `metadata["sparkle_feed_url"]`. Apps already tracked by Homebrew Cask SHALL be deduplicated with their install source (`brew_cask`, `mas`, or `manual`) clearly marked.

#### Scenario: Distinguishing Manual .app Bundles from Homebrew Casks
- **GIVEN** `/Applications/Foo.app` (installed via Homebrew Cask) and `/Applications/Bar.app` (manually installed `.dmg`, no Sparkle)
- **WHEN** the OS/app collectors run
- **THEN** `Foo` is deduplicated into a single `source = brew_cask` entry and `Bar` is recorded as `source = manual` with `has_auto_updater = false`

#### Scenario: Capturing Sanitized Sparkle Feed URL Without Storing Credentials
- **GIVEN** an `.app` bundle with `SUFeedURL = "https://example.com/appcast.xml"` and another with `SUFeedURL = "https://user:pass@example.com/appcast.xml"`
- **WHEN** `MacOsAppCollector` parses both bundles
- **THEN** the first stores `metadata["sparkle_feed_url"] = "https://example.com/appcast.xml"` and the second omits `sparkle_feed_url` while still recording `updater = "sparkle"`

### Requirement: LaunchAgents and LaunchDaemons Collection
`os-apps-collector` SHALL statically parse `.plist` files under `~/Library/LaunchAgents`, `/Library/LaunchAgents`, and `/Library/LaunchDaemons`, recording scope (`user_agent`, `global_agent`, `global_daemon`), label, executable path, and enabled state (`Disabled` / `RunAtLoad`). Entries prefixed with `com.apple.*` SHALL be excluded by default.

#### Scenario: Detecting a User LaunchAgent
- **GIVEN** `~/Library/LaunchAgents/com.example.sync.plist` exists
- **WHEN** the Launchd collector runs
- **THEN** `label = com.example.sync` and its `~`-normalized program path are collected

#### Scenario: Detecting System LaunchDaemons While Excluding Apple Defaults
- **GIVEN** `/Library/LaunchDaemons/com.vendor.vpn.plist` and `/Library/LaunchDaemons/com.apple.system.plist` exist
- **WHEN** the Launchd collector runs with default settings
- **THEN** `com.vendor.vpn` is collected with `scope = global_daemon` and `com.apple.system` is excluded

### Requirement: Static Detection of Unmanaged PATH Binaries
`os-apps-collector` SHALL statically inspect executables in configured binary directories (default: `~/.local/bin`, `~/bin`, `/usr/local/bin`) without executing them, excluding symlinks into Homebrew (`Cellar`/`Caskroom`) and known global CLI managers (`uv`, `npm`, `cargo`), and recording remaining unmanaged binaries as `ComponentKind::StrayBinary` / `InstallSource::UnmanagedBinary`.

#### Scenario: Excluding Homebrew Symlinks and Detecting Stray Binaries
- **GIVEN** `~/.local/bin/my-custom-script` (regular executable) and `/usr/local/bin/rg` (symlink into `/opt/homebrew/Cellar/ripgrep/...`)
- **WHEN** `PathBinaryCollector` runs
- **THEN** only `my-custom-script` is collected as `StrayBinary` and `rg` is excluded as Homebrew-managed

### Requirement: macOS .pkg Installer Receipt Collection
`os-apps-collector` SHALL collect non-Apple `.pkg` installation receipts into `pkg_receipts` using `pkgutil --pkgs` and static parsing of `/var/db/receipts/*.plist`. When `pkgutil` is unavailable, it SHALL record a warning and skip cleanly.

#### Scenario: Collecting Non-Apple .pkg Receipts
- **GIVEN** `pkgutil --pkgs` returns `com.apple.pkg.Core` and `us.zoom.pkg.videomeeting`
- **WHEN** `PkgReceiptCollector` runs
- **THEN** only `us.zoom.pkg.videomeeting` is recorded in `pkg_receipts`

### Requirement: Extensible Static Collection of Editor Extensions
`os-apps-collector` SHALL statically collect editor/IDE extensions into `editor_extensions` without spawning editor binaries, driven by built-in declarative rules (`rules/editors.yaml`) merged with optional user overrides (`~/.config/ringobom/editors.yaml`) across `vscode_json`, `zed_index_json`, and `dir_entries` formats. `ringobom-core` SHALL also expose programmatic extension points (`EditorExtensionProvider` trait and extra `Collector` injection via `ScanOptions`).

#### Scenario: Collecting Extensions from VS Code extensions.json
- **GIVEN** `~/.vscode/extensions/extensions.json` lists `rust-lang.rust-analyzer` (v0.3.2000)
- **WHEN** `EditorExtensionCollector` runs
- **THEN** `editor = "vscode"`, `id = "rust-lang.rust-analyzer"`, and `version = Some("0.3.2000")` are collected

#### Scenario: Adding a Custom Editor via User editors.yaml
- **GIVEN** `~/.config/ringobom/editors.yaml` defines a custom editor (`my-ide`, `format: dir_entries`, `manifest_path: "~/my-ide/plugins"`)
- **WHEN** `EditorExtensionCollector` runs
- **THEN** plugins under `~/my-ide/plugins` are collected as `editor = "my-ide"` without recompiling
