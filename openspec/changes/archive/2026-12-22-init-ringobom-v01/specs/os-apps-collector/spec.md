## ADDED Requirements

### Requirement: Homebrew Formula and Cask Collection
`os-apps-collector` SHALL collect installed Homebrew Formulae and Casks (name, version, and tap) via `brew info --json=v2 --installed`. When Homebrew is not installed, it SHALL record a warning and skip gracefully without failing the scan.

#### Scenario: Collecting on a Homebrew-Enabled Machine
- **GIVEN** `CommandRunner` returns valid `brew info --json=v2 --installed` JSON output
- **WHEN** the Homebrew collector runs
- **THEN** Formulae and Casks are collected as distinct `Component` entries

#### Scenario: Graceful Skip When Homebrew Is Missing
- **GIVEN** the `brew` command is not found
- **WHEN** the Homebrew collector runs
- **THEN** the overall scan succeeds and the skip reason is recorded in collection metadata

### Requirement: Static Parsing and Deduplication of macOS .app Bundles
`os-apps-collector` SHALL directly parse `Contents/Info.plist` for `.app` bundles under `/Applications` and `~/Applications` to extract app name, version (`CFBundleShortVersionString`), Bundle ID (`CFBundleIdentifier`), and Sparkle auto-updater presence (`SUFeedURL`). Apps overlapping with Homebrew Casks SHALL be merged with their install source (`brew_cask` / `mas` / `manual`) clearly marked.

#### Scenario: Distinguishing Manual .app Bundles from Homebrew Casks
- **GIVEN** `/Applications/Foo.app` (installed via Homebrew Cask) and `/Applications/Bar.app` (manually installed via `.dmg`, no Sparkle)
- **WHEN** the OS & apps collectors run
- **THEN** `Foo` is deduplicated into a single `source = brew_cask` entry, and `Bar` is recorded with `source = manual` and `has_auto_updater = false`

### Requirement: LaunchAgents Collection
`os-apps-collector` SHALL statically parse `.plist` files under `~/Library/LaunchAgents` and record their label, executable path, and enabled state (`Disabled` / `RunAtLoad`).

#### Scenario: Detecting User LaunchAgents
- **GIVEN** `~/Library/LaunchAgents/com.example.sync.plist` exists
- **WHEN** the LaunchAgents collector runs
- **THEN** `label = com.example.sync` and its `~`-normalized program path are collected
