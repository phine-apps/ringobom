# Proposal: check-updates

## Why
`ringobom list` shows locally installed versions of `.app` bundles, Homebrew packages, and tools, but users checking manually installed `.dmg` apps (such as `lghub.app` or `logioptionsplus.app`) still need to manually search the web to see whether newer releases exist.

## What Changes
- **Sparkle Feed Capture (`macos_app` collector)**: Record sanitized `SUFeedURL` values (`http://` / `https://` without inline secrets) in `Component.metadata["sparkle_feed_url"]` during `.app` bundle collection.
- **Opt-In Online Update Checker (`ringobom-core::updates`)**: Add a pure-library, injectable-transport update checker (`HttpClient` + `CommandRunner`, using `curl` by default with zero new crate dependencies) that queries latest versions in priority order:
  1. Sparkle Appcast XML (`sparkle_feed_url`)
  2. Mac App Store iTunes Lookup API (`bundle_id`)
  3. Homebrew (`brew outdated --json=v2`) for Homebrew-managed formulae and casks
  4. Homebrew Cask Catalog API (`https://formulae.brew.sh/api/cask.json`) for manual `.app` bundles using tiered matching (`app` artifacts, `uninstall` delete/quit/launchctl/pkgutil bundle IDs, and normalized name/token)
- **Version Comparison**: Semantically compare numeric/prerelease/build/revision version segments and classify each component as `up_to_date`, `outdated`, `ahead` (e.g., when a vendor's built-in updater outpaces Homebrew Cask), or `unknown`.
- **CLI Flag (`ringobom list --check-updates`)**: Add an explicit opt-in `--check-updates` flag to `ringobom list`, keeping default behavior strictly offline and read-only.

## Non-Goals
- Enabling network requests by default during `scan`, `list`, or `audit`.
- Scraping arbitrary vendor marketing websites or downloading/installing updates.
- Writing on-disk caches (preserve read-only execution).

## Impact
- Affected capabilities: `os-apps-collector`, `cli-and-export`.
- Affected crates: `ringobom-core` (`collectors/macos_app.rs`, `updates.rs`, `lib.rs`), `ringobom-cli` (`main.rs`, `tests/cli_integration.rs`).
- Zero new Cargo dependencies; `schema_version` remains `1`.
