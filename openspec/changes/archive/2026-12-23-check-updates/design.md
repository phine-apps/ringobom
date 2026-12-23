# Design: check-updates

## Architecture & Principles
- **Offline by Default**: Network access occurs only when the user explicitly passes `--check-updates` to `ringobom list`. All existing commands (`scan`, `list`, `diff`, `audit`, `export`) remain offline and read-only.
- **Zero New Dependencies & Mockable Transport**: Introduce `pub trait HttpClient: Send + Sync` in `crates/ringobom-core/src/updates.rs`, with a default `CurlHttpClient` backed by the existing `CommandRunner` (`curl -fsSL --compressed --max-time 20 --proto =http,https -- <url>`). This avoids TLS/HTTP crate bloat and lets all unit and integration tests run deterministically offline.
- **Strict URL Safety**: Only `http://` and `https://` URLs free of whitespace, control characters, and `<REDACTED>` placeholders are stored in `sparkle_feed_url` or passed to `curl`.

## Source Resolution Strategy
For each filtered `Component`:
1. **Apple System Apps (`com.apple.*`)**: Skip third-party catalog lookups (`Unknown`).
2. **Sparkle (`metadata["sparkle_feed_url"]`)**: Fetch Appcast XML and extract the highest release version across `<item>` entries (`sparkle:shortVersionString` attribute/element, falling back to `sparkle:version`).
3. **Mac App Store (`InstallSource::MacAppStore` with `bundle_id`)**: Query `https://itunes.apple.com/lookup?bundleId=<bundle_id>` (falling back to `&country=jp` if empty) and read `results[0].version`.
4. **Homebrew (`BrewFormula` / `BrewCask`)**: Run `brew outdated --json=v2` once per invocation. Listed items receive `current_version`; unlisted items when `brew` succeeded are marked `up_to_date`. If `brew` is unavailable, `BrewCask` falls back to the Homebrew Cask Catalog API.
5. **Manual macOS Apps (`ComponentKind::OsApp`, `InstallSource::Manual`)**: Lazily fetch `https://formulae.brew.sh/api/cask.json` once per invocation and match using three tiers:
   - Tier 1: Exact `.app` bundle filename match in `artifacts[].app` (including nested `{"target": "..."}`).
   - Tier 2: Exact `/Applications/<app>.app` match in `artifacts[].uninstall[].delete`, or exact `bundle_id` match in `uninstall[].quit`, `uninstall[].pkgutil`, or `uninstall[].launchctl` (handles installer-based casks such as `logitech-g-hub` and `logi-options+`).
   - Tier 3: Normalized exact match (lowercase alphanumeric only, length >= 3) against `token` or `name[]`.

## Version Comparison (`compare_versions`)
- Unversioned strings (`"latest"`, empty) yield `UpdateStatus::Unknown`.
- Strips optional leading `v`/`V` before digits; splits optional `,build` suffix.
- Compares numeric segments numerically (`2 < 10`), ignores trailing `.0` differences (`1.2 == 1.2.0`), handles Homebrew `_N` revisions (`14.1.0_1 < 14.1.0_2`), and ranks alphabetic prereleases (`1.2.3-beta.1`) below final releases (`1.2.3`).
- Produces `Outdated` (`current < latest`), `UpToDate` (`current == latest`), `Ahead` (`current > latest`), or `Unknown`.

## CLI Presentation (`ringobom list --check-updates`)
- Table columns expand to: `NAME  VERSION  LATEST  STATUS  SOURCE  PATH`.
- `--json` outputs `Vec<UpdateCheckResult>` (including `component`, `latest_version`, `status`, `source_checked`, `matched_id`, `note`).
- Any network or command warnings are printed to `stderr` so `stdout` remains valid JSON when piped.
