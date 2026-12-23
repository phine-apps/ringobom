# Tasks: check-updates

## 1. Sparkle Feed URL Capture (`macos_app`)
- [x] 1.1 `crates/ringobom-core/src/collectors/macos_app.rs`: Store sanitized `http://`/`https://` `SUFeedURL` in `metadata["sparkle_feed_url"]` when free of detected inline credentials, with unit tests

## 2. Core Update Checker (`ringobom-core::updates`)
- [x] 2.1 `crates/ringobom-core/src/updates.rs` & `lib.rs`: Implement `UpdateStatus`, `UpdateCheckResult`, `UpdateReport`, `HttpClient`, `CurlHttpClient`, and semantic `compare_versions`
- [x] 2.2 Implement latest-version resolvers for Sparkle Appcast XML, Mac App Store iTunes Lookup API, `brew outdated --json=v2`, and Homebrew Cask Catalog API (`cask.json`) with 3-tier matching (`app` artifacts, `uninstall` delete/quit/pkgutil/launchctl, normalized name/token)
- [x] 2.3 Add comprehensive unit tests covering version comparison, Sparkle XML parsing, MAS API parsing, `brew outdated`, 3-tier Cask matching (including `lghub`/`logioptionsplus` installer-style casks and `"latest"` unversioned casks), URL safety validation, and graceful network failure warnings

## 3. CLI `--check-updates` Integration (`ringobom-cli`)
- [x] 3.1 `crates/ringobom-cli/src/main.rs`: Add `--check-updates` to `Commands::List`, render `NAME / VERSION / LATEST / STATUS / SOURCE / PATH` table and JSON output, and print update warnings to `stderr`
- [x] 3.2 Add table formatting unit tests and CLI integration tests (help/completions/empty match with `--check-updates`)

## 4. OpenSpec Sync, Archive & Verification
- [x] 4.1 Sync `openspec/specs/os-apps-collector/spec.md`, `openspec/specs/cli-and-export/spec.md`, and `README.md`, then archive `openspec/changes/2026-12-23-check-updates/`
- [x] 4.2 Verify `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace`, and live CLI execution on `snapshot.json`
