## MODIFIED Requirements

### Requirement: Static Parsing and Deduplication of macOS .app Bundles
`os-apps-collector` SHALL directly parse `Contents/Info.plist` for `.app` bundles under `/Applications` and `~/Applications` to extract app name, version (`CFBundleShortVersionString`), bundle ID (`CFBundleIdentifier`), and Sparkle auto-updater presence (`SUFeedURL`). When `SUFeedURL` is a valid `http://` or `https://` URL containing no detected inline credentials, `os-apps-collector` SHALL also store the sanitized URL in `metadata["sparkle_feed_url"]`. Apps already tracked by Homebrew Cask SHALL be deduplicated with their install source (`brew_cask`, `mas`, or `manual`) clearly marked.

#### Scenario: Capturing Sanitized Sparkle Feed URL Without Storing Credentials
- **GIVEN** an `.app` bundle with `SUFeedURL = "https://example.com/appcast.xml"` and another with `SUFeedURL = "https://user:pass@example.com/appcast.xml"`
- **WHEN** `MacOsAppCollector` parses both bundles
- **THEN** the first stores `metadata["sparkle_feed_url"] = "https://example.com/appcast.xml"` and the second omits `sparkle_feed_url` while still recording `updater = "sparkle"`
