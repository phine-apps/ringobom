use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

use anyhow::{Result, bail};
use ringobom_core::collectors::macos_app::MacOsAppCollector;
use ringobom_core::collectors::{CommandError, CommandOutput, CommandRunner};
use ringobom_core::config::Config;
use ringobom_core::model::{Component, ComponentKind, InstallSource};
use ringobom_core::query::{ComponentFilter, filter_components};
use ringobom_core::run_component_scan_with_runner;
use ringobom_core::updates::{
    HttpClient, UpdateStatus, check_updates_with_clients, compare_versions, is_safe_http_url,
    parse_sparkle_appcast_latest,
};

fn unique_temp_dir(prefix: &str) -> PathBuf {
    static COUNTER: AtomicUsize = AtomicUsize::new(0);
    let id = COUNTER.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!("{prefix}_{}_{}", std::process::id(), id))
}

struct NoopHttp;

impl HttpClient for NoopHttp {
    fn get_text(&self, url: &str) -> Result<String> {
        bail!("unexpected HTTP request in offline test: {url}")
    }
}

struct ScriptedRunner {
    responses: HashMap<(String, String), CommandOutput>,
}

impl CommandRunner for ScriptedRunner {
    fn run(
        &self,
        program: &str,
        args: &[&str],
    ) -> std::result::Result<CommandOutput, CommandError> {
        let first_arg = args.first().copied().unwrap_or("").to_string();
        self.responses
            .get(&(program.to_string(), first_arg))
            .cloned()
            .ok_or(CommandError::NotFound)
    }
}

#[test]
fn redteam_ssrf_url_validation_blocks_alternate_ip_encodings_and_backslash_authority() {
    // curl accepts shorthand, decimal, hex, and octal IPv4 forms as loopback/metadata IPs,
    // as well as IPv4-compatible IPv6, IPv6 zone IDs, and backslash authority separators.
    let hostile_urls = [
        "http://127.1/admin",
        "http://2130706433/admin",
        "http://0x7f000001/admin",
        "http://0177.0.0.1/admin",
        "http://2852039166/latest/meta-data/",
        "http://[::127.0.0.1]/admin",
        "http://[fe80::1%25en0]/internal",
        "http://127.0.0.1\\foo",
    ];

    let bypassed: Vec<&str> = hostile_urls
        .into_iter()
        .filter(|u| is_safe_http_url(u))
        .collect();

    assert!(
        bypassed.is_empty(),
        "is_safe_http_url allowed hostile SSRF URLs: {bypassed:?}"
    );
}

#[test]
fn redteam_brew_tap_qualified_outdated_formula_must_not_report_up_to_date() {
    // Real `brew outdated --json=v2` emits tap-qualified names ("owner/tap/crit") for tap formulae,
    // while `brew info --json=v2 --installed` emits bare `name: "crit"` (and `tap: "owner/tap"`).
    let mut responses = HashMap::new();
    responses.insert(
        ("brew".to_string(), "outdated".to_string()),
        CommandOutput {
            status_code: 0,
            stdout: r#"{
              "formulae": [
                { "name": "owner/tap/crit", "installed_versions": ["0.25.1"], "current_version": "0.26.0" }
              ],
              "casks": []
            }"#
            .to_string(),
            stderr: String::new(),
        },
    );
    responses.insert(
        ("brew".to_string(), "info".to_string()),
        CommandOutput {
            status_code: 0,
            stdout: r#"{
              "formulae": [
                { "name": "crit", "tap": "owner/tap", "installed": [{ "version": "0.25.1" }] }
              ],
              "casks": []
            }"#
            .to_string(),
            stderr: String::new(),
        },
    );

    let mut metadata = BTreeMap::new();
    metadata.insert("tap".to_string(), "owner/tap".to_string());
    let comp = Component {
        name: "crit".into(),
        kind: ComponentKind::BrewFormula,
        source: InstallSource::BrewFormula,
        version: Some("0.25.1".into()),
        bundle_id: None,
        source_path: None,
        has_auto_updater: Some(true),
        metadata,
    };

    let runner = ScriptedRunner { responses };
    let report = check_updates_with_clients(&[&comp], &runner, &NoopHttp);
    assert_eq!(report.results.len(), 1);
    assert_eq!(report.results[0].status, UpdateStatus::Outdated);
    assert_eq!(report.results[0].latest_version.as_deref(), Some("0.26.0"));
}

#[test]
fn redteam_sparkle_appcast_picks_main_enclosure_over_earlier_delta_enclosure() {
    // Sparkle 2.x appcasts frequently place `<sparkle:deltas>` containing older versions
    // inside `<item>` before the full release `<enclosure>`.
    let xml = r#"<?xml version="1.0" encoding="utf-8"?>
<rss version="2.0" xmlns:sparkle="http://www.andymatuschak.org/xml-namespaces/sparkle">
  <channel>
    <item>
      <title>Version 2.0.0</title>
      <sparkle:deltas>
        <enclosure url="https://example.com/app-1.9-to-2.0.delta" sparkle:deltaFrom="1.9.0" sparkle:shortVersionString="1.9.0" />
      </sparkle:deltas>
      <enclosure url="https://example.com/app-2.0.0.dmg" sparkle:shortVersionString="2.0.0" sparkle:version="200" />
    </item>
  </channel>
</rss>"#;

    assert_eq!(
        parse_sparkle_appcast_latest(xml),
        Some("2.0.0".to_string()),
        "parser returned delta enclosure version instead of the release version"
    );
}

#[test]
fn redteam_empty_plist_display_name_and_short_version_must_fall_back() {
    let tmp = unique_temp_dir("ringobom_redteam_empty_plist");
    let _ = fs::remove_dir_all(&tmp);
    let contents = tmp.join("Fallback.app").join("Contents");
    fs::create_dir_all(&contents).unwrap();

    let plist_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
  <key>CFBundleDisplayName</key><string>   </string>
  <key>CFBundleName</key><string>RealApp</string>
  <key>CFBundleShortVersionString</key><string></string>
  <key>CFBundleVersion</key><string>420</string>
  <key>CFBundleIdentifier</key><string>com.example.real</string>
</dict></plist>"#;
    fs::write(contents.join("Info.plist"), plist_xml).unwrap();

    let apps =
        MacOsAppCollector::collect_from_dir(&tmp, &PathBuf::from("/tmp/home"), &HashSet::new());
    let _ = fs::remove_dir_all(&tmp);

    assert_eq!(apps.len(), 1);
    assert_eq!(apps[0].name, "RealApp");
    assert_eq!(apps[0].version.as_deref(), Some("420"));
}

#[test]
fn redteam_resilience_query_and_version_comparator_boundaries() {
    // Huge numeric segment exceeding u128::MAX must not panic
    let huge_a = "1.99999999999999999999999999999999999999999999";
    let huge_b = "2.0";
    assert_eq!(compare_versions(huge_a, huge_b), UpdateStatus::Outdated);
    assert_eq!(compare_versions("   ", "1.0.0"), UpdateStatus::Unknown);
    assert_eq!(compare_versions("1.0.0", "LATEST"), UpdateStatus::Unknown);
    assert_eq!(compare_versions("3.8a", "3.10a"), UpdateStatus::Outdated);
    assert_eq!(
        compare_versions("1.0.0+20261223", "1.0.0"),
        UpdateStatus::UpToDate
    );

    // Regex metacharacters in query filter must be treated as literal substrings
    let comps = vec![Component {
        name: "logi-options+".into(),
        kind: ComponentKind::BrewCask,
        source: InstallSource::BrewCask,
        version: Some("3.0".into()),
        bundle_id: None,
        source_path: None,
        has_auto_updater: Some(true),
        metadata: BTreeMap::new(),
    }];
    let matched = filter_components(
        &comps,
        &ComponentFilter {
            query: Some("options+".into()),
            ..Default::default()
        },
    );
    assert_eq!(matched.len(), 1);
    let no_regex = filter_components(
        &comps,
        &ComponentFilter {
            query: Some(".*".into()),
            ..Default::default()
        },
    );
    assert!(no_regex.is_empty());
}

#[test]
fn redteam_resilience_component_scan_survives_broken_app_symlink_and_corrupt_plist() {
    let tmp = unique_temp_dir("ringobom_redteam_broken_app");
    let _ = fs::remove_dir_all(&tmp);
    let apps_dir = tmp.join("Applications");
    let corrupt_contents = apps_dir.join("Corrupt.app").join("Contents");
    fs::create_dir_all(&corrupt_contents).unwrap();
    fs::write(corrupt_contents.join("Info.plist"), "not a valid plist!!!").unwrap();

    #[cfg(unix)]
    std::os::unix::fs::symlink(
        tmp.join("nonexistent_target.app"),
        apps_dir.join("BrokenLink.app"),
    )
    .unwrap();

    let cfg = Config {
        project_roots: vec![],
        app_dirs: vec!["~/Applications".into()],
        launch_agent_dirs: vec![],
        binary_dirs: vec![],
        ..Config::default()
    };
    let runner = ScriptedRunner {
        responses: HashMap::new(),
    };
    let snap = run_component_scan_with_runner(&cfg, tmp.clone(), &runner).unwrap();
    assert!(snap.components.is_empty());

    let _ = fs::remove_dir_all(&tmp);
}
