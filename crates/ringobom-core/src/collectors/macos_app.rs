use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::Path;

use anyhow::Result;

use crate::collectors::{Collector, CollectorContext};
use crate::config::Config;
use crate::model::{Component, ComponentKind, InstallSource, Snapshot};
use crate::redact::{normalize_home_path, redact_arg_or_url};

pub struct MacOsAppCollector;

impl MacOsAppCollector {
    pub fn collect_from_dir(
        dir: &Path,
        home_dir: &Path,
        brew_cask_apps: &HashSet<String>,
    ) -> Vec<Component> {
        let Ok(entries) = fs::read_dir(dir) else {
            return Vec::new();
        };

        let mut out = Vec::new();
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("app") {
                continue;
            }
            if let Some(app_file) = path.file_name().and_then(|f| f.to_str())
                && brew_cask_apps.contains(&app_file.to_ascii_lowercase())
            {
                continue;
            }
            if let Some(component) = parse_app_bundle(&path, home_dir) {
                out.push(component);
            }
        }
        out
    }
}

fn non_empty_plist_string(dict: &plist::Dictionary, key: &str) -> Option<String> {
    dict.get(key)
        .and_then(|v| v.as_string())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
}

fn parse_app_bundle(app_path: &Path, home_dir: &Path) -> Option<Component> {
    let info_plist = app_path.join("Contents").join("Info.plist");
    let plist_val = plist::Value::from_file(&info_plist).ok()?;
    let dict = plist_val.as_dictionary()?;

    let fallback_name = app_path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("Unknown")
        .to_string();

    let name = non_empty_plist_string(dict, "CFBundleDisplayName")
        .or_else(|| non_empty_plist_string(dict, "CFBundleName"))
        .unwrap_or(fallback_name);

    let version = non_empty_plist_string(dict, "CFBundleShortVersionString")
        .or_else(|| non_empty_plist_string(dict, "CFBundleVersion"));

    let bundle_id = non_empty_plist_string(dict, "CFBundleIdentifier");

    let is_mas = app_path
        .join("Contents")
        .join("_MASReceipt")
        .join("receipt")
        .exists();
    let has_sparkle = dict.contains_key("SUFeedURL");

    let source = if is_mas {
        InstallSource::MacAppStore
    } else {
        InstallSource::Manual
    };

    let has_auto_updater = Some(is_mas || has_sparkle);
    let mut metadata = BTreeMap::new();
    if has_sparkle {
        metadata.insert("updater".to_string(), "sparkle".to_string());
        if let Some(raw_feed) = dict.get("SUFeedURL").and_then(|v| v.as_string()) {
            let trimmed = raw_feed.trim();
            if (trimmed.starts_with("https://") || trimmed.starts_with("http://"))
                && !trimmed.chars().any(|c| c.is_whitespace() || c.is_control())
            {
                let (sanitized, detected) = redact_arg_or_url(trimmed, home_dir);
                if detected.is_empty() && !sanitized.contains("<REDACTED>") {
                    metadata.insert("sparkle_feed_url".to_string(), sanitized);
                }
            }
        }
    }

    let normalized_path = normalize_home_path(&app_path.to_string_lossy(), home_dir);

    Some(Component {
        name,
        kind: ComponentKind::OsApp,
        source,
        version,
        bundle_id,
        source_path: Some(normalized_path),
        has_auto_updater,
        metadata,
    })
}

impl Collector for MacOsAppCollector {
    fn name(&self) -> &'static str {
        "macos_app"
    }

    fn collect(&self, ctx: &CollectorContext<'_>, snapshot: &mut Snapshot) -> Result<()> {
        let mut brew_cask_apps = HashSet::new();
        for comp in &snapshot.components {
            if comp.kind == ComponentKind::BrewCask {
                if let Some(bundles) = comp.metadata.get("app_bundles") {
                    for bundle in bundles.split(',').filter(|s| !s.is_empty()) {
                        brew_cask_apps.insert(bundle.to_ascii_lowercase());
                    }
                }
                if let Some(display) = comp.metadata.get("display_name") {
                    brew_cask_apps.insert(format!("{}.app", display.to_ascii_lowercase()));
                }
            }
        }

        for raw_dir in &ctx.config.app_dirs {
            let dir = Config::expand_tilde(raw_dir, &ctx.home_dir);
            let apps = Self::collect_from_dir(&dir, &ctx.home_dir, &brew_cask_apps);
            snapshot.components.extend(apps);
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn unique_temp_dir(prefix: &str) -> PathBuf {
        static COUNTER: AtomicUsize = AtomicUsize::new(0);
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!("{prefix}_{}_{}", std::process::id(), id))
    }

    #[test]
    fn parses_manual_and_deduplicates_brew_cask_app() {
        let tmp = unique_temp_dir("ringobom_test_apps");
        let _ = fs::remove_dir_all(&tmp);

        let foo_contents = tmp.join("Foo.app").join("Contents");
        let bar_contents = tmp.join("Bar.app").join("Contents");
        fs::create_dir_all(&foo_contents).unwrap();
        fs::create_dir_all(&bar_contents).unwrap();

        let plist_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleName</key><string>BarApp</string>
  <key>CFBundleShortVersionString</key><string>2.1.0</string>
  <key>CFBundleIdentifier</key><string>com.example.bar</string>
</dict>
</plist>"#;
        fs::write(foo_contents.join("Info.plist"), plist_xml).unwrap();
        fs::write(bar_contents.join("Info.plist"), plist_xml).unwrap();

        let mut brew_apps = HashSet::new();
        brew_apps.insert("foo.app".to_string());

        let apps =
            MacOsAppCollector::collect_from_dir(&tmp, &PathBuf::from("/Users/alice"), &brew_apps);
        assert_eq!(apps.len(), 1);
        assert_eq!(apps[0].name, "BarApp");
        assert_eq!(apps[0].source, InstallSource::Manual);
        assert_eq!(apps[0].has_auto_updater, Some(false));

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn captures_sanitized_sparkle_feed_url_and_skips_credentials_or_non_http() {
        let tmp = unique_temp_dir("ringobom_test_sparkle");
        let _ = fs::remove_dir_all(&tmp);

        let good = tmp.join("Good.app").join("Contents");
        let cred = tmp.join("Cred.app").join("Contents");
        let bad = tmp.join("Bad.app").join("Contents");
        fs::create_dir_all(&good).unwrap();
        fs::create_dir_all(&cred).unwrap();
        fs::create_dir_all(&bad).unwrap();

        let make_plist = |name: &str, url: &str| {
            format!(
                r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
  <key>CFBundleName</key><string>{name}</string>
  <key>CFBundleShortVersionString</key><string>1.0.0</string>
  <key>SUFeedURL</key><string>{url}</string>
</dict></plist>"#
            )
        };
        fs::write(
            good.join("Info.plist"),
            make_plist("Good", "https://example.com/appcast.xml"),
        )
        .unwrap();
        fs::write(
            cred.join("Info.plist"),
            make_plist("Cred", "https://user:pass@example.com/appcast.xml"),
        )
        .unwrap();
        fs::write(
            bad.join("Info.plist"),
            make_plist("Bad", "file:///etc/passwd"),
        )
        .unwrap();

        let apps = MacOsAppCollector::collect_from_dir(
            &tmp,
            &PathBuf::from("/tmp/ringobom_test_home"),
            &HashSet::new(),
        );
        let good_app = apps.iter().find(|a| a.name == "Good").unwrap();
        assert_eq!(
            good_app
                .metadata
                .get("sparkle_feed_url")
                .map(String::as_str),
            Some("https://example.com/appcast.xml")
        );
        assert_eq!(
            good_app.metadata.get("updater").map(String::as_str),
            Some("sparkle")
        );

        let cred_app = apps.iter().find(|a| a.name == "Cred").unwrap();
        assert_eq!(
            cred_app.metadata.get("updater").map(String::as_str),
            Some("sparkle")
        );
        assert!(!cred_app.metadata.contains_key("sparkle_feed_url"));

        let bad_app = apps.iter().find(|a| a.name == "Bad").unwrap();
        assert!(!bad_app.metadata.contains_key("sparkle_feed_url"));

        let _ = fs::remove_dir_all(&tmp);
    }
}
