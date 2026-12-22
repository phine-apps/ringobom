use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::Path;

use anyhow::Result;

use crate::collectors::{Collector, CollectorContext};
use crate::config::Config;
use crate::model::{Component, ComponentKind, InstallSource, Snapshot};
use crate::redact::normalize_home_path;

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

fn parse_app_bundle(app_path: &Path, home_dir: &Path) -> Option<Component> {
    let info_plist = app_path.join("Contents").join("Info.plist");
    let plist_val = plist::Value::from_file(&info_plist).ok()?;
    let dict = plist_val.as_dictionary()?;

    let fallback_name = app_path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("Unknown")
        .to_string();

    let name = dict
        .get("CFBundleDisplayName")
        .and_then(|v| v.as_string())
        .or_else(|| dict.get("CFBundleName").and_then(|v| v.as_string()))
        .map(ToString::to_string)
        .unwrap_or(fallback_name);

    let version = dict
        .get("CFBundleShortVersionString")
        .and_then(|v| v.as_string())
        .or_else(|| dict.get("CFBundleVersion").and_then(|v| v.as_string()))
        .map(ToString::to_string);

    let bundle_id = dict
        .get("CFBundleIdentifier")
        .and_then(|v| v.as_string())
        .map(ToString::to_string);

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
}
