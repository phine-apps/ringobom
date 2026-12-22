use std::fs;
use std::path::Path;

use anyhow::Result;

use crate::collectors::{Collector, CollectorContext};
use crate::config::Config;
use crate::model::{LaunchAgent, LaunchdScope, Snapshot};
use crate::redact::normalize_home_path;

pub struct LaunchdCollector;

impl LaunchdCollector {
    pub fn infer_scope(dir: &Path, raw_dir: &str) -> LaunchdScope {
        let lower_raw = raw_dir.to_ascii_lowercase();
        let lower_path = dir.to_string_lossy().to_ascii_lowercase();
        if lower_raw.contains("launchdaemons") || lower_path.contains("launchdaemons") {
            LaunchdScope::GlobalDaemon
        } else if raw_dir.starts_with("/Library/") {
            LaunchdScope::GlobalAgent
        } else {
            LaunchdScope::UserAgent
        }
    }

    pub fn collect_from_dir(
        dir: &Path,
        home_dir: &Path,
        scope: LaunchdScope,
        exclude_apple: bool,
    ) -> Vec<LaunchAgent> {
        let Ok(entries) = fs::read_dir(dir) else {
            return Vec::new();
        };

        let mut out = Vec::new();
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("plist") {
                continue;
            }
            if let Some(agent) = parse_launch_agent(&path, home_dir, scope) {
                if exclude_apple && agent.label.starts_with("com.apple.") {
                    continue;
                }
                out.push(agent);
            }
        }
        out
    }
}

fn parse_launch_agent(path: &Path, home_dir: &Path, scope: LaunchdScope) -> Option<LaunchAgent> {
    let val = plist::Value::from_file(path).ok()?;
    let dict = val.as_dictionary()?;

    let label = dict
        .get("Label")
        .and_then(|v| v.as_string())
        .map(ToString::to_string)
        .unwrap_or_else(|| {
            path.file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("unknown")
                .to_string()
        });

    let program = dict
        .get("Program")
        .and_then(|v| v.as_string())
        .or_else(|| {
            dict.get("ProgramArguments")
                .and_then(|v| v.as_array())
                .and_then(|a| a.first())
                .and_then(|v| v.as_string())
        })
        .map(|p| normalize_home_path(p, home_dir));

    let run_at_load = dict
        .get("RunAtLoad")
        .and_then(|v| v.as_boolean())
        .unwrap_or(false);

    let disabled = dict
        .get("Disabled")
        .and_then(|v| v.as_boolean())
        .unwrap_or(false);

    Some(LaunchAgent {
        label,
        scope,
        plist_path: normalize_home_path(&path.to_string_lossy(), home_dir),
        program,
        run_at_load,
        disabled,
    })
}

impl Collector for LaunchdCollector {
    fn name(&self) -> &'static str {
        "launchd"
    }

    fn collect(&self, ctx: &CollectorContext<'_>, snapshot: &mut Snapshot) -> Result<()> {
        for raw_dir in &ctx.config.launch_agent_dirs {
            let dir = Config::expand_tilde(raw_dir, &ctx.home_dir);
            let scope = Self::infer_scope(&dir, raw_dir);
            let agents = Self::collect_from_dir(
                &dir,
                &ctx.home_dir,
                scope,
                ctx.config.exclude_apple_launchd,
            );
            snapshot.launch_agents.extend(agents);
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
    fn parses_launch_agent_plist_and_filters_apple_entries() {
        let tmp = unique_temp_dir("ringobom_test_launchd");
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();

        let vendor_plist = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>com.example.sync</string>
  <key>ProgramArguments</key>
  <array>
    <string>/Users/alice/.local/bin/sync-tool</string>
  </array>
  <key>RunAtLoad</key><true/>
</dict>
</plist>"#;
        let apple_plist = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>com.apple.system.helper</string>
  <key>RunAtLoad</key><true/>
</dict>
</plist>"#;
        fs::write(tmp.join("com.example.sync.plist"), vendor_plist).unwrap();
        fs::write(tmp.join("com.apple.system.helper.plist"), apple_plist).unwrap();

        let agents = LaunchdCollector::collect_from_dir(
            &tmp,
            &PathBuf::from("/Users/alice"),
            LaunchdScope::GlobalDaemon,
            true,
        );
        assert_eq!(agents.len(), 1);
        assert_eq!(agents[0].label, "com.example.sync");
        assert_eq!(agents[0].scope, LaunchdScope::GlobalDaemon);
        assert_eq!(agents[0].program.as_deref(), Some("~/.local/bin/sync-tool"));
        assert!(agents[0].run_at_load);
        assert!(!agents[0].disabled);

        let _ = fs::remove_dir_all(&tmp);
    }
}
