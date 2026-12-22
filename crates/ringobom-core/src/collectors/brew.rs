use std::collections::BTreeMap;
use std::path::Path;

use anyhow::Result;
use serde::Deserialize;

use crate::collectors::{Collector, CollectorContext, CommandError};
use crate::model::{Component, ComponentKind, InstallSource, Snapshot};

pub struct BrewCollector;

#[derive(Debug, Deserialize)]
struct BrewInfoV2 {
    #[serde(default)]
    formulae: Vec<BrewFormula>,
    #[serde(default)]
    casks: Vec<BrewCask>,
}

#[derive(Debug, Deserialize)]
struct BrewFormula {
    name: String,
    #[serde(default)]
    tap: Option<String>,
    #[serde(default)]
    installed: Vec<BrewFormulaInstalled>,
}

#[derive(Debug, Deserialize)]
struct BrewFormulaInstalled {
    version: String,
}

#[derive(Debug, Deserialize)]
struct BrewCask {
    token: String,
    #[serde(default)]
    tap: Option<String>,
    #[serde(default)]
    installed: Option<String>,
    #[serde(default)]
    version: Option<String>,
    #[serde(default)]
    name: Vec<String>,
    #[serde(default)]
    artifacts: Vec<serde_json::Value>,
}

impl BrewCollector {
    pub fn parse_json(raw: &str) -> Result<Vec<Component>> {
        let parsed: BrewInfoV2 = serde_json::from_str(raw)?;
        let mut out = Vec::new();

        for formula in parsed.formulae {
            let version = formula.installed.first().map(|i| i.version.clone());
            let mut metadata = BTreeMap::new();
            if let Some(tap) = formula.tap {
                metadata.insert("tap".to_string(), tap);
            }
            out.push(Component {
                name: formula.name,
                kind: ComponentKind::BrewFormula,
                source: InstallSource::BrewFormula,
                version,
                bundle_id: None,
                source_path: None,
                has_auto_updater: Some(true),
                metadata,
            });
        }

        for cask in parsed.casks {
            let version = cask.installed.or(cask.version);
            let mut metadata = BTreeMap::new();
            if let Some(tap) = cask.tap {
                metadata.insert("tap".to_string(), tap);
            }
            if let Some(display) = cask.name.first() {
                metadata.insert("display_name".to_string(), display.clone());
            }
            let app_bundles = extract_cask_app_names(&cask.artifacts);
            if !app_bundles.is_empty() {
                metadata.insert("app_bundles".to_string(), app_bundles.join(","));
            }
            out.push(Component {
                name: cask.token,
                kind: ComponentKind::BrewCask,
                source: InstallSource::BrewCask,
                version,
                bundle_id: None,
                source_path: None,
                has_auto_updater: Some(true),
                metadata,
            });
        }

        Ok(out)
    }
}

fn app_file_name(raw: &str) -> Option<String> {
    Path::new(raw)
        .file_name()
        .and_then(|s| s.to_str())
        .map(ToString::to_string)
}

fn extract_cask_app_names(artifacts: &[serde_json::Value]) -> Vec<String> {
    let mut names = Vec::new();
    for artifact in artifacts {
        if let Some(arr) = artifact.get("app").and_then(|v| v.as_array()) {
            // Check if a sibling {"target": "..."} dict exists in the array:
            // Homebrew represents renamed app installs as `["Old.app", {"target": "Sub/New.app"}]`.
            let target = arr
                .iter()
                .find_map(|item| item.get("target").and_then(|t| t.as_str()));
            if let Some(t) = target {
                if let Some(fname) = app_file_name(t) {
                    names.push(fname);
                }
                continue;
            }

            for item in arr {
                if let Some(s) = item.as_str() {
                    if let Some(fname) = app_file_name(s) {
                        names.push(fname);
                    }
                } else if let Some(inner_arr) = item.as_array() {
                    let inner_target = inner_arr
                        .iter()
                        .find_map(|v| v.get("target").and_then(|t| t.as_str()));
                    if let Some(t) = inner_target {
                        if let Some(fname) = app_file_name(t) {
                            names.push(fname);
                        }
                    } else if let Some(s) = inner_arr.first().and_then(|v| v.as_str())
                        && let Some(fname) = app_file_name(s)
                    {
                        names.push(fname);
                    }
                }
            }
        }
    }
    names.sort();
    names.dedup();
    names
}

impl Collector for BrewCollector {
    fn name(&self) -> &'static str {
        "brew"
    }

    fn collect(&self, ctx: &CollectorContext<'_>, snapshot: &mut Snapshot) -> Result<()> {
        let output = match ctx
            .runner
            .run("brew", &["info", "--json=v2", "--installed"])
        {
            Ok(out) => out,
            Err(CommandError::NotFound) => {
                snapshot
                    .warnings
                    .push("brew not found; skipped Homebrew collection".to_string());
                return Ok(());
            }
            Err(err) => {
                snapshot.warnings.push(format!(
                    "brew info failed ({err}); skipped Homebrew collection"
                ));
                return Ok(());
            }
        };

        if !output.success() {
            snapshot.warnings.push(format!(
                "brew info exited with status {}; skipped Homebrew collection",
                output.status_code
            ));
            return Ok(());
        }

        let components = Self::parse_json(&output.stdout)?;
        snapshot.components.extend(components);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::collectors::CommandOutput;
    use crate::config::Config;
    use crate::model::HostInfo;
    use chrono::Utc;
    use std::path::PathBuf;

    struct MockRunner(std::result::Result<CommandOutput, CommandError>);

    impl crate::collectors::CommandRunner for MockRunner {
        fn run(
            &self,
            _program: &str,
            _args: &[&str],
        ) -> std::result::Result<CommandOutput, CommandError> {
            self.0.clone()
        }
    }

    #[test]
    fn parses_formulae_and_casks_including_nested_targets() {
        let sample = r#"{
          "formulae": [
            { "name": "ripgrep", "tap": "homebrew/core", "installed": [{ "version": "14.1.0" }] }
          ],
          "casks": [
            {
              "token": "ghostty",
              "tap": "homebrew/cask",
              "installed": "1.2.0",
              "name": ["Ghostty"],
              "artifacts": [{ "app": ["Subdir/Original.app", { "target": "Custom/Ghostty.app" }] }]
            }
          ]
        }"#;

        let items = BrewCollector::parse_json(sample).unwrap();
        assert_eq!(items.len(), 2);
        assert_eq!(items[0].name, "ripgrep");
        assert_eq!(items[0].kind, ComponentKind::BrewFormula);
        assert_eq!(items[1].name, "ghostty");
        assert_eq!(items[1].kind, ComponentKind::BrewCask);
        assert_eq!(
            items[1].metadata.get("app_bundles").map(String::as_str),
            Some("Ghostty.app")
        );
    }

    #[test]
    fn skips_gracefully_when_brew_missing() {
        let runner = MockRunner(Err(CommandError::NotFound));
        let cfg = Config::default();
        let ctx = CollectorContext {
            config: &cfg,
            home_dir: PathBuf::from("/Users/alice"),
            runner: &runner,
        };
        let mut snap = Snapshot::new(HostInfo::default(), Utc::now());
        BrewCollector.collect(&ctx, &mut snap).unwrap();
        assert!(snap.components.is_empty());
        assert_eq!(snap.warnings.len(), 1);
    }
}
