use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use anyhow::Result;
use serde::Deserialize;

use crate::DEFAULT_EDITORS_YAML;
use crate::collectors::{Collector, CollectorContext};
use crate::config::Config;
use crate::model::{EditorExtension, Snapshot};
use crate::redact::normalize_home_path;

/// Extension point for custom editor/IDE extension scanners that cannot be expressed
/// via the declarative `editors.yaml` formats.
pub trait EditorExtensionProvider: Send + Sync {
    fn name(&self) -> &str;
    fn collect(&self, home_dir: &Path) -> Result<Vec<EditorExtension>>;
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum EditorFormat {
    VscodeJson,
    ZedIndexJson,
    DirEntries,
}

#[derive(Debug, Clone, Deserialize)]
pub struct EditorRule {
    pub name: String,
    pub format: EditorFormat,
    pub manifest_path: String,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct EditorRules {
    #[serde(default)]
    pub editors: Vec<EditorRule>,
}

impl EditorRules {
    pub fn load(override_path: Option<&str>, home_dir: &Path) -> Result<Self> {
        let base: Self = serde_yaml::from_str(DEFAULT_EDITORS_YAML)?;
        let mut merged: BTreeMap<String, EditorRule> = base
            .editors
            .into_iter()
            .map(|r| (r.name.clone(), r))
            .collect();

        if let Some(raw_override) = override_path {
            let path = Config::expand_tilde(raw_override, home_dir);
            if path.is_file() {
                let raw = fs::read_to_string(&path)?;
                let user_rules: Self = serde_yaml::from_str(&raw)?;
                for rule in user_rules.editors {
                    merged.insert(rule.name.clone(), rule);
                }
            }
        }

        Ok(Self {
            editors: merged.into_values().collect(),
        })
    }
}

#[derive(Default)]
pub struct EditorExtensionCollector {
    extra_providers: Vec<Box<dyn EditorExtensionProvider>>,
}

impl EditorExtensionCollector {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_providers(providers: Vec<Box<dyn EditorExtensionProvider>>) -> Self {
        Self {
            extra_providers: providers,
        }
    }

    pub fn collect_rule(rule: &EditorRule, home_dir: &Path) -> Result<Vec<EditorExtension>> {
        let target = Config::expand_tilde(&rule.manifest_path, home_dir);
        if !target.exists() {
            return Ok(Vec::new());
        }
        match rule.format {
            EditorFormat::VscodeJson => parse_vscode_extensions_json(&rule.name, &target, home_dir),
            EditorFormat::ZedIndexJson => parse_zed_index_json(&rule.name, &target, home_dir),
            EditorFormat::DirEntries => parse_dir_entries(&rule.name, &target, home_dir),
        }
    }
}

fn parse_vscode_extensions_json(
    editor: &str,
    path: &Path,
    home_dir: &Path,
) -> Result<Vec<EditorExtension>> {
    let raw = fs::read_to_string(path)?;
    let val: serde_json::Value = serde_json::from_str(&raw)?;
    let Some(arr) = val.as_array() else {
        return Ok(Vec::new());
    };

    let norm_path = normalize_home_path(&path.to_string_lossy(), home_dir);
    let mut out = Vec::new();
    for item in arr {
        let Some(id) = item
            .get("identifier")
            .and_then(|i| i.get("id"))
            .and_then(|v| v.as_str())
        else {
            continue;
        };
        let version = item
            .get("version")
            .and_then(|v| v.as_str())
            .map(ToString::to_string);
        out.push(EditorExtension {
            editor: editor.to_string(),
            id: id.to_string(),
            version,
            path: norm_path.clone(),
        });
    }
    Ok(out)
}

fn parse_zed_index_json(
    editor: &str,
    path: &Path,
    home_dir: &Path,
) -> Result<Vec<EditorExtension>> {
    let raw = fs::read_to_string(path)?;
    let val: serde_json::Value = serde_json::from_str(&raw)?;
    let Some(exts) = val.get("extensions").and_then(|e| e.as_object()) else {
        return Ok(Vec::new());
    };

    let norm_path = normalize_home_path(&path.to_string_lossy(), home_dir);
    let mut out = Vec::new();
    for (id, entry) in exts {
        let version = entry
            .get("manifest")
            .and_then(|m| m.get("version"))
            .and_then(|v| v.as_str())
            .or_else(|| entry.get("version").and_then(|v| v.as_str()))
            .map(ToString::to_string);
        out.push(EditorExtension {
            editor: editor.to_string(),
            id: id.clone(),
            version,
            path: norm_path.clone(),
        });
    }
    Ok(out)
}

fn parse_dir_entries(editor: &str, dir: &Path, home_dir: &Path) -> Result<Vec<EditorExtension>> {
    let Ok(entries) = fs::read_dir(dir) else {
        return Ok(Vec::new());
    };

    let mut out = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if name.starts_with('.') {
            continue;
        }
        out.push(EditorExtension {
            editor: editor.to_string(),
            id: name.to_string(),
            version: None,
            path: normalize_home_path(&path.to_string_lossy(), home_dir),
        });
    }
    Ok(out)
}

impl Collector for EditorExtensionCollector {
    fn name(&self) -> &'static str {
        "editor_extensions"
    }

    fn collect(&self, ctx: &CollectorContext<'_>, snapshot: &mut Snapshot) -> Result<()> {
        let rules = EditorRules::load(ctx.config.editors_override.as_deref(), &ctx.home_dir)?;

        for rule in &rules.editors {
            match Self::collect_rule(rule, &ctx.home_dir) {
                Ok(exts) => snapshot.editor_extensions.extend(exts),
                Err(err) => snapshot.warnings.push(format!(
                    "failed to parse editor extensions for '{}': {err}",
                    rule.name
                )),
            }
        }

        for provider in &self.extra_providers {
            match provider.collect(&ctx.home_dir) {
                Ok(exts) => snapshot.editor_extensions.extend(exts),
                Err(err) => snapshot.warnings.push(format!(
                    "editor extension provider '{}' error: {err}",
                    provider.name()
                )),
            }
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

    struct CustomTestProvider;

    impl EditorExtensionProvider for CustomTestProvider {
        fn name(&self) -> &str {
            "custom-test-ide"
        }

        fn collect(&self, _home_dir: &Path) -> Result<Vec<EditorExtension>> {
            Ok(vec![EditorExtension {
                editor: "custom-test-ide".into(),
                id: "my.custom.plugin".into(),
                version: Some("1.0.0".into()),
                path: "~/custom-ide/plugins".into(),
            }])
        }
    }

    #[test]
    fn parses_vscode_zed_and_merges_user_dir_entries_rule() {
        let home = unique_temp_dir("ringobom_test_editors");
        let _ = fs::remove_dir_all(&home);

        // 1. VS Code extensions.json
        let vscode_dir = home.join(".vscode").join("extensions");
        fs::create_dir_all(&vscode_dir).unwrap();
        fs::write(
            vscode_dir.join("extensions.json"),
            r#"[{"identifier":{"id":"rust-lang.rust-analyzer"},"version":"0.3.2000"}]"#,
        )
        .unwrap();

        // 2. Zed index.json
        let zed_dir = home
            .join("Library")
            .join("Application Support")
            .join("Zed")
            .join("extensions");
        fs::create_dir_all(&zed_dir).unwrap();
        fs::write(
            zed_dir.join("index.json"),
            r#"{"extensions":{"toml":{"manifest":{"version":"0.2.0"}}}}"#,
        )
        .unwrap();

        // 3. User custom editors.yaml with dir_entries format
        let custom_plugins = home.join("my-ide").join("plugins");
        fs::create_dir_all(custom_plugins.join("telescope.nvim")).unwrap();
        let override_dir = home.join(".config").join("ringobom");
        fs::create_dir_all(&override_dir).unwrap();
        fs::write(
            override_dir.join("editors.yaml"),
            "editors:\n  - name: my-ide\n    format: dir_entries\n    manifest_path: \"~/my-ide/plugins\"\n",
        )
        .unwrap();

        let rules = EditorRules::load(Some("~/.config/ringobom/editors.yaml"), &home).unwrap();
        let mut collected = Vec::new();
        for rule in &rules.editors {
            collected.extend(EditorExtensionCollector::collect_rule(rule, &home).unwrap());
        }

        assert!(collected.iter().any(|e| {
            e.editor == "vscode"
                && e.id == "rust-lang.rust-analyzer"
                && e.version.as_deref() == Some("0.3.2000")
        }));
        assert!(collected.iter().any(|e| {
            e.editor == "zed" && e.id == "toml" && e.version.as_deref() == Some("0.2.0")
        }));
        assert!(
            collected
                .iter()
                .any(|e| e.editor == "my-ide" && e.id == "telescope.nvim")
        );

        let provider = CustomTestProvider;
        let custom = provider.collect(&home).unwrap();
        assert_eq!(custom.len(), 1);
        assert_eq!(custom[0].id, "my.custom.plugin");

        let _ = fs::remove_dir_all(&home);
    }
}
