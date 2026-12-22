use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct Config {
    pub project_roots: Vec<String>,
    pub exclude_dirs: Vec<String>,
    pub app_dirs: Vec<String>,
    pub launch_agent_dirs: Vec<String>,
    pub exclude_apple_launchd: bool,
    pub binary_dirs: Vec<String>,
    pub ai_clients_override: Option<String>,
    pub editors_override: Option<String>,
    pub with_cve: bool,
    pub cve_min_severity: String,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            project_roots: vec!["~/apps".to_string()],
            exclude_dirs: vec![
                ".git".to_string(),
                "node_modules".to_string(),
                ".venv".to_string(),
                "venv".to_string(),
                "target".to_string(),
                "__pycache__".to_string(),
                ".pytest_cache".to_string(),
                ".ruff_cache".to_string(),
                ".worktrees".to_string(),
                "dist".to_string(),
                "build".to_string(),
            ],
            app_dirs: vec!["/Applications".to_string(), "~/Applications".to_string()],
            launch_agent_dirs: vec![
                "~/Library/LaunchAgents".to_string(),
                "/Library/LaunchAgents".to_string(),
                "/Library/LaunchDaemons".to_string(),
            ],
            exclude_apple_launchd: true,
            binary_dirs: vec![
                "~/.local/bin".to_string(),
                "~/bin".to_string(),
                "/usr/local/bin".to_string(),
            ],
            ai_clients_override: Some("~/.config/ringobom/ai_clients.yaml".to_string()),
            editors_override: Some("~/.config/ringobom/editors.yaml".to_string()),
            with_cve: false,
            cve_min_severity: "HIGH".to_string(),
        }
    }
}

impl Config {
    pub fn default_config_path() -> Option<PathBuf> {
        dirs::home_dir().map(|h| h.join(".config").join("ringobom").join("config.toml"))
    }

    pub fn load_or_default() -> Result<Self> {
        match Self::default_config_path() {
            Some(path) if path.exists() => Self::load_from_path(&path),
            _ => Ok(Self::default()),
        }
    }

    pub fn load_from_path(path: &Path) -> Result<Self> {
        let raw = fs::read_to_string(path)
            .with_context(|| format!("failed to read config file: {}", path.display()))?;
        Self::from_toml_str(&raw)
            .with_context(|| format!("failed to parse config file: {}", path.display()))
    }

    pub fn from_toml_str(input: &str) -> Result<Self> {
        let cfg: Self = toml::from_str(input)?;
        Ok(cfg)
    }

    pub fn expand_tilde(path: &str, home_dir: &Path) -> PathBuf {
        if let Some(rest) = path.strip_prefix("~/") {
            home_dir.join(rest)
        } else if path == "~" {
            home_dir.to_path_buf()
        } else {
            PathBuf::from(path)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_config_has_expected_roots_and_excludes() {
        let cfg = Config::default();
        assert_eq!(cfg.project_roots, vec!["~/apps"]);
        assert!(cfg.exclude_dirs.contains(&".venv".to_string()));
        assert!(cfg.exclude_dirs.contains(&"node_modules".to_string()));
        assert!(cfg.exclude_apple_launchd);
        assert!(
            cfg.launch_agent_dirs
                .contains(&"/Library/LaunchDaemons".to_string())
        );
        assert!(cfg.binary_dirs.contains(&"~/.local/bin".to_string()));
        assert!(!cfg.with_cve);
    }

    #[test]
    fn partial_toml_merges_with_defaults() {
        let cfg = Config::from_toml_str(
            r#"
project_roots = ["~/apps", "~/src"]
with_cve = true
"#,
        )
        .unwrap();

        assert_eq!(cfg.project_roots, vec!["~/apps", "~/src"]);
        assert!(cfg.with_cve);
        assert_eq!(cfg.app_dirs, vec!["/Applications", "~/Applications"]);
        assert!(cfg.exclude_apple_launchd);
    }

    #[test]
    fn expand_tilde_resolves_home_prefix() {
        let home = Path::new("/Users/alice");
        assert_eq!(
            Config::expand_tilde("~/apps/ringobom", home),
            PathBuf::from("/Users/alice/apps/ringobom")
        );
        assert_eq!(
            Config::expand_tilde("/Applications", home),
            PathBuf::from("/Applications")
        );
    }
}
