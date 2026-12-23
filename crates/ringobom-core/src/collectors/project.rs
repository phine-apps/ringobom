use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};

use anyhow::Result;
use walkdir::{DirEntry, WalkDir};

use crate::collectors::{Collector, CollectorContext, CommandRunner};
use crate::config::Config;
use crate::model::{Component, ComponentKind, InstallSource, ProjectSummary, Snapshot};
use crate::redact::normalize_home_path;

pub struct ProjectCollector;

/// Collects global CLI tools (`uv tool`, `npm -g`, `cargo install`) without walking project repositories.
pub struct GlobalCliCollector;

impl GlobalCliCollector {
    pub fn collect_global_clis(runner: &dyn CommandRunner) -> Vec<Component> {
        let mut out = Vec::new();
        if let Ok(res) = runner.run("uv", &["tool", "list"])
            && res.success()
        {
            out.extend(ProjectCollector::parse_uv_tool_list(&res.stdout));
        }

        // `npm list -g` may exit with status 1 on peer dependency warnings while still emitting valid JSON.
        if let Ok(res) = runner.run("npm", &["list", "-g", "--depth=0", "--json"])
            && !res.stdout.trim().is_empty()
        {
            out.extend(ProjectCollector::parse_npm_global_json(&res.stdout));
        }

        if let Ok(res) = runner.run("cargo", &["install", "--list"])
            && res.success()
        {
            out.extend(ProjectCollector::parse_cargo_install_list(&res.stdout));
        }
        out
    }
}

impl Collector for GlobalCliCollector {
    fn name(&self) -> &'static str {
        "global_cli"
    }

    fn collect(&self, ctx: &CollectorContext<'_>, snapshot: &mut Snapshot) -> Result<()> {
        snapshot
            .components
            .extend(Self::collect_global_clis(ctx.runner));
        Ok(())
    }
}

const LOCKFILE_ECOSYSTEMS: &[(&str, &str)] = &[
    ("uv.lock", "python-uv"),
    ("poetry.lock", "python-poetry"),
    ("Pipfile.lock", "python-pipenv"),
    ("package-lock.json", "node-npm"),
    ("pnpm-lock.yaml", "node-pnpm"),
    ("yarn.lock", "node-yarn"),
    ("bun.lock", "node-bun"),
    ("Cargo.lock", "rust-cargo"),
    ("go.sum", "go"),
    ("Gemfile.lock", "ruby-bundler"),
];

impl ProjectCollector {
    pub fn discover_projects(
        root: &Path,
        home_dir: &Path,
        exclude_dirs: &[String],
    ) -> Vec<ProjectSummary> {
        if !root.exists() {
            return Vec::new();
        }

        let excluded: HashSet<&str> = exclude_dirs.iter().map(String::as_str).collect();
        let mut by_dir: BTreeMap<PathBuf, (Vec<String>, Vec<String>)> = BTreeMap::new();

        let walker = WalkDir::new(root)
            .max_depth(4)
            .into_iter()
            .filter_entry(|e| !is_excluded(e, &excluded));

        for entry in walker.flatten() {
            if !entry.file_type().is_file() {
                continue;
            }
            let Some(file_name) = entry.file_name().to_str() else {
                continue;
            };
            if let Some((_, eco)) = LOCKFILE_ECOSYSTEMS.iter().find(|(lf, _)| *lf == file_name)
                && let Some(parent) = entry.path().parent()
            {
                let rec = by_dir.entry(parent.to_path_buf()).or_default();
                rec.0.push(file_name.to_string());
                if !rec.1.contains(&(*eco).to_string()) {
                    rec.1.push((*eco).to_string());
                }
            }
        }

        let mut projects = Vec::new();
        for (dir, (mut lockfiles, mut ecosystems)) in by_dir {
            lockfiles.sort();
            lockfiles.dedup();
            ecosystems.sort();
            let name = dir
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("unknown")
                .to_string();
            projects.push(ProjectSummary {
                name,
                path: normalize_home_path(&dir.to_string_lossy(), home_dir),
                ecosystem: ecosystems.join(","),
                lockfiles,
                dependency_count: None,
            });
        }
        projects
    }

    pub fn parse_uv_tool_list(stdout: &str) -> Vec<Component> {
        let mut out = Vec::new();
        for line in stdout.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty()
                || trimmed.starts_with('-')
                || trimmed.eq_ignore_ascii_case("No tools installed")
                || trimmed.eq_ignore_ascii_case("No tools installed.")
            {
                continue;
            }
            let mut parts = trimmed.split_whitespace();
            if let (Some(name), Some(ver)) = (parts.next(), parts.next())
                && let Some(version) = ver.strip_prefix('v')
                && version.chars().next().is_some_and(|c| c.is_ascii_digit())
            {
                out.push(Component {
                    name: name.to_string(),
                    kind: ComponentKind::GlobalCli,
                    source: InstallSource::UvTool,
                    version: Some(version.to_string()),
                    bundle_id: None,
                    source_path: None,
                    has_auto_updater: Some(false),
                    metadata: BTreeMap::new(),
                });
            }
        }
        out
    }

    pub fn parse_npm_global_json(stdout: &str) -> Vec<Component> {
        let Ok(val) = serde_json::from_str::<serde_json::Value>(stdout) else {
            return Vec::new();
        };
        let Some(deps) = val.get("dependencies").and_then(|d| d.as_object()) else {
            return Vec::new();
        };

        let mut out = Vec::new();
        for (name, info) in deps {
            let version = info
                .get("version")
                .and_then(|v| v.as_str())
                .map(ToString::to_string);
            out.push(Component {
                name: name.clone(),
                kind: ComponentKind::GlobalCli,
                source: InstallSource::NpmGlobal,
                version,
                bundle_id: None,
                source_path: None,
                has_auto_updater: Some(false),
                metadata: BTreeMap::new(),
            });
        }
        out
    }

    pub fn parse_cargo_install_list(stdout: &str) -> Vec<Component> {
        let mut out = Vec::new();
        for line in stdout.lines() {
            if line.starts_with(' ') || line.starts_with('\t') || line.trim().is_empty() {
                continue;
            }
            let mut parts = line.split_whitespace();
            if let (Some(name), Some(ver)) = (parts.next(), parts.next())
                && let Some(version) = ver.trim_end_matches(':').strip_prefix('v')
                && version.chars().next().is_some_and(|c| c.is_ascii_digit())
            {
                out.push(Component {
                    name: name.to_string(),
                    kind: ComponentKind::GlobalCli,
                    source: InstallSource::Cargo,
                    version: Some(version.to_string()),
                    bundle_id: None,
                    source_path: None,
                    has_auto_updater: Some(false),
                    metadata: BTreeMap::new(),
                });
            }
        }
        out
    }
}

fn is_excluded(entry: &DirEntry, excluded: &HashSet<&str>) -> bool {
    if !entry.file_type().is_dir() {
        return false;
    }
    entry
        .file_name()
        .to_str()
        .is_some_and(|name| excluded.contains(name))
}

impl Collector for ProjectCollector {
    fn name(&self) -> &'static str {
        "project"
    }

    fn collect(&self, ctx: &CollectorContext<'_>, snapshot: &mut Snapshot) -> Result<()> {
        for raw_root in &ctx.config.project_roots {
            let root = Config::expand_tilde(raw_root, &ctx.home_dir);
            let found = Self::discover_projects(&root, &ctx.home_dir, &ctx.config.exclude_dirs);
            snapshot.projects.extend(found);
        }

        snapshot
            .components
            .extend(GlobalCliCollector::collect_global_clis(ctx.runner));

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::sync::atomic::{AtomicU64, Ordering};

    static COUNTER: AtomicU64 = AtomicU64::new(0);

    fn unique_tmp_dir(label: &str) -> PathBuf {
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!("ringobom_{label}_{}_{}", std::process::id(), id))
    }

    #[test]
    fn discovers_uv_project_and_skips_venv() {
        let tmp = unique_tmp_dir("projects");
        let _ = fs::remove_dir_all(&tmp);
        let proj = tmp.join("sample-app");
        let venv = proj.join(".venv");
        fs::create_dir_all(&venv).unwrap();
        fs::write(proj.join("uv.lock"), "version = 1\n").unwrap();
        fs::write(venv.join("package-lock.json"), "{}").unwrap();

        let cfg = Config::default();
        let found = ProjectCollector::discover_projects(
            &tmp,
            &PathBuf::from("/Users/alice"),
            &cfg.exclude_dirs,
        );
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].name, "sample-app");
        assert_eq!(found[0].ecosystem, "python-uv");
        assert_eq!(found[0].lockfiles, vec!["uv.lock"]);

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn ignores_no_tools_installed_and_parses_global_cli_outputs() {
        assert!(ProjectCollector::parse_uv_tool_list("No tools installed\n").is_empty());
        assert!(ProjectCollector::parse_uv_tool_list("No tools installed.\n").is_empty());

        let uv = ProjectCollector::parse_uv_tool_list("ruff v0.11.0\n- ruff\n");
        assert_eq!(uv.len(), 1);
        assert_eq!(uv[0].name, "ruff");
        assert_eq!(uv[0].version.as_deref(), Some("0.11.0"));

        let npm = ProjectCollector::parse_npm_global_json(
            r#"{"dependencies":{"typescript":{"version":"5.8.0"}}}"#,
        );
        assert_eq!(npm.len(), 1);
        assert_eq!(npm[0].name, "typescript");

        let cargo = ProjectCollector::parse_cargo_install_list("ripgrep v14.1.0:\n    rg\n");
        assert_eq!(cargo.len(), 1);
        assert_eq!(cargo[0].name, "ripgrep");
    }
}
