use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::Path;

use anyhow::Result;

use crate::collectors::{Collector, CollectorContext};
use crate::config::Config;
use crate::model::{Component, ComponentKind, InstallSource, Snapshot};
use crate::redact::normalize_home_path;

pub struct PathBinaryCollector;

fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

fn is_managed_target_path(resolved: &Path, home_dir: &Path) -> bool {
    const MANAGED_PREFIXES: &[&str] = &[
        "/opt/homebrew/",
        "/usr/local/Cellar/",
        "/usr/local/Caskroom/",
        "~/.cargo/bin/",
        "~/.local/share/uv/",
        "~/.nvm/",
        "~/.pyenv/",
        "~/.rbenv/",
        "~/.volta/",
    ];

    let resolved_str = resolved.to_string_lossy();
    let norm_raw = normalize_home_path(&resolved_str, home_dir);
    if MANAGED_PREFIXES.iter().any(|p| norm_raw.starts_with(p)) {
        return true;
    }

    if let Ok(canon_home) = fs::canonicalize(home_dir) {
        let norm_canon = normalize_home_path(&resolved_str, &canon_home);
        if MANAGED_PREFIXES.iter().any(|p| norm_canon.starts_with(p)) {
            return true;
        }
    }

    false
}

impl PathBinaryCollector {
    pub fn collect_from_dir(
        dir: &Path,
        home_dir: &Path,
        known_names: &HashSet<String>,
    ) -> Vec<Component> {
        let Ok(entries) = fs::read_dir(dir) else {
            return Vec::new();
        };

        let canon_home = fs::canonicalize(home_dir).ok();
        let mut out = Vec::new();
        for entry in entries.flatten() {
            let path = entry.path();
            if !is_executable_file(&path) {
                continue;
            }
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if name.starts_with('.') {
                continue;
            }
            if known_names.contains(&name.to_ascii_lowercase()) {
                continue;
            }

            let mut metadata = BTreeMap::new();
            if let Ok(resolved) = fs::canonicalize(&path) {
                if is_managed_target_path(&resolved, home_dir) {
                    continue;
                }
                if fs::symlink_metadata(&path)
                    .map(|m| m.file_type().is_symlink())
                    .unwrap_or(false)
                {
                    let target_str = resolved.to_string_lossy();
                    let normalized_target = match canon_home.as_deref() {
                        Some(ch) => normalize_home_path(&target_str, ch),
                        None => normalize_home_path(&target_str, home_dir),
                    };
                    metadata.insert("symlink_target".to_string(), normalized_target);
                }
            }

            out.push(Component {
                name: name.to_string(),
                kind: ComponentKind::StrayBinary,
                source: InstallSource::UnmanagedBinary,
                version: None,
                bundle_id: None,
                source_path: Some(normalize_home_path(&path.to_string_lossy(), home_dir)),
                has_auto_updater: Some(false),
                metadata,
            });
        }

        out
    }
}

impl Collector for PathBinaryCollector {
    fn name(&self) -> &'static str {
        "path_binaries"
    }

    fn collect(&self, ctx: &CollectorContext<'_>, snapshot: &mut Snapshot) -> Result<()> {
        let known_names: HashSet<String> = snapshot
            .components
            .iter()
            .filter(|c| {
                matches!(
                    c.kind,
                    ComponentKind::BrewFormula | ComponentKind::GlobalCli | ComponentKind::BrewCask
                )
            })
            .map(|c| c.name.to_ascii_lowercase())
            .collect();

        for raw_dir in &ctx.config.binary_dirs {
            let dir = Config::expand_tilde(raw_dir, &ctx.home_dir);
            let bins = Self::collect_from_dir(&dir, &ctx.home_dir, &known_names);
            snapshot.components.extend(bins);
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
    fn collects_unmanaged_executable_and_skips_known_or_non_executable() {
        let tmp = unique_temp_dir("ringobom_test_path_bin");
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();

        let stray = tmp.join("my-custom-script");
        let known = tmp.join("ruff");
        let readme = tmp.join("notes.txt");
        fs::write(&stray, "#!/bin/sh\necho hi\n").unwrap();
        fs::write(&known, "#!/bin/sh\necho ruff\n").unwrap();
        fs::write(&readme, "plain text").unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&stray, fs::Permissions::from_mode(0o755)).unwrap();
            fs::set_permissions(&known, fs::Permissions::from_mode(0o755)).unwrap();
            fs::set_permissions(&readme, fs::Permissions::from_mode(0o644)).unwrap();
        }

        let mut known_names = HashSet::new();
        known_names.insert("ruff".to_string());

        let bins = PathBinaryCollector::collect_from_dir(
            &tmp,
            &PathBuf::from("/Users/alice"),
            &known_names,
        );
        assert_eq!(bins.len(), 1);
        assert_eq!(bins[0].name, "my-custom-script");
        assert_eq!(bins[0].kind, ComponentKind::StrayBinary);
        assert_eq!(bins[0].source, InstallSource::UnmanagedBinary);

        let _ = fs::remove_dir_all(&tmp);
    }

    #[cfg(unix)]
    #[test]
    fn excludes_managed_symlinks_under_canonical_home_and_records_unmanaged_symlink_target() {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let home = unique_temp_dir("ringobom_test_path_symlinks");
        let _ = fs::remove_dir_all(&home);

        let bin_dir = home.join(".local").join("bin");
        let uv_tool_dir = home.join(".local").join("share").join("uv").join("tools");
        let custom_dir = home.join("custom-tools");
        fs::create_dir_all(&bin_dir).unwrap();
        fs::create_dir_all(&uv_tool_dir).unwrap();
        fs::create_dir_all(&custom_dir).unwrap();

        let uv_target = uv_tool_dir.join("managed-uv-tool");
        let custom_target = custom_dir.join("real-custom-bin");
        fs::write(&uv_target, "#!/bin/sh\necho uv\n").unwrap();
        fs::write(&custom_target, "#!/bin/sh\necho custom\n").unwrap();
        fs::set_permissions(&uv_target, fs::Permissions::from_mode(0o755)).unwrap();
        fs::set_permissions(&custom_target, fs::Permissions::from_mode(0o755)).unwrap();

        symlink(&uv_target, bin_dir.join("managed-uv-tool")).unwrap();
        symlink(&custom_target, bin_dir.join("my-link")).unwrap();

        let bins = PathBinaryCollector::collect_from_dir(&bin_dir, &home, &HashSet::new());
        assert_eq!(bins.len(), 1);
        assert_eq!(bins[0].name, "my-link");
        assert_eq!(
            bins[0].metadata.get("symlink_target").map(String::as_str),
            Some("~/custom-tools/real-custom-bin")
        );

        let _ = fs::remove_dir_all(&home);
    }
}
