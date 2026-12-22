use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::Result;

use crate::collectors::{Collector, CollectorContext, CommandError};
use crate::model::{PkgReceipt, Snapshot};

pub struct PkgReceiptCollector;

fn read_receipt_metadata(receipts_dir: &Path, pkg_id: &str) -> (Option<String>, Option<i64>) {
    let plist_path = receipts_dir.join(format!("{pkg_id}.plist"));
    let Ok(val) = plist::Value::from_file(&plist_path) else {
        return (None, None);
    };
    let Some(dict) = val.as_dictionary() else {
        return (None, None);
    };
    let version = dict
        .get("PackageVersion")
        .and_then(|v| v.as_string())
        .map(ToString::to_string);
    let install_time = dict.get("InstallDate").and_then(|v| {
        if let Some(date) = v.as_date() {
            let st: SystemTime = date.into();
            st.duration_since(UNIX_EPOCH)
                .ok()
                .map(|dur| dur.as_secs() as i64)
        } else {
            v.as_signed_integer()
        }
    });
    (version, install_time)
}

impl PkgReceiptCollector {
    pub fn parse_pkgutil_output(stdout: &str, receipts_dir: &Path) -> Vec<PkgReceipt> {
        let mut receipts = Vec::new();
        for line in stdout.lines() {
            let pkg_id = line.trim();
            if pkg_id.is_empty() || pkg_id.starts_with("com.apple.") {
                continue;
            }
            let (version, install_time) = read_receipt_metadata(receipts_dir, pkg_id);
            receipts.push(PkgReceipt {
                package_id: pkg_id.to_string(),
                version,
                install_time,
            });
        }
        receipts
    }
}

impl Collector for PkgReceiptCollector {
    fn name(&self) -> &'static str {
        "pkg_receipts"
    }

    fn collect(&self, ctx: &CollectorContext<'_>, snapshot: &mut Snapshot) -> Result<()> {
        let output = match ctx.runner.run("pkgutil", &["--pkgs"]) {
            Ok(out) => out,
            Err(CommandError::NotFound) => {
                snapshot
                    .warnings
                    .push("pkgutil not found; skipping macOS .pkg receipts".to_string());
                return Ok(());
            }
            Err(err) => {
                snapshot.warnings.push(format!(
                    "pkgutil failed ({err}); skipping macOS .pkg receipts"
                ));
                return Ok(());
            }
        };

        if !output.success() {
            snapshot.warnings.push(format!(
                "pkgutil --pkgs exited with status {}; skipping",
                output.status_code
            ));
            return Ok(());
        }

        let receipts = Self::parse_pkgutil_output(&output.stdout, Path::new("/var/db/receipts"));
        snapshot.pkg_receipts.extend(receipts);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::DateTime;
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn unique_temp_dir(prefix: &str) -> PathBuf {
        static COUNTER: AtomicUsize = AtomicUsize::new(0);
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!("{prefix}_{}_{}", std::process::id(), id))
    }

    #[test]
    fn filters_apple_packages_and_reads_macos_date_and_integer_plist() {
        let tmp = unique_temp_dir("ringobom_test_pkg_receipts");
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();

        let plist_date_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>PackageVersion</key><string>6.2.1</string>
  <key>InstallDate</key><date>2026-12-20T02:29:49Z</date>
</dict>
</plist>"#;
        fs::write(tmp.join("us.zoom.pkg.videomeeting.plist"), plist_date_xml).unwrap();

        let plist_int_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>PackageVersion</key><string>1.0.0</string>
  <key>InstallDate</key><integer>1730000000</integer>
</dict>
</plist>"#;
        fs::write(tmp.join("com.vendor.intdate.plist"), plist_int_xml).unwrap();

        let stdout =
            "com.apple.pkg.Core\nus.zoom.pkg.videomeeting\ncom.vendor.intdate\ncom.vendor.driver\n";
        let receipts = PkgReceiptCollector::parse_pkgutil_output(stdout, &tmp);
        assert_eq!(receipts.len(), 3);

        let expected_ts = DateTime::parse_from_rfc3339("2026-12-20T02:29:49Z")
            .unwrap()
            .timestamp();
        assert_eq!(receipts[0].package_id, "us.zoom.pkg.videomeeting");
        assert_eq!(receipts[0].version.as_deref(), Some("6.2.1"));
        assert_eq!(receipts[0].install_time, Some(expected_ts));

        assert_eq!(receipts[1].package_id, "com.vendor.intdate");
        assert_eq!(receipts[1].install_time, Some(1730000000));

        assert_eq!(receipts[2].package_id, "com.vendor.driver");
        assert_eq!(receipts[2].version, None);

        let _ = fs::remove_dir_all(&tmp);
    }
}
