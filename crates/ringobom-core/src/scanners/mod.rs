use std::path::Path;
use std::str::FromStr;

use anyhow::Result;
use serde::Deserialize;

use crate::collectors::{CommandError, CommandRunner};
use crate::model::{AuditFinding, Severity};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScanOutcome {
    Findings(Vec<AuditFinding>),
    ScannerNotInstalled,
    ProjectError(String),
}

#[derive(Debug, Deserialize)]
struct TrivyReport {
    #[serde(default, rename = "Results")]
    results: Vec<TrivyResult>,
}

#[derive(Debug, Deserialize)]
struct TrivyResult {
    #[serde(default, rename = "Target")]
    target: String,
    #[serde(default, rename = "Vulnerabilities")]
    vulnerabilities: Option<Vec<TrivyVuln>>,
}

#[derive(Debug, Deserialize)]
struct TrivyVuln {
    #[serde(rename = "VulnerabilityID")]
    vulnerability_id: String,
    #[serde(rename = "PkgName")]
    pkg_name: String,
    #[serde(default, rename = "InstalledVersion")]
    installed_version: String,
    #[serde(default, rename = "FixedVersion")]
    fixed_version: Option<String>,
    #[serde(default, rename = "Severity")]
    severity: String,
}

#[derive(Debug, Deserialize)]
struct OsvReport {
    #[serde(default)]
    results: Vec<OsvResult>,
}

#[derive(Debug, Deserialize)]
struct OsvResult {
    #[serde(default)]
    source: Option<OsvSource>,
    #[serde(default)]
    packages: Vec<OsvPackageGroup>,
}

#[derive(Debug, Deserialize)]
struct OsvSource {
    #[serde(default)]
    path: String,
}

#[derive(Debug, Deserialize)]
struct OsvPackageGroup {
    #[serde(default)]
    package: Option<OsvPackage>,
    #[serde(default)]
    vulnerabilities: Vec<OsvVuln>,
}

#[derive(Debug, Deserialize)]
struct OsvPackage {
    #[serde(default)]
    name: String,
    #[serde(default)]
    version: String,
}

#[derive(Debug, Deserialize)]
struct OsvVuln {
    id: String,
    #[serde(default)]
    database_specific: Option<serde_json::Value>,
    #[serde(default)]
    summary: Option<String>,
}

pub fn parse_severity_strict(s: &str) -> Result<Severity> {
    Severity::from_str(s)
}

pub fn parse_severity_lossy(s: &str) -> Severity {
    Severity::from_str(s).unwrap_or(Severity::Info)
}

pub fn parse_trivy_json(
    raw: &str,
    project_name: &str,
    min_severity: Severity,
) -> Result<Vec<AuditFinding>> {
    let report: TrivyReport = serde_json::from_str(raw)?;
    let mut findings = Vec::new();

    for res in report.results {
        for vuln in res.vulnerabilities.unwrap_or_default() {
            let sev = parse_severity_lossy(&vuln.severity);
            if !sev.meets_threshold(min_severity) {
                continue;
            }
            let fix = vuln
                .fixed_version
                .as_deref()
                .filter(|v| !v.is_empty())
                .map(|v| format!("Upgrade {} to {}", vuln.pkg_name, v));
            findings.push(AuditFinding {
                rule_id: format!("cve:{}", vuln.vulnerability_id),
                severity: sev,
                category: "vulnerability".to_string(),
                target: format!("{project_name}:{} ({})", vuln.pkg_name, res.target),
                message: format!(
                    "{} in {} {} ({})",
                    vuln.vulnerability_id, vuln.pkg_name, vuln.installed_version, vuln.severity
                ),
                remediation: fix,
            });
        }
    }

    Ok(findings)
}

pub fn parse_osv_json(
    raw: &str,
    project_name: &str,
    min_severity: Severity,
) -> Result<Vec<AuditFinding>> {
    let report: OsvReport = serde_json::from_str(raw)?;
    let mut findings = Vec::new();

    for res in report.results {
        let source_path = res
            .source
            .as_ref()
            .map(|s| s.path.as_str())
            .unwrap_or("lockfile");
        for group in res.packages {
            let pkg_name = group
                .package
                .as_ref()
                .map(|p| p.name.as_str())
                .unwrap_or("unknown");
            let pkg_ver = group
                .package
                .as_ref()
                .map(|p| p.version.as_str())
                .unwrap_or("");
            for vuln in group.vulnerabilities {
                let sev_str = vuln
                    .database_specific
                    .as_ref()
                    .and_then(|d| d.get("severity"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("HIGH");
                let sev = parse_severity_lossy(sev_str);
                if !sev.meets_threshold(min_severity) {
                    continue;
                }
                let detail = vuln.summary.as_deref().unwrap_or(sev_str);
                findings.push(AuditFinding {
                    rule_id: format!("cve:{}", vuln.id),
                    severity: sev,
                    category: "vulnerability".to_string(),
                    target: format!("{project_name}:{pkg_name} ({source_path})"),
                    message: format!("{} in {} {} ({detail})", vuln.id, pkg_name, pkg_ver),
                    remediation: Some(format!("Upgrade {pkg_name} to a patched version")),
                });
            }
        }
    }

    Ok(findings)
}

/// Runs `trivy fs` (preferred) or falls back to `osv-scanner` when `trivy` is not installed.
/// Distinguishes missing scanner binaries from per-project execution or parse errors.
pub fn scan_project_cves(
    runner: &dyn CommandRunner,
    project_name: &str,
    project_dir: &Path,
    min_severity: Severity,
) -> ScanOutcome {
    let path_str = project_dir.to_string_lossy();

    match runner.run(
        "trivy",
        &[
            "fs",
            "--format",
            "json",
            "--scanners",
            "vuln",
            "--quiet",
            &path_str,
        ],
    ) {
        Ok(out) if out.success() => {
            return match parse_trivy_json(&out.stdout, project_name, min_severity) {
                Ok(findings) => ScanOutcome::Findings(findings),
                Err(e) => ScanOutcome::ProjectError(format!(
                    "failed to parse trivy output for {project_name}: {e}"
                )),
            };
        }
        Ok(out) => {
            return ScanOutcome::ProjectError(format!(
                "trivy failed for {project_name} (status {})",
                out.status_code
            ));
        }
        Err(CommandError::NotFound) => {
            // Fall through to osv-scanner fallback.
        }
        Err(err) => {
            return ScanOutcome::ProjectError(format!("trivy error for {project_name}: {err}"));
        }
    }

    match runner.run("osv-scanner", &["--format", "json", "-r", &path_str]) {
        Ok(out)
            if !out.stdout.trim().is_empty() && (out.status_code == 0 || out.status_code == 1) =>
        {
            match parse_osv_json(&out.stdout, project_name, min_severity) {
                Ok(findings) => ScanOutcome::Findings(findings),
                Err(e) => ScanOutcome::ProjectError(format!(
                    "failed to parse osv-scanner output for {project_name}: {e}"
                )),
            }
        }
        Ok(out) if out.success() => ScanOutcome::Findings(Vec::new()),
        Ok(out) => ScanOutcome::ProjectError(format!(
            "osv-scanner failed for {project_name} (status {})",
            out.status_code
        )),
        Err(CommandError::NotFound) => ScanOutcome::ScannerNotInstalled,
        Err(err) => {
            ScanOutcome::ProjectError(format!("osv-scanner error for {project_name}: {err}"))
        }
    }
}

fn is_safe_image_ref(image_ref: &str) -> bool {
    if image_ref.is_empty() || image_ref.starts_with('-') {
        return false;
    }
    !image_ref
        .chars()
        .any(|c| c.is_whitespace() || c.is_control())
}

/// Scans a local Docker or Podman container image for CVEs using `trivy image`.
/// Passes `--image-src <docker|podman>` so Trivy inspects local runtime storage without pulling,
/// and separates the image reference with `--` to prevent CLI flag injection.
pub fn scan_container_image_cves(
    runner: &dyn CommandRunner,
    image_ref: &str,
    image_src: &str,
    min_severity: Severity,
) -> ScanOutcome {
    if !matches!(image_src, "docker" | "podman") {
        return ScanOutcome::ProjectError(format!(
            "unsupported container image source '{image_src}'; skipping trivy image scan"
        ));
    }
    if !is_safe_image_ref(image_ref) {
        return ScanOutcome::ProjectError(
            "rejected unsafe container image reference for trivy image scan".to_string(),
        );
    }

    match runner.run(
        "trivy",
        &[
            "image",
            "--format",
            "json",
            "--scanners",
            "vuln",
            "--quiet",
            "--image-src",
            image_src,
            "--",
            image_ref,
        ],
    ) {
        Ok(out) if out.success() => match parse_trivy_json(&out.stdout, image_ref, min_severity) {
            Ok(findings) => ScanOutcome::Findings(findings),
            Err(e) => ScanOutcome::ProjectError(format!(
                "failed to parse trivy image output for {image_ref}: {e}"
            )),
        },
        Ok(out) => ScanOutcome::ProjectError(format!(
            "trivy image failed for {image_ref} (status {})",
            out.status_code
        )),
        Err(CommandError::NotFound) => ScanOutcome::ScannerNotInstalled,
        Err(err) => ScanOutcome::ProjectError(format!("trivy image error for {image_ref}: {err}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::collectors::CommandOutput;

    struct FallbackRunner;

    impl CommandRunner for FallbackRunner {
        fn run(
            &self,
            program: &str,
            _args: &[&str],
        ) -> std::result::Result<CommandOutput, CommandError> {
            match program {
                "trivy" => Err(CommandError::NotFound),
                "osv-scanner" => Ok(CommandOutput {
                    status_code: 1,
                    stdout: r#"{
                      "results": [{
                        "source": { "path": "uv.lock" },
                        "packages": [{
                          "package": { "name": "urllib3", "version": "2.0.0" },
                          "vulnerabilities": [{
                            "id": "GHSA-demo-1234",
                            "database_specific": { "severity": "HIGH" },
                            "summary": "Header leak"
                          }]
                        }]
                      }]
                    }"#
                    .to_string(),
                    stderr: String::new(),
                }),
                _ => Err(CommandError::NotFound),
            }
        }
    }

    #[test]
    fn parses_trivy_high_and_filters_low() {
        let sample = r#"{
          "Results": [
            {
              "Target": "uv.lock",
              "Vulnerabilities": [
                {
                  "VulnerabilityID": "CVE-2026-0001",
                  "PkgName": "requests",
                  "InstalledVersion": "2.31.0",
                  "FixedVersion": "2.32.3",
                  "Severity": "HIGH"
                },
                {
                  "VulnerabilityID": "CVE-2026-0002",
                  "PkgName": "demo",
                  "InstalledVersion": "0.1.0",
                  "Severity": "LOW"
                }
              ]
            }
          ]
        }"#;

        let findings = parse_trivy_json(sample, "sample-app", Severity::High).unwrap();
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, "cve:CVE-2026-0001");
        assert_eq!(findings[0].severity, Severity::High);
    }

    #[test]
    fn falls_back_to_osv_scanner_when_trivy_missing() {
        let outcome = scan_project_cves(
            &FallbackRunner,
            "sample-app",
            Path::new("/tmp/sample-app"),
            Severity::High,
        );
        match outcome {
            ScanOutcome::Findings(findings) => {
                assert_eq!(findings.len(), 1);
                assert_eq!(findings[0].rule_id, "cve:GHSA-demo-1234");
            }
            other => panic!("expected Findings, got {other:?}"),
        }
    }

    #[test]
    fn scans_docker_and_podman_images_with_image_src_flag() {
        struct ImageTrivyRunner;
        impl CommandRunner for ImageTrivyRunner {
            fn run(
                &self,
                program: &str,
                args: &[&str],
            ) -> std::result::Result<CommandOutput, CommandError> {
                assert_eq!(program, "trivy");
                assert_eq!(args[0], "image");
                let src_idx = args.iter().position(|a| *a == "--image-src").unwrap();
                let src = args[src_idx + 1];
                let target_pkg = if src == "podman" { "openssl" } else { "musl" };
                Ok(CommandOutput {
                    status_code: 0,
                    stdout: format!(
                        r#"{{"Results":[{{"Target":"alpine 3.19","Vulnerabilities":[{{"VulnerabilityID":"CVE-2026-9999","PkgName":"{target_pkg}","InstalledVersion":"1.0","FixedVersion":"1.1","Severity":"CRITICAL"}}]}}]}}"#
                    ),
                    stderr: String::new(),
                })
            }
        }

        let docker_res = scan_container_image_cves(
            &ImageTrivyRunner,
            "postgres:16-alpine",
            "docker",
            Severity::High,
        );
        match docker_res {
            ScanOutcome::Findings(f) => {
                assert_eq!(f.len(), 1);
                assert_eq!(f[0].rule_id, "cve:CVE-2026-9999");
                assert!(f[0].target.starts_with("postgres:16-alpine:musl"));
            }
            other => panic!("expected Findings, got {other:?}"),
        }

        let podman_res =
            scan_container_image_cves(&ImageTrivyRunner, "alpine:3.19", "podman", Severity::High);
        match podman_res {
            ScanOutcome::Findings(f) => {
                assert_eq!(f.len(), 1);
                assert!(f[0].target.starts_with("alpine:3.19:openssl"));
            }
            other => panic!("expected Findings, got {other:?}"),
        }
    }
}
