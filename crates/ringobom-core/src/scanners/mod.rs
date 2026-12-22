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
}
