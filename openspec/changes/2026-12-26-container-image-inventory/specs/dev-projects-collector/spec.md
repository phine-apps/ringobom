## ADDED Requirements

### Requirement: Optional Trivy Vulnerability Scanning for Container Images
When `--with-cve` is enabled, `dev-projects-collector` (`ringobom-core::scanners`) SHALL scan collected `ComponentKind::ContainerImage` entries using `trivy image --format json --scanners vuln --quiet --image-src <docker|podman> <image_ref>`, normalizing matching vulnerabilities (at or above `cve_min_severity`) into `AuditFinding` entries with `category = "vulnerability"` and `rule_id = "cve:<ID>"`. When `trivy` is not installed, it SHALL emit a warning and complete the scan normally.

#### Scenario: Scanning a Local Docker Image with Trivy
- **GIVEN** a collected Docker image `postgres:16-alpine` and `trivy image --format json --scanners vuln --quiet --image-src docker postgres:16-alpine` returns one `HIGH` CVE
- **WHEN** a scan runs with `config.with_cve = true`
- **THEN** an `AuditFinding` with `rule_id = "cve:<ID>"`, `category = "vulnerability"`, and a target referencing `postgres:16-alpine` is added to the snapshot

#### Scenario: Scanning a Local Podman Image with Trivy
- **GIVEN** a collected Podman image `alpine:3.19` and `trivy image --format json --scanners vuln --quiet --image-src podman alpine:3.19` returns one `CRITICAL` CVE
- **WHEN** a scan runs with `config.with_cve = true`
- **THEN** the `CRITICAL` vulnerability finding is recorded with `--image-src podman` used for the scan
