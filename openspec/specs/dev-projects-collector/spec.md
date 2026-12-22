## Requirements

### Requirement: Automatic Discovery of Developer Projects and Lockfiles
`dev-projects-collector` SHALL recursively scan configured project roots (default: `~/apps`) to discover repositories containing lockfiles such as `uv.lock`, `package-lock.json`, `pnpm-lock.yaml`, `Cargo.lock`, and `go.sum`. Build and cache directories including `.git`, `node_modules`, `.venv`, and `target` MUST be excluded from traversal.

#### Scenario: Detecting a Python (uv) Project
- **GIVEN** `sample-app/pyproject.toml`, `sample-app/uv.lock`, and `.venv/` exist under a project root
- **WHEN** the project collector runs
- **THEN** `sample-app` is detected as a single `ecosystem = python-uv` project and `.venv/` is not traversed

### Requirement: Global Developer Toolchain Collection
`dev-projects-collector` SHALL collect globally installed developer tools (`uv tool list`, `npm list -g --depth=0 --json`, `cargo install --list`) and skip missing toolchains gracefully without failing the scan.

#### Scenario: Collecting uv Global Tools
- **GIVEN** `uv` is installed with global tools present
- **WHEN** the global developer tool collector runs
- **THEN** each global tool is recorded with `category = global_cli` under package manager `uv`

### Requirement: Optional External CVE Scanner Integration
`dev-projects-collector` SHALL invoke `trivy` (or fall back to `osv-scanner`) when `--with-cve` is enabled, normalizing vulnerabilities (default: `HIGH` and `CRITICAL`) found in discovered project lockfiles into `AuditFinding` entries. When neither scanner is installed, it SHALL emit a warning and complete the inventory scan normally.

#### Scenario: Integrating Trivy Vulnerability Results
- **GIVEN** `trivy` is available and returns JSON containing one `HIGH` vulnerability for a project's `uv.lock`
- **WHEN** a scan runs with `--with-cve`
- **THEN** an `AuditFinding` including the project name, package name, CVE ID, and fixed version is added to the snapshot
