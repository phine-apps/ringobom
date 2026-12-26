## MODIFIED Requirements

### Requirement: On-Demand CycloneDX JSON Export
`cli-and-export` SHALL convert `snapshot.json` into a CycloneDX 1.6 JSON document (`bomFormat: "CycloneDX"`, `specVersion: "1.6"`). Applications and packages SHALL be emitted under `components[]` (with `ComponentKind::ContainerImage` mapped to `type: "container"` and image digest/ID properties when present), and MCP servers SHALL be emitted under top-level `services[]`.

#### Scenario: Exporting a Container Image Component in CycloneDX 1.6
- **GIVEN** a `snapshot.json` containing a `ComponentKind::ContainerImage` (`postgres`, `version = "16-alpine"`, `source = Docker`)
- **WHEN** `ringobom export snapshot.json --format cyclonedx` is executed
- **THEN** `components[]` includes `postgres` with `type: "container"`, `version: "16-alpine"`, and `ringobom:source = "Docker"`

## ADDED Requirements

### Requirement: CLI Filtering and Markdown Rendering for Container Images
`ringobom list` SHALL accept `--kind image` (alias `container-image`) and `--source docker|podman`, and `INVENTORY.md` SHALL render a dedicated `## Container Images` table whenever container images are present in the snapshot.

#### Scenario: Listing Container Images via CLI
- **GIVEN** a `snapshot.json` containing Docker and Podman container images alongside OS apps
- **WHEN** `ringobom list snapshot.json --kind image --source docker` is executed
- **THEN** only Docker container images are displayed and the command exits with code `0`
