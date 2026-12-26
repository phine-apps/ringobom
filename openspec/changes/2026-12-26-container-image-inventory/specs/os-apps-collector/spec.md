## ADDED Requirements

### Requirement: Read-Only Local Container Image Collection (Docker and Podman)
`os-apps-collector` SHALL provide `ContainerImageCollector` (`container_images`) to collect local container images from Docker (`docker images --no-trunc --digests --format {{json .}}`) and Podman (`podman images --no-trunc --digests --format json`) via `CommandRunner` without modifying container state or performing network calls. When a runtime binary is missing or its daemon is unreachable, the collector SHALL skip that runtime gracefully without failing the scan.

#### Scenario: Collecting Docker and Podman Images Offline
- **GIVEN** `CommandRunner` returns NDJSON from `docker images` (`postgres:16-alpine`, `nginx:latest`, and a dangling `<none>:<none>` image) and JSON array output from `podman images` (`localhost:5000/demo/app:1.2.0`)
- **WHEN** `ContainerImageCollector` runs
- **THEN** all four images are added as `ComponentKind::ContainerImage` with `InstallSource::Docker` or `InstallSource::Podman`, accurate repository/tag parsing, and deterministic metadata (`image_id`, `digest`, `size`, `runtime`)

#### Scenario: Graceful Skip When Neither Docker Nor Podman Is Available
- **GIVEN** both `docker` and `podman` return `CommandError::NotFound`
- **WHEN** `ContainerImageCollector` runs
- **THEN** the scan succeeds, zero container image components are added, and a single skip warning is recorded in `snapshot.warnings` and `snapshot.coverage`

#### Scenario: No Spurious Warning When Only One Runtime Is Installed
- **GIVEN** `docker images` succeeds and `podman` returns `CommandError::NotFound`
- **WHEN** `ContainerImageCollector` runs
- **THEN** Docker images are collected and no warning is emitted for the absent `podman` binary
