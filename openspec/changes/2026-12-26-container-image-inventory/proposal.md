# Proposal: Container Image Inventory (Docker & Podman) with Trivy CVE Scanning

## Problem Statement

macOS developers frequently rely on local container images (via Docker Desktop, OrbStack, Colima, or Podman) for databases, build toolchains, and local services. Today, `ringobom` inventories OS apps, Homebrew packages, global CLIs, unmanaged binaries, dev projects, and AI agent configurations, but leaves local container images as an inventory and security blind spot.

## Proposed Change

Extend `ringobom` to inventory local Docker and Podman container images using the existing unified `Component` model (`ComponentKind::ContainerImage` with `InstallSource::Docker` and `InstallSource::Podman`), while preserving strict read-only, offline-by-default, deterministic behavior:

1. **Unified Core Model**: Add `ComponentKind::ContainerImage` and `InstallSource::Docker` / `InstallSource::Podman` without breaking `schema_version = 1` compatibility. Store image reference/ID in `source_path`, tag in `version`, and image metadata (`image_id`, `digest`, `size`, `created_at`, `dangling`, `runtime`) in `metadata`.
2. **Container Image Collector**: Add `ContainerImageCollector` (`container_images`) invoking `docker images --no-trunc --digests --format {{json .}}` and `podman images --no-trunc --digests --format json` via `CommandRunner`. Missing runtimes or unreachable daemons degrade gracefully without failing scans.
3. **Static Audit Rules**: Flag mutable `:latest` tags (`container:unpinned_tag`, Medium) and dangling untagged images (`container:dangling_image`, Low) in static offline audits.
4. **Opt-In CVE Scanning (`--with-cve`)**: Extend `scanners` to scan collected Docker/Podman images locally via `trivy image --format json --scanners vuln --quiet --image-src <docker|podman> <ref>` when `--with-cve` is enabled.
5. **CLI, Export & Web UI**: Expose `--kind image` and `--source docker|podman` in `ringobom list`, emit CycloneDX 1.6 `type: "container"` components, render a `## Container Images` table in `INVENTORY.md`, and add filter options in `ringobom-web`.

## Affected Capabilities

- `core-model`
- `os-apps-collector`
- `dev-projects-collector`
- `cli-and-export`
- `web-ui`

## Out of Scope

- Inspecting running containers, volumes, networks, or remote container registries (online update checks for container tags remain `unknown`).
- Executing `docker pull` or mutating local container storage.
