# Design: Container Image Inventory (Docker & Podman)

## Architecture Overview

All container collection, parsing, static auditing, Trivy image scanning, and CycloneDX/Markdown rendering live inside `crates/ringobom-core`, keeping `crates/ringobom-cli` and `crates/ringobom-web` thin consumers.

### 1. Model Representation (Option A — Unified `Component`)

We extend existing enums rather than adding a new top-level `Snapshot` collection:
- `ComponentKind::ContainerImage` (slug: `container_image`, CLI aliases: `image`, `container-image`, `container`, `docker`, sort rank: `5`)
- `InstallSource::Docker` (slug: `docker`) and `InstallSource::Podman` (slug: `podman`)

Field mapping for a collected container image:
- `name`: Repository name (e.g., `postgres`, `ghcr.io/org/app`, or `<none>` for dangling images).
- `version`: Tag string (e.g., `16-alpine`, `latest`), or `None` when untagged (`<none>`).
- `source_path`: Canonical unique image identifier within the runtime:
  - Tagged image: `<repository>:<tag>` (e.g., `postgres:16-alpine`).
  - Digest-only image (repository present, tag `<none>`): `<repository>@<digest>` (falling back to `image_id`).
  - Dangling image (`<none>:<none>`): full `image_id` (e.g., `sha256:...`).
- `metadata`: Deterministic `BTreeMap` entries: `runtime`, `image_id`, optional `digest`, optional `size`, optional `created_at`, and `dangling = "true"` when untagged/unnamed.

Using `source_path` as the canonical image reference ensures:
- Multiple tags of the same repository (e.g., `postgres:15` and `postgres:16`) and multiple dangling images never collide in `Component::entity_id()`, `Snapshot::normalize()`, or `diff_snapshots()`.
- `audit::resolve_finding_target_id()` resolves both static container findings and Trivy image CVE findings back to the exact `Component::entity_id()`.

### 2. Collector Design (`collectors/container_image.rs`)

`ContainerImageCollector` runs in both `run_scan_with_options` and `run_component_scan_with_runner` so `ringobom list --kind image` works with or without a snapshot file:
- **Docker**: `docker images --no-trunc --digests --format {{json .}}` (newline-delimited JSON objects).
- **Podman**: `podman images --no-trunc --digests --format json` (JSON array; expands multi-tag `Names`/`RepoTags` entries into individual `Component` entries, handling registry port colons such as `localhost:5000/app:1.0`).
- **Graceful Degradation**:
  - If one runtime is installed and the other returns `CommandError::NotFound`, no noisy warning is emitted for the absent runtime.
  - If neither `docker` nor `podman` is installed, a single warning is recorded (`neither docker nor podman found; skipped container image collection`).
  - If a runtime binary exists but its daemon is stopped/unreachable (non-zero exit or timeout), a sanitized warning is recorded and the scan continues.

### 3. Static Audit & Trivy Image CVE Scanning

- **Static Audit (`audit.rs`)**:
  - `container:unpinned_tag` (`Severity::Medium`, `category = "container"`): emitted when `version == Some("latest")`.
  - `container:dangling_image` (`Severity::Low`, `category = "container"`): emitted when `metadata["dangling"] == "true"`.
- **Opt-In CVE Scanning (`scanners/mod.rs` + `lib.rs`)**:
  - When `config.with_cve` is `true`, each collected `ContainerImage` is scanned via:
    `trivy image --format json --scanners vuln --quiet --image-src <docker|podman> <ref>`
  - Passing `--image-src <docker|podman>` restricts Trivy to the local runtime storage and avoids unintended remote pulls.
  - Reuses `parse_trivy_json()` with `target = "<image_ref>:<pkg> (<trivy_target>)"`.
  - Missing `trivy` emits a single warning and skips remaining image CVE scans cleanly.

### 4. Trade-Offs and Rejected Alternatives

- **Rejected: Dedicated `Snapshot.container_images` struct/vector (Option B)**. While strongly typed fields (`repository`, `tag`, `digest`, `size_bytes`) are clean in isolation, Option B would duplicate filtering, sorting, diffing, search, CycloneDX mapping, CLI table rendering, and Web UI views across all three crates. Option A gives immediate integration with `ringobom list`, `diff`, `search`, `export`, and Web UI Components with zero schema-version bump.
- **Rejected: Direct Docker socket HTTP API calls**. Using `CommandRunner` keeps the library free of Unix-socket HTTP dependencies, automatically respects `DOCKER_HOST` / contexts (Docker Desktop, OrbStack, Colima) and Podman machines, and stays 100% unit-testable offline via mock `CommandRunner`.
