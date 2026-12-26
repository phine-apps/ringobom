## ADDED Requirements

### Requirement: Container Image Component Classification
`ringobom-core` SHALL support local container images inside the unified `Component` model via `ComponentKind::ContainerImage` (`container_image`) and `InstallSource::Docker` (`docker`) / `InstallSource::Podman` (`podman`) while preserving `schema_version = 1` and backward compatibility with existing snapshots.

#### Scenario: Preserving Unique Identity Across Multiple Tags and Dangling Images
- **GIVEN** two Docker images `postgres:15-alpine` and `postgres:16-alpine` plus two dangling images with distinct `image_id` digests
- **WHEN** `Snapshot::normalize()` and `Component::entity_id()` are executed
- **THEN** all four images remain distinct, deterministically ordered, and carry unique canonical `entity_id` values

### Requirement: Static Container Image Hygiene Audit Rules
`ringobom-core::audit` SHALL evaluate static offline rules on `ComponentKind::ContainerImage` entries, emitting `container:unpinned_tag` (`Medium`, `category = "container"`) for `:latest` tags and `container:dangling_image` (`Low`, `category = "container"`) for dangling untagged images, and resolving container finding targets back to the matching component's canonical `entity_id`.

#### Scenario: Flagging Latest Tag and Dangling Container Images
- **GIVEN** a `Snapshot` containing `nginx:latest` and a dangling image (`dangling = "true"`)
- **WHEN** `run_static_audit()` and `filter_findings()` are executed
- **THEN** `container:unpinned_tag` (`Medium`) and `container:dangling_image` (`Low`) are emitted and each resolves `target_entity_id` to its corresponding `Component::entity_id()`
