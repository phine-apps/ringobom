# Tasks: Container Image Inventory (Docker & Podman)

## 1. Core Model
- [x] Add `ComponentKind::ContainerImage` and `InstallSource::{Docker, Podman}` with `sort_rank`, `as_slug`, and `FromStr` in `crates/ringobom-core/src/model.rs`

## 2. Container Image Collector
- [x] Implement `ContainerImageCollector` in `crates/ringobom-core/src/collectors/container_image.rs` supporting Docker NDJSON and Podman JSON array output, registry-port reference parsing, dangling images, and graceful runtime/daemon skip handling
- [x] Register `ContainerImageCollector` in `crates/ringobom-core/src/collectors/mod.rs`, `run_scan_with_options`, and `run_component_scan_with_runner` in `crates/ringobom-core/src/lib.rs`

## 3. Static Audit & Trivy Image CVE Scanning
- [x] Add `container:unpinned_tag` and `container:dangling_image` rules and container target resolution in `crates/ringobom-core/src/audit.rs`
- [x] Add `scan_container_image_cves` (`trivy image --image-src <docker|podman>`) in `crates/ringobom-core/src/scanners/mod.rs` and wire it under `config.with_cve` in `crates/ringobom-core/src/lib.rs`

## 4. Exporters, CLI & Web UI
- [x] Map `ComponentKind::ContainerImage` to CycloneDX `type: "container"` with digest/ID properties in `crates/ringobom-core/src/export/cyclonedx.rs`
- [x] Render `## Container Images` table in `crates/ringobom-core/src/export/markdown.rs`
- [x] Add `--kind image` and `--source docker|podman` to `crates/ringobom-cli/src/main.rs`
- [x] Add `Container Image`, `Docker`, and `Podman` filter options to `crates/ringobom-web/assets/views/components.js`

## 5. Tests, Verification & Spec Sync
- [x] Add unit and integration tests for Docker/Podman parsing, audit rules, Trivy image scanning, CycloneDX/Markdown export, CLI filtering, and Web UI API filtering
- [ ] Run `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, and `cargo test --workspace` (pending local Rust toolchain execution)
- [ ] Sync delta specs to `openspec/specs/` and archive the change directory after verification passes
