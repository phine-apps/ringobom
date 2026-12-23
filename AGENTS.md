# AGENTS.md

Instructions for AI coding agents working in the `ringobom` repository.

## 1. Spec-Driven Development (`openspec/`) — Required

This repository manages all proposals, designs, tasks, and specifications under `openspec/` (rules defined in `openspec/config.yaml`).

- **Do NOT create separate spec/plan directories** (such as `docs/superpowers/` or `docs/plans/`). Always use `openspec/`.
- **Before implementing any feature or behavioral change**:
  1. Read the relevant canonical specs under `openspec/specs/<capability>/spec.md`.
  2. Create a change directory `openspec/changes/YYYY-MM-DD-<slug>/` with:
     - `.openspec.yaml` (`schema: spec-driven`, `created: YYYY-MM-DD`)
     - `proposal.md` (concise, under 400 words; list affected capabilities explicitly)
     - `design.md` (architecture, trade-offs, and rejected alternatives)
     - `specs/<capability>/spec.md` (use `## ADDED Requirements` / `## MODIFIED Requirements` / `## REMOVED Requirements`, `SHALL`/`MUST`/`SHOULD`, and `#### Scenario:` with `**GIVEN**`/`**WHEN**`/`**THEN**`)
     - `tasks.md` (ordered from core model -> collectors/logic -> CLI -> tests)
  3. Write OpenSpec documents in English per `openspec/config.yaml`.
- **After implementation and verification**:
  1. Sync delta requirements and scenarios into `openspec/specs/<capability>/spec.md` (and `README.md` if CLI usage changed).
  2. Mark all items in `tasks.md` as `[x]` and move the change directory to `openspec/changes/archive/YYYY-MM-DD-<slug>/`.
- If the `openspec` CLI is not installed in the current environment, maintain the same directory structure and Markdown conventions manually.

## 2. Architecture Boundaries

- `crates/ringobom-core`: Pure library crate with **zero CLI (`clap`) or stdout coupling**, so future UIs (local Web UI or Tauri) can call it directly. All collectors, query/filtering, update checks, auditing, diffing, redaction, and exporters belong here.
- `crates/ringobom-cli`: Thin `clap`-based CLI wrapper handling argument parsing, exit codes, and stdout/stderr presentation only.

## 3. Core Safety & Determinism Invariants

- **Read-only & offline by default**: Never modify host system state, never execute discovered unmanaged binaries or `stdio` MCP servers, and perform network calls only behind explicit opt-in flags (e.g., `--with-cve`, `--check-updates`).
- **Parse-time secret redaction**: Discard secret values at parse time; store only key names and presence flags. Never leak credentials in serialized files or `stderr` warnings.
- **Path normalization**: Normalize user home directory paths to `~` in persisted outputs and warnings. Never commit local filesystem absolute paths.
- **Deterministic output**: Keep `snapshot.json` and `INVENTORY.md` deterministically sorted via `Snapshot::normalize()`.
- **Testable offline**: Abstract external processes and network calls behind traits (`CommandRunner`, `HttpClient`) and test with temporary fixtures so `cargo test --workspace` passes identically offline on macOS and Linux CI.

## 4. Verification Before Completion

Run and pass all checks before claiming work is complete or committing:

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```
