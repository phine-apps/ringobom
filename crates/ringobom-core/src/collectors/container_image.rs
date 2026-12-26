use std::collections::BTreeMap;
use std::path::Path;

use anyhow::Result;
use serde::Deserialize;

use crate::collectors::{Collector, CollectorContext, CommandError};
use crate::model::{Component, ComponentKind, InstallSource, Snapshot};
use crate::redact::{normalize_home_path, redact_arg_or_url};

pub struct ContainerImageCollector;

#[derive(Debug, Deserialize)]
struct DockerImageRow {
    #[serde(default, rename = "ID")]
    id: String,
    #[serde(default, rename = "Repository")]
    repository: String,
    #[serde(default, rename = "Tag")]
    tag: String,
    #[serde(default, rename = "Digest")]
    digest: String,
    #[serde(default, rename = "Size")]
    size: String,
    #[serde(default, rename = "CreatedAt")]
    created_at: String,
}

#[derive(Debug, Deserialize)]
struct PodmanImageRow {
    #[serde(default, rename = "Id", alias = "ID")]
    id: String,
    #[serde(default, rename = "Names")]
    names: Option<Vec<String>>,
    #[serde(default, rename = "RepoTags")]
    repo_tags: Option<Vec<String>>,
    #[serde(default, rename = "RepoDigests")]
    repo_digests: Option<Vec<String>>,
    #[serde(default, rename = "Digest")]
    digest: Option<String>,
    #[serde(default, rename = "Size")]
    size: Option<u64>,
    #[serde(default, rename = "CreatedAt")]
    created_at: Option<String>,
}

fn is_none_marker(s: &str) -> bool {
    let trimmed = s.trim();
    trimmed.is_empty() || trimmed == "<none>"
}

/// Strips ANSI CSI escape sequences (`\x1b[...<letter>`) and control characters
/// to prevent terminal spoofing or Markdown/log corruption.
fn strip_control_chars(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            if chars.peek() == Some(&'[') {
                chars.next();
                for seq_c in chars.by_ref() {
                    if ('@'..='~').contains(&seq_c) {
                        break;
                    }
                }
            }
            continue;
        }
        if c == '\t' {
            out.push(' ');
        } else if !c.is_control() {
            out.push(c);
        }
    }
    out
}

fn normalize_image_id(raw: &str) -> Option<String> {
    let cleaned = strip_control_chars(raw);
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.starts_with("sha256:") {
        Some(trimmed.to_string())
    } else if trimmed.len() >= 12 && trimmed.chars().all(|c| c.is_ascii_hexdigit()) {
        Some(format!("sha256:{trimmed}"))
    } else {
        Some(trimmed.to_string())
    }
}

fn extract_digest_from_ref(raw: &str) -> Option<String> {
    let (_, digest) = raw.trim().split_once('@')?;
    let cleaned = strip_control_chars(digest);
    let trimmed = cleaned.trim();
    if is_none_marker(trimmed) {
        None
    } else {
        Some(trimmed.to_string())
    }
}

fn format_bytes(bytes: u64) -> String {
    const KB: f64 = 1000.0;
    const MB: f64 = 1000.0 * 1000.0;
    const GB: f64 = 1000.0 * 1000.0 * 1000.0;
    let b = bytes as f64;
    if b >= GB {
        format!("{:.2}GB", b / GB)
    } else if b >= MB {
        format!("{:.1}MB", b / MB)
    } else if b >= KB {
        format!("{:.1}kB", b / KB)
    } else {
        format!("{bytes}B")
    }
}

/// Splits an image reference into `(repository, Option<tag>)`, correctly preserving
/// registry host ports such as `localhost:5000/org/app:1.2.0`.
pub fn split_image_reference(raw: &str) -> (String, Option<String>) {
    let cleaned = strip_control_chars(raw);
    let trimmed = cleaned.trim();
    if is_none_marker(trimmed) || trimmed == "<none>:<none>" {
        return ("<none>".to_string(), None);
    }

    // Strip any `@sha256:...` digest suffix before splitting repo:tag.
    let without_digest = trimmed
        .split_once('@')
        .map_or(trimmed, |(before, _)| before);

    let last_slash = without_digest.rfind('/');
    let last_colon = without_digest.rfind(':');

    match (last_colon, last_slash) {
        (Some(c), Some(s)) if c > s => {
            let repo = without_digest[..c].trim();
            let tag = without_digest[c + 1..].trim();
            (
                if is_none_marker(repo) {
                    "<none>".to_string()
                } else {
                    repo.to_string()
                },
                if is_none_marker(tag) {
                    None
                } else {
                    Some(tag.to_string())
                },
            )
        }
        (Some(c), None) => {
            let repo = without_digest[..c].trim();
            let tag = without_digest[c + 1..].trim();
            (
                if is_none_marker(repo) {
                    "<none>".to_string()
                } else {
                    repo.to_string()
                },
                if is_none_marker(tag) {
                    None
                } else {
                    Some(tag.to_string())
                },
            )
        }
        _ => (
            if is_none_marker(without_digest) {
                "<none>".to_string()
            } else {
                without_digest.to_string()
            },
            None,
        ),
    }
}

struct ImageRecord<'a> {
    source: InstallSource,
    runtime: &'a str,
    repo: String,
    tag: Option<String>,
    image_id: Option<String>,
    digest: Option<String>,
    size: Option<String>,
    created_at: Option<String>,
}

fn build_image_component(record: ImageRecord<'_>) -> Component {
    let ImageRecord {
        source,
        runtime,
        repo,
        tag,
        image_id,
        digest,
        size,
        created_at,
    } = record;

    let clean_repo = strip_control_chars(&repo).trim().to_string();
    let clean_tag = tag
        .map(|t| strip_control_chars(&t).trim().to_string())
        .filter(|t| !is_none_marker(t));
    let clean_image_id = image_id
        .map(|id| strip_control_chars(&id).trim().to_string())
        .filter(|id| !id.is_empty());
    let clean_digest = digest
        .map(|d| strip_control_chars(&d).trim().to_string())
        .filter(|d| !is_none_marker(d));

    let dangling = is_none_marker(&clean_repo) && clean_tag.is_none();
    let name = if is_none_marker(&clean_repo) {
        "<none>".to_string()
    } else {
        clean_repo
    };

    let source_path = match (&name, &clean_tag) {
        (n, Some(t)) if !is_none_marker(n) => Some(format!("{n}:{t}")),
        (n, None) if !is_none_marker(n) => {
            if let Some(ref d) = clean_digest {
                Some(format!("{n}@{d}"))
            } else {
                clean_image_id.clone().or_else(|| Some(n.clone()))
            }
        }
        _ => clean_image_id.clone().or_else(|| clean_digest.clone()),
    };

    let mut metadata = BTreeMap::new();
    metadata.insert("runtime".to_string(), runtime.to_string());
    if let Some(id) = clean_image_id {
        metadata.insert("image_id".to_string(), id);
    }
    if let Some(d) = clean_digest {
        metadata.insert("digest".to_string(), d);
    }
    if let Some(sz) = size {
        let cleaned = strip_control_chars(&sz);
        if !cleaned.trim().is_empty() {
            metadata.insert("size".to_string(), cleaned.trim().to_string());
        }
    }
    if let Some(created) = created_at {
        let cleaned = strip_control_chars(&created);
        if !cleaned.trim().is_empty() {
            metadata.insert("created_at".to_string(), cleaned.trim().to_string());
        }
    }
    if dangling {
        metadata.insert("dangling".to_string(), "true".to_string());
    }

    Component {
        name,
        kind: ComponentKind::ContainerImage,
        source,
        version: clean_tag,
        bundle_id: None,
        source_path,
        has_auto_updater: None,
        metadata,
    }
}

/// Extracts and sanitizes the first non-empty line of runtime stderr, redacting URL credentials,
/// inline tokens, and Authorization/Bearer secrets, normalizing home paths, and stripping control chars.
fn sanitize_stderr_first_line(stderr: &str, home_dir: &Path) -> String {
    let raw_line = stderr
        .lines()
        .map(strip_control_chars)
        .map(|l| l.trim().to_string())
        .find(|line| !line.is_empty())
        .unwrap_or_else(|| "unknown error".to_string());

    let mut tokens: Vec<String> = Vec::new();
    let mut redact_next = false;

    for token in raw_line.split_whitespace() {
        if redact_next {
            redact_next = false;
            tokens.push("<REDACTED>".to_string());
            continue;
        }
        let lower = token.to_ascii_lowercase();
        if lower == "bearer" || lower == "basic" {
            redact_next = true;
            tokens.push(token.to_string());
            continue;
        }
        // Preserve leading/trailing punctuation around URLs or tokens while redacting the core value.
        let trimmed_punct =
            token.trim_matches(|c: char| matches!(c, '"' | '\'' | '(' | ')' | ',' | ';'));
        if !trimmed_punct.is_empty() {
            let (clean, found) = redact_arg_or_url(trimmed_punct, home_dir);
            if !found.is_empty() {
                tokens.push(token.replacen(trimmed_punct, &clean, 1));
                continue;
            }
        }
        let (clean, _) = redact_arg_or_url(token, home_dir);
        tokens.push(normalize_home_path(&clean, home_dir));
    }

    tokens.join(" ").chars().take(160).collect()
}

impl ContainerImageCollector {
    /// Parses newline-delimited JSON produced by `docker images --no-trunc --digests --format {{json .}}`.
    /// Tolerates individual malformed lines when at least one valid image row is present,
    /// returning `(components, skipped_malformed_lines)`.
    pub fn parse_docker_ndjson_with_warnings(raw: &str) -> Result<(Vec<Component>, usize)> {
        let mut out = Vec::new();
        let mut malformed = 0usize;
        let mut first_err: Option<serde_json::Error> = None;

        for line in raw.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let row: DockerImageRow = match serde_json::from_str(trimmed) {
                Ok(r) => r,
                Err(err) => {
                    malformed += 1;
                    if first_err.is_none() {
                        first_err = Some(err);
                    }
                    continue;
                }
            };
            let repo = if is_none_marker(&row.repository) {
                "<none>".to_string()
            } else {
                row.repository.trim().to_string()
            };
            let tag = if is_none_marker(&row.tag) {
                None
            } else {
                Some(row.tag.trim().to_string())
            };
            let image_id = normalize_image_id(&row.id);
            let digest = if is_none_marker(&row.digest) {
                None
            } else {
                Some(row.digest.trim().to_string())
            };
            let size = if row.size.trim().is_empty() {
                None
            } else {
                Some(row.size.trim().to_string())
            };
            let created_at = if row.created_at.trim().is_empty() {
                None
            } else {
                Some(row.created_at.trim().to_string())
            };

            out.push(build_image_component(ImageRecord {
                source: InstallSource::Docker,
                runtime: "docker",
                repo,
                tag,
                image_id,
                digest,
                size,
                created_at,
            }));
        }

        if out.is_empty()
            && let Some(err) = first_err
        {
            return Err(err.into());
        }
        Ok((out, malformed))
    }

    /// Parses newline-delimited JSON produced by `docker images --no-trunc --digests --format {{json .}}`.
    pub fn parse_docker_ndjson(raw: &str) -> Result<Vec<Component>> {
        let (items, _) = Self::parse_docker_ndjson_with_warnings(raw)?;
        Ok(items)
    }

    /// Parses the JSON array produced by `podman images --no-trunc --digests --format json`.
    pub fn parse_podman_json(raw: &str) -> Result<Vec<Component>> {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed == "null" {
            return Ok(Vec::new());
        }
        let rows: Vec<PodmanImageRow> = serde_json::from_str(trimmed)?;
        let mut out = Vec::new();

        for row in rows {
            let image_id = normalize_image_id(&row.id);
            let repo_digest_fallback = row
                .repo_digests
                .as_deref()
                .and_then(|list| list.iter().find_map(|entry| extract_digest_from_ref(entry)));
            let digest = row
                .digest
                .as_deref()
                .filter(|d| !is_none_marker(d))
                .map(|d| d.trim().to_string())
                .or(repo_digest_fallback);
            let size = row.size.map(format_bytes);
            let created_at = row
                .created_at
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string);

            let refs: Vec<String> = row
                .names
                .filter(|v| !v.is_empty())
                .or(row.repo_tags)
                .unwrap_or_default()
                .into_iter()
                .filter(|r| !r.trim().is_empty())
                .collect();

            if refs.is_empty() {
                out.push(build_image_component(ImageRecord {
                    source: InstallSource::Podman,
                    runtime: "podman",
                    repo: "<none>".to_string(),
                    tag: None,
                    image_id,
                    digest,
                    size,
                    created_at,
                }));
            } else {
                for r in refs {
                    let (repo, tag) = split_image_reference(&r);
                    let entry_digest = digest.clone().or_else(|| extract_digest_from_ref(&r));
                    out.push(build_image_component(ImageRecord {
                        source: InstallSource::Podman,
                        runtime: "podman",
                        repo,
                        tag,
                        image_id: image_id.clone(),
                        digest: entry_digest,
                        size: size.clone(),
                        created_at: created_at.clone(),
                    }));
                }
            }
        }
        Ok(out)
    }
}

enum RuntimeAttempt {
    Collected {
        items: Vec<Component>,
        warning: Option<String>,
    },
    NotFound,
    Unavailable(String),
}

fn collect_docker(ctx: &CollectorContext<'_>) -> RuntimeAttempt {
    match ctx.runner.run(
        "docker",
        &[
            "images",
            "--no-trunc",
            "--digests",
            "--format",
            "{{json .}}",
        ],
    ) {
        Ok(out) if out.success() => {
            match ContainerImageCollector::parse_docker_ndjson_with_warnings(&out.stdout) {
                Ok((items, skipped)) => {
                    let warning = if skipped > 0 {
                        Some(format!(
                            "skipped {skipped} malformed line(s) in `docker images` output"
                        ))
                    } else {
                        None
                    };
                    RuntimeAttempt::Collected { items, warning }
                }
                Err(err) => RuntimeAttempt::Unavailable(format!(
                    "failed to parse `docker images` output: {err}"
                )),
            }
        }
        Ok(out) => RuntimeAttempt::Unavailable(format!(
            "docker daemon unavailable (exit {}): {}; skipped Docker image collection",
            out.status_code,
            sanitize_stderr_first_line(&out.stderr, &ctx.home_dir)
        )),
        Err(CommandError::NotFound) => RuntimeAttempt::NotFound,
        Err(err) => RuntimeAttempt::Unavailable(format!(
            "docker images failed ({err}); skipped Docker image collection"
        )),
    }
}

fn collect_podman(ctx: &CollectorContext<'_>) -> RuntimeAttempt {
    match ctx.runner.run(
        "podman",
        &["images", "--no-trunc", "--digests", "--format", "json"],
    ) {
        Ok(out) if out.success() => match ContainerImageCollector::parse_podman_json(&out.stdout) {
            Ok(items) => RuntimeAttempt::Collected {
                items,
                warning: None,
            },
            Err(err) => RuntimeAttempt::Unavailable(format!(
                "failed to parse `podman images` output: {err}"
            )),
        },
        Ok(out) => RuntimeAttempt::Unavailable(format!(
            "podman unavailable (exit {}): {}; skipped Podman image collection",
            out.status_code,
            sanitize_stderr_first_line(&out.stderr, &ctx.home_dir)
        )),
        Err(CommandError::NotFound) => RuntimeAttempt::NotFound,
        Err(err) => RuntimeAttempt::Unavailable(format!(
            "podman images failed ({err}); skipped Podman image collection"
        )),
    }
}

impl Collector for ContainerImageCollector {
    fn name(&self) -> &'static str {
        "container_images"
    }

    fn collect(&self, ctx: &CollectorContext<'_>, snapshot: &mut Snapshot) -> Result<()> {
        let docker = collect_docker(ctx);
        let podman = collect_podman(ctx);

        let mut both_missing = true;

        match docker {
            RuntimeAttempt::Collected { items, warning } => {
                both_missing = false;
                snapshot.components.extend(items);
                if let Some(w) = warning {
                    snapshot.warnings.push(w);
                }
            }
            RuntimeAttempt::Unavailable(msg) => {
                both_missing = false;
                snapshot.warnings.push(msg);
            }
            RuntimeAttempt::NotFound => {}
        }

        match podman {
            RuntimeAttempt::Collected { items, warning } => {
                both_missing = false;
                snapshot.components.extend(items);
                if let Some(w) = warning {
                    snapshot.warnings.push(w);
                }
            }
            RuntimeAttempt::Unavailable(msg) => {
                both_missing = false;
                snapshot.warnings.push(msg);
            }
            RuntimeAttempt::NotFound => {}
        }

        if both_missing {
            snapshot.warnings.push(
                "neither docker nor podman found; skipped container image collection".to_string(),
            );
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use chrono::Utc;

    use super::*;
    use crate::collectors::{CommandOutput, CommandRunner};
    use crate::config::Config;
    use crate::model::HostInfo;

    struct DualRuntimeRunner {
        docker: std::result::Result<CommandOutput, CommandError>,
        podman: std::result::Result<CommandOutput, CommandError>,
    }

    impl CommandRunner for DualRuntimeRunner {
        fn run(
            &self,
            program: &str,
            _args: &[&str],
        ) -> std::result::Result<CommandOutput, CommandError> {
            match program {
                "docker" => self.docker.clone(),
                "podman" => self.podman.clone(),
                _ => Err(CommandError::NotFound),
            }
        }
    }

    #[test]
    fn splits_image_references_including_registry_ports_and_digests() {
        assert_eq!(
            split_image_reference("postgres:16-alpine"),
            ("postgres".into(), Some("16-alpine".into()))
        );
        assert_eq!(
            split_image_reference("localhost:5000/myorg/app:1.2.3"),
            ("localhost:5000/myorg/app".into(), Some("1.2.3".into()))
        );
        assert_eq!(
            split_image_reference("localhost:5000/myorg/app"),
            ("localhost:5000/myorg/app".into(), None)
        );
        assert_eq!(
            split_image_reference("ghcr.io/org/tool:latest@sha256:abc"),
            ("ghcr.io/org/tool".into(), Some("latest".into()))
        );
        assert_eq!(
            split_image_reference("<none>:<none>"),
            ("<none>".into(), None)
        );
    }

    #[test]
    fn parses_docker_ndjson_with_tags_digests_and_dangling_images() {
        let ndjson = concat!(
            r#"{"ID":"sha256:111111111111","Repository":"postgres","Tag":"16-alpine","Digest":"sha256:aaaa","Size":"240MB","CreatedAt":"2026-12-01 12:00:00 +0900 JST"}"#,
            "\n",
            r#"{"ID":"sha256:222222222222","Repository":"<none>","Tag":"<none>","Digest":"<none>","Size":"50MB","CreatedAt":"2026-12-02 12:00:00 +0900 JST"}"#,
            "\n"
        );

        let items = ContainerImageCollector::parse_docker_ndjson(ndjson).unwrap();
        assert_eq!(items.len(), 2);

        assert_eq!(items[0].name, "postgres");
        assert_eq!(items[0].kind, ComponentKind::ContainerImage);
        assert_eq!(items[0].source, InstallSource::Docker);
        assert_eq!(items[0].version.as_deref(), Some("16-alpine"));
        assert_eq!(items[0].source_path.as_deref(), Some("postgres:16-alpine"));
        assert_eq!(
            items[0].metadata.get("digest").map(String::as_str),
            Some("sha256:aaaa")
        );
        assert_eq!(
            items[0].metadata.get("size").map(String::as_str),
            Some("240MB")
        );
        assert!(!items[0].metadata.contains_key("dangling"));

        assert_eq!(items[1].name, "<none>");
        assert_eq!(items[1].version, None);
        assert_eq!(items[1].source_path.as_deref(), Some("sha256:222222222222"));
        assert_eq!(
            items[1].metadata.get("dangling").map(String::as_str),
            Some("true")
        );
    }

    #[test]
    fn parses_podman_json_expanding_multiple_tags_and_dangling() {
        let json = r#"[
          {
            "Id": "abcdef1234567890",
            "Names": ["docker.io/library/alpine:3.20", "localhost:5000/team/alpine:custom"],
            "Digest": "sha256:bbbb",
            "Size": 7800000,
            "CreatedAt": "2026-12-10T01:02:03Z"
          },
          {
            "Id": "sha256:deadbeef1234",
            "Names": null,
            "Size": 1024
          }
        ]"#;

        let items = ContainerImageCollector::parse_podman_json(json).unwrap();
        assert_eq!(items.len(), 3);
        assert_eq!(items[0].name, "docker.io/library/alpine");
        assert_eq!(items[0].version.as_deref(), Some("3.20"));
        assert_eq!(items[0].source, InstallSource::Podman);
        assert_eq!(
            items[0].metadata.get("image_id").map(String::as_str),
            Some("sha256:abcdef1234567890")
        );
        assert_eq!(
            items[0].metadata.get("size").map(String::as_str),
            Some("7.8MB")
        );

        assert_eq!(items[1].name, "localhost:5000/team/alpine");
        assert_eq!(items[1].version.as_deref(), Some("custom"));
        assert_eq!(
            items[1].source_path.as_deref(),
            Some("localhost:5000/team/alpine:custom")
        );

        assert_eq!(items[2].name, "<none>");
        assert_eq!(
            items[2].metadata.get("dangling").map(String::as_str),
            Some("true")
        );
    }

    #[test]
    fn emits_no_warning_when_only_docker_is_installed() {
        let runner = DualRuntimeRunner {
            docker: Ok(CommandOutput {
                status_code: 0,
                stdout: r#"{"ID":"sha256:1111","Repository":"nginx","Tag":"1.27","Digest":"<none>","Size":"187MB","CreatedAt":""}"#.into(),
                stderr: String::new(),
            }),
            podman: Err(CommandError::NotFound),
        };
        let cfg = Config::default();
        let ctx = CollectorContext {
            config: &cfg,
            home_dir: PathBuf::from("/Users/alice"),
            runner: &runner,
        };
        let mut snap = Snapshot::new(HostInfo::default(), Utc::now());
        ContainerImageCollector.collect(&ctx, &mut snap).unwrap();

        assert_eq!(snap.components.len(), 1);
        assert!(snap.warnings.is_empty());
    }

    #[test]
    fn emits_single_skip_warning_when_neither_runtime_is_installed() {
        let runner = DualRuntimeRunner {
            docker: Err(CommandError::NotFound),
            podman: Err(CommandError::NotFound),
        };
        let cfg = Config::default();
        let ctx = CollectorContext {
            config: &cfg,
            home_dir: PathBuf::from("/Users/alice"),
            runner: &runner,
        };
        let mut snap = Snapshot::new(HostInfo::default(), Utc::now());
        ContainerImageCollector.collect(&ctx, &mut snap).unwrap();

        assert!(snap.components.is_empty());
        assert_eq!(snap.warnings.len(), 1);
        assert!(snap.warnings[0].contains("neither docker nor podman found"));
    }

    #[test]
    fn records_warning_and_continues_when_docker_daemon_is_stopped() {
        let runner = DualRuntimeRunner {
            docker: Ok(CommandOutput {
                status_code: 1,
                stdout: String::new(),
                stderr: "Cannot connect to the Docker daemon at unix:///var/run/docker.sock.\n"
                    .into(),
            }),
            podman: Err(CommandError::NotFound),
        };
        let cfg = Config::default();
        let ctx = CollectorContext {
            config: &cfg,
            home_dir: PathBuf::from("/Users/alice"),
            runner: &runner,
        };
        let mut snap = Snapshot::new(HostInfo::default(), Utc::now());
        ContainerImageCollector.collect(&ctx, &mut snap).unwrap();

        assert!(snap.components.is_empty());
        assert_eq!(snap.warnings.len(), 1);
        assert!(snap.warnings[0].contains("docker daemon unavailable"));
    }
}
