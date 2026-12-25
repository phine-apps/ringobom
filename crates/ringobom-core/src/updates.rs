use std::cmp::Ordering;
use std::collections::HashMap;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::Path;
use std::time::Duration;

use anyhow::{Result, bail};
use serde::{Deserialize, Serialize};

use crate::collectors::{CommandError, CommandRunner, SystemCommandRunner};
use crate::model::{Component, ComponentKind, InstallSource};

pub const HOMEBREW_CASK_CATALOG_URL: &str = "https://formulae.brew.sh/api/cask.json";
const ITUNES_LOOKUP_BASE_URL: &str = "https://itunes.apple.com/lookup?bundleId=";
const CURL_MAX_REDIRS: &str = "5";
const CURL_MAX_FILESIZE_BYTES: &str = "52428800"; // 50 MiB cap

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum UpdateStatus {
    UpToDate,
    Outdated,
    Ahead,
    Unknown,
}

impl UpdateStatus {
    pub fn as_display_str(self) -> &'static str {
        match self {
            Self::UpToDate => "up-to-date",
            Self::Outdated => "outdated",
            Self::Ahead => "ahead",
            Self::Unknown => "unknown",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UpdateCheckResult {
    pub component: Component,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub latest_version: Option<String>,
    pub status: UpdateStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_checked: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub matched_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct UpdateReport {
    pub results: Vec<UpdateCheckResult>,
    pub warnings: Vec<String>,
}

fn is_disallowed_ipv4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    let is_cgnat = o[0] == 100 && (64..=127).contains(&o[1]);
    ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_unspecified()
        || ip.is_broadcast()
        || ip.is_documentation()
        || ip.is_multicast()
        || is_cgnat
}

fn is_disallowed_ipv6(ip: Ipv6Addr) -> bool {
    if let Some(v4) = ip.to_ipv4_mapped() {
        return is_disallowed_ipv4(v4);
    }
    let segs = ip.segments();
    // IPv4-compatible IPv6 (::w.x.y.z)
    if segs[0..6] == [0; 6] {
        let v4 = Ipv4Addr::new(
            (segs[6] >> 8) as u8,
            segs[6] as u8,
            (segs[7] >> 8) as u8,
            segs[7] as u8,
        );
        if is_disallowed_ipv4(v4) {
            return true;
        }
    }
    let seg0 = segs[0];
    let is_unique_local = (seg0 & 0xfe00) == 0xfc00;
    let is_link_local = (seg0 & 0xffc0) == 0xfe80;
    ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() || is_unique_local || is_link_local
}

fn is_numeric_ip_label(label: &str) -> bool {
    if label.is_empty() {
        return false;
    }
    if let Some(hex) = label
        .strip_prefix("0x")
        .or_else(|| label.strip_prefix("0X"))
    {
        return !hex.is_empty() && hex.chars().all(|c| c.is_ascii_hexdigit());
    }
    label.chars().all(|c| c.is_ascii_digit())
}

fn looks_like_nonstandard_ip_host(host: &str) -> bool {
    let labels: Vec<&str> = host.split('.').collect();
    if labels.is_empty() || labels.len() > 4 {
        return false;
    }
    labels.iter().all(|l| is_numeric_ip_label(l))
}

/// Validates that a URL is a public `http://` or `https://` URL without userinfo,
/// loopback/private/link-local hosts, alternate numeric IP encodings, backslashes,
/// whitespace, control characters, or `<REDACTED>` tokens.
pub fn is_safe_http_url(url: &str) -> bool {
    let trimmed = url.trim();
    let rest = if let Some(r) = trimmed.strip_prefix("https://") {
        r
    } else if let Some(r) = trimmed.strip_prefix("http://") {
        r
    } else {
        return false;
    };

    if trimmed.contains("<REDACTED>")
        || trimmed.contains('\\')
        || trimmed.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return false;
    }

    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    if authority.is_empty() || authority.contains('@') || authority.contains('%') {
        return false;
    }

    if let Some(bracketed) = authority.strip_prefix('[') {
        let Some((ipv6_str, tail)) = bracketed.split_once(']') else {
            return false;
        };
        if !tail.is_empty() && !tail.starts_with(':') {
            return false;
        }
        return ipv6_str
            .parse::<Ipv6Addr>()
            .is_ok_and(|v6| !is_disallowed_ipv6(v6));
    }

    let host = authority
        .split_once(':')
        .map_or(authority, |(h, _)| h)
        .trim_end_matches('.');

    if host.is_empty() {
        return false;
    }

    let host_lower = host.to_ascii_lowercase();
    if host_lower == "localhost"
        || host_lower.ends_with(".localhost")
        || host_lower.ends_with(".local")
        || host_lower.ends_with(".internal")
    {
        return false;
    }

    if let Ok(v4) = host_lower.parse::<Ipv4Addr>() {
        return !is_disallowed_ipv4(v4);
    }
    if let Ok(v6) = host_lower.parse::<Ipv6Addr>() {
        return !is_disallowed_ipv6(v6);
    }
    !looks_like_nonstandard_ip_host(&host_lower)
}

fn sanitize_url_for_log(url: &str) -> String {
    let trimmed = url.trim();
    let Some(scheme_pos) = trimmed.find("://") else {
        return "<invalid-url>".to_string();
    };
    let scheme = &trimmed[..scheme_pos];
    let after_scheme = &trimmed[scheme_pos + 3..];
    let before_query = after_scheme
        .split(['?', '#'])
        .next()
        .unwrap_or(after_scheme);
    let (authority, path) = match before_query.find('/') {
        Some(idx) => (&before_query[..idx], &before_query[idx..]),
        None => (before_query, ""),
    };
    let host = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
    format!("{scheme}://{host}{path}")
}

/// Abstracts HTTP GET calls so update checks can be tested deterministically offline.
pub trait HttpClient: Send + Sync {
    fn get_text(&self, url: &str) -> Result<String>;
}

/// Default `HttpClient` backed by `curl` via `CommandRunner` (zero extra TLS/HTTP crate dependencies).
pub struct CurlHttpClient<'a> {
    runner: &'a dyn CommandRunner,
    max_time_secs: u64,
}

impl<'a> CurlHttpClient<'a> {
    pub fn new(runner: &'a dyn CommandRunner) -> Self {
        Self {
            runner,
            max_time_secs: 20,
        }
    }
}

impl HttpClient for CurlHttpClient<'_> {
    fn get_text(&self, url: &str) -> Result<String> {
        let trimmed = url.trim();
        let safe_label = sanitize_url_for_log(trimmed);
        if !is_safe_http_url(trimmed) {
            bail!("refused unsafe URL: {safe_label}");
        }
        let max_time = self.max_time_secs.to_string();
        let out = self
            .runner
            .run(
                "curl",
                &[
                    "-fsSL",
                    "--compressed",
                    "--max-time",
                    &max_time,
                    "--proto",
                    "=http,https",
                    "--proto-redir",
                    "=http,https",
                    "--max-redirs",
                    CURL_MAX_REDIRS,
                    "--max-filesize",
                    CURL_MAX_FILESIZE_BYTES,
                    "--",
                    trimmed,
                ],
            )
            .map_err(|e| anyhow::anyhow!("curl request failed for {safe_label}: {e}"))?;
        if !out.success() {
            bail!(
                "curl exited with status {} for {}: {}",
                out.status_code,
                safe_label,
                out.stderr.trim()
            );
        }
        Ok(out.stdout)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum VersionToken {
    Num(u128),
    Text(String),
}

fn tokenize_part(part: &str) -> Vec<VersionToken> {
    let mut tokens = Vec::new();
    for seg in part.split(['.', '_', '-']).filter(|s| !s.is_empty()) {
        // Split digit/non-digit runs so mixed tokens like "3.8a" vs "3.10a" compare numerically.
        let mut chars = seg.chars().peekable();
        while let Some(&first) = chars.peek() {
            let is_num = first.is_ascii_digit();
            let mut run = String::new();
            while let Some(&c) = chars.peek() {
                if c.is_ascii_digit() == is_num {
                    run.push(c);
                    chars.next();
                } else {
                    break;
                }
            }
            if is_num && let Ok(n) = run.parse::<u128>() {
                tokens.push(VersionToken::Num(n));
            } else {
                tokens.push(VersionToken::Text(run.to_ascii_lowercase()));
            }
        }
    }
    tokens
}

fn split_prerelease(raw: &str) -> (&str, Option<&str>) {
    let bytes = raw.as_bytes();
    for (i, &b) in bytes.iter().enumerate() {
        if b == b'-'
            && let Some(&next) = bytes.get(i + 1)
            && next.is_ascii_alphabetic()
        {
            return (&raw[..i], Some(&raw[i + 1..]));
        }
    }
    (raw, None)
}

fn compare_tokens(mut a: Vec<VersionToken>, mut b: Vec<VersionToken>) -> Ordering {
    // Normalize trailing numeric zeros (e.g., 1.2 == 1.2.0)
    while matches!(a.last(), Some(VersionToken::Num(0))) && a.len() > 1 {
        a.pop();
    }
    while matches!(b.last(), Some(VersionToken::Num(0))) && b.len() > 1 {
        b.pop();
    }

    let len = a.len().max(b.len());
    for i in 0..len {
        let ta = a.get(i);
        let tb = b.get(i);
        let ord = match (ta, tb) {
            (Some(VersionToken::Num(x)), Some(VersionToken::Num(y))) => x.cmp(y),
            (Some(VersionToken::Text(x)), Some(VersionToken::Text(y))) => x.cmp(y),
            (Some(VersionToken::Num(_)), Some(VersionToken::Text(_))) => Ordering::Greater,
            (Some(VersionToken::Text(_)), Some(VersionToken::Num(_))) => Ordering::Less,
            (Some(VersionToken::Num(0)), None) | (None, Some(VersionToken::Num(0))) => {
                Ordering::Equal
            }
            (Some(_), None) => Ordering::Greater,
            (None, Some(_)) => Ordering::Less,
            (None, None) => Ordering::Equal,
        };
        if ord != Ordering::Equal {
            return ord;
        }
    }
    Ordering::Equal
}

fn strip_semver_build_metadata(s: &str) -> &str {
    s.split_once('+').map_or(s, |(before, _)| before)
}

fn compare_single_version(a: &str, b: &str) -> Ordering {
    let a = strip_semver_build_metadata(a);
    let b = strip_semver_build_metadata(b);

    let (a_main, a_pre) = split_prerelease(a);
    let (b_main, b_pre) = split_prerelease(b);

    let main_ord = compare_tokens(tokenize_part(a_main), tokenize_part(b_main));
    if main_ord != Ordering::Equal {
        return main_ord;
    }

    match (a_pre, b_pre) {
        (None, None) => Ordering::Equal,
        (None, Some(_)) => Ordering::Greater,
        (Some(_), None) => Ordering::Less,
        (Some(ap), Some(bp)) => compare_tokens(tokenize_part(ap), tokenize_part(bp)),
    }
}

fn strip_v_prefix(s: &str) -> &str {
    let trimmed = s.trim();
    if let Some(rest) = trimmed
        .strip_prefix('v')
        .or_else(|| trimmed.strip_prefix('V'))
        && rest.chars().next().is_some_and(|c| c.is_ascii_digit())
    {
        return rest;
    }
    trimmed
}

/// Compares two normalized version strings (`a` vs `b`), handling optional `,build` suffixes.
pub fn compare_version_order(a: &str, b: &str) -> Ordering {
    let na = strip_v_prefix(a);
    let nb = strip_v_prefix(b);
    if na == nb {
        return Ordering::Equal;
    }

    let (a_primary, a_build) = match na.split_once(',') {
        Some((p, bld)) => (p.trim(), Some(bld.trim())),
        None => (na, None),
    };
    let (b_primary, b_build) = match nb.split_once(',') {
        Some((p, bld)) => (p.trim(), Some(bld.trim())),
        None => (nb, None),
    };

    let primary_ord = compare_single_version(a_primary, b_primary);
    if primary_ord != Ordering::Equal {
        return primary_ord;
    }

    match (a_build, b_build) {
        (Some(ab), Some(bb)) => compare_single_version(ab, bb),
        _ => Ordering::Equal,
    }
}

/// Classifies `current` against `latest` as `UpToDate`, `Outdated`, `Ahead`, or `Unknown`.
pub fn compare_versions(current: &str, latest: &str) -> UpdateStatus {
    let cur = current.trim();
    let lat = latest.trim();
    if cur.is_empty()
        || lat.is_empty()
        || cur.eq_ignore_ascii_case("latest")
        || lat.eq_ignore_ascii_case("latest")
    {
        return UpdateStatus::Unknown;
    }

    match compare_version_order(cur, lat) {
        Ordering::Less => UpdateStatus::Outdated,
        Ordering::Equal => UpdateStatus::UpToDate,
        Ordering::Greater => UpdateStatus::Ahead,
    }
}

fn percent_encode_query(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for b in input.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn strip_xml_comments(xml: &str) -> String {
    let mut out = String::with_capacity(xml.len());
    let mut rest = xml;
    while let Some(start) = rest.find("<!--") {
        out.push_str(&rest[..start]);
        let after = &rest[start + 4..];
        if let Some(end) = after.find("-->") {
            rest = &after[end + 3..];
        } else {
            return out;
        }
    }
    out.push_str(rest);
    out
}

/// Finds `<tag_name` only when followed by `>`, `/`, or ASCII whitespace (avoiding `<items>` / `<tag-extra>` matches).
fn find_xml_tag_start(haystack: &str, tag_name: &str) -> Option<usize> {
    let needle = format!("<{tag_name}");
    let mut offset = 0;
    while let Some(rel) = haystack[offset..].find(&needle) {
        let abs = offset + rel;
        let after_idx = abs + needle.len();
        if let Some(&next_byte) = haystack.as_bytes().get(after_idx)
            && matches!(next_byte, b'>' | b'/' | b' ' | b'\t' | b'\n' | b'\r')
        {
            return Some(abs);
        }
        offset = after_idx;
    }
    None
}

fn strip_xml_block(xml: &str, tag_name: &str) -> String {
    let close_tag = format!("</{tag_name}>");
    let mut out = String::with_capacity(xml.len());
    let mut rest = xml;
    while let Some(start) = find_xml_tag_start(rest, tag_name) {
        out.push_str(&rest[..start]);
        let after_start = &rest[start..];
        if let Some(end) = after_start.find(&close_tag) {
            rest = &after_start[end + close_tag.len()..];
        } else {
            return out;
        }
    }
    out.push_str(rest);
    out
}

fn extract_all_xml_attrs(chunk: &str, attr_name: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut offset = 0;
    while let Some(rel) = chunk[offset..].find(attr_name) {
        let abs = offset + rel;
        let valid_before = abs == 0
            || chunk.as_bytes()[abs - 1].is_ascii_whitespace()
            || chunk.as_bytes()[abs - 1] == b'<';
        let after_name = abs + attr_name.len();
        if valid_before {
            let trimmed_eq = chunk[after_name..].trim_start();
            if let Some(after_eq) = trimmed_eq.strip_prefix('=') {
                let rest = after_eq.trim_start();
                if let Some(quote) = rest.chars().next()
                    && (quote == '"' || quote == '\'')
                {
                    let after_quote = &rest[1..];
                    if let Some(end) = after_quote.find(quote) {
                        let val = after_quote[..end].trim();
                        if !val.is_empty() {
                            out.push(val.to_string());
                        }
                    }
                }
            }
        }
        offset = after_name;
    }
    out
}

fn extract_all_xml_elements(chunk: &str, tag_name: &str) -> Vec<String> {
    let close = format!("</{tag_name}>");
    let mut out = Vec::new();
    let mut cursor = chunk;
    while let Some(start) = find_xml_tag_start(cursor, tag_name) {
        let after_open = &cursor[start + 1 + tag_name.len()..];
        let Some(gt) = after_open.find('>') else {
            break;
        };
        if after_open[..gt].trim_end().ends_with('/') {
            cursor = &after_open[gt + 1..];
            continue;
        }
        let body = &after_open[gt + 1..];
        let Some(end) = body.find(&close) else {
            break;
        };
        let val = body[..end].trim();
        if !val.is_empty() {
            out.push(val.to_string());
        }
        cursor = &body[end + close.len()..];
    }
    out
}

fn pick_highest_version(candidates: Vec<String>) -> Option<String> {
    let mut best: Option<String> = None;
    for ver in candidates {
        let is_better = match &best {
            None => true,
            Some(cur) => compare_version_order(&ver, cur) == Ordering::Greater,
        };
        if is_better {
            best = Some(ver);
        }
    }
    best
}

/// Extracts the highest version advertised in a Sparkle Appcast XML document.
/// Strips comments and `<sparkle:deltas>` blocks, scans all enclosures/elements per item,
/// and prefers `sparkle:shortVersionString` exclusively when any item advertises one.
pub fn parse_sparkle_appcast_latest(xml: &str) -> Option<String> {
    let no_comments = strip_xml_comments(xml);
    let cleaned = strip_xml_block(&no_comments, "sparkle:deltas");
    let mut chunks: Vec<&str> = Vec::new();
    let mut cursor = cleaned.as_str();
    while let Some(start) = find_xml_tag_start(cursor, "item") {
        let from_item = &cursor[start..];
        if let Some(end) = from_item.find("</item>") {
            chunks.push(&from_item[..end + "</item>".len()]);
            cursor = &from_item[end + "</item>".len()..];
        } else {
            chunks.push(from_item);
            break;
        }
    }
    if chunks.is_empty() {
        chunks.push(cleaned.as_str());
    }

    let mut short_versions = Vec::new();
    let mut build_versions = Vec::new();

    for chunk in chunks {
        let mut item_shorts = extract_all_xml_attrs(chunk, "sparkle:shortVersionString");
        item_shorts.extend(extract_all_xml_elements(
            chunk,
            "sparkle:shortVersionString",
        ));

        if !item_shorts.is_empty() {
            short_versions.extend(item_shorts);
        } else {
            build_versions.extend(extract_all_xml_attrs(chunk, "sparkle:version"));
            build_versions.extend(extract_all_xml_elements(chunk, "sparkle:version"));
        }
    }

    if !short_versions.is_empty() {
        pick_highest_version(short_versions)
    } else {
        pick_highest_version(build_versions)
    }
}

#[derive(Debug, Deserialize)]
struct ItunesLookupResponse {
    #[serde(default)]
    results: Vec<ItunesLookupItem>,
}

#[derive(Debug, Deserialize)]
struct ItunesLookupItem {
    #[serde(default)]
    version: Option<String>,
}

fn parse_itunes_lookup_version(raw: &str) -> Result<Option<String>> {
    let parsed: ItunesLookupResponse = serde_json::from_str(raw)?;
    Ok(parsed
        .results
        .into_iter()
        .find_map(|r| r.version.map(|v| v.trim().to_string()))
        .filter(|v| !v.is_empty()))
}

#[derive(Debug, Deserialize)]
struct BrewOutdatedV2 {
    #[serde(default)]
    formulae: Vec<BrewOutdatedEntry>,
    #[serde(default)]
    casks: Vec<BrewOutdatedEntry>,
}

#[derive(Debug, Deserialize)]
struct BrewOutdatedEntry {
    #[serde(alias = "token")]
    name: String,
    #[serde(default)]
    current_version: Option<String>,
}

#[derive(Debug, Deserialize)]
struct BrewInstalledInfoV2 {
    #[serde(default)]
    formulae: Vec<BrewInstalledFormula>,
    #[serde(default)]
    casks: Vec<BrewInstalledCask>,
}

#[derive(Debug, Deserialize)]
struct BrewInstalledFormula {
    name: String,
    #[serde(default)]
    installed: Vec<BrewInstalledVersion>,
}

#[derive(Debug, Deserialize)]
struct BrewInstalledVersion {
    version: String,
}

#[derive(Debug, Deserialize)]
struct BrewInstalledCask {
    token: String,
    #[serde(default)]
    installed: Option<String>,
    #[serde(default)]
    version: Option<String>,
}

#[derive(Debug, Default)]
struct BrewLocalState {
    available: bool,
    outdated_formulae: HashMap<String, String>,
    outdated_casks: HashMap<String, String>,
    installed_formulae: HashMap<String, String>,
    installed_casks: HashMap<String, String>,
}

fn fetch_brew_state(runner: &dyn CommandRunner, warnings: &mut Vec<String>) -> BrewLocalState {
    let mut state = BrewLocalState::default();

    match runner.run("brew", &["outdated", "--json=v2", "--greedy"]) {
        Ok(out) if out.success() => match serde_json::from_str::<BrewOutdatedV2>(&out.stdout) {
            Ok(parsed) => {
                state.available = true;
                for f in parsed.formulae {
                    if let Some(ver) = f.current_version {
                        let lower = f.name.to_ascii_lowercase();
                        state.outdated_formulae.insert(lower.clone(), ver.clone());
                        if let Some((_, short)) = lower.rsplit_once('/') {
                            state
                                .outdated_formulae
                                .entry(short.to_string())
                                .or_insert(ver);
                        }
                    }
                }
                for c in parsed.casks {
                    if let Some(ver) = c.current_version {
                        let lower = c.name.to_ascii_lowercase();
                        state.outdated_casks.insert(lower.clone(), ver.clone());
                        if let Some((_, short)) = lower.rsplit_once('/') {
                            state.outdated_casks.entry(short.to_string()).or_insert(ver);
                        }
                    }
                }
            }
            Err(err) => {
                warnings.push(format!(
                    "failed to parse `brew outdated --json=v2 --greedy` output: {err}"
                ));
                return state;
            }
        },
        Ok(out) => {
            warnings.push(format!(
                "`brew outdated --json=v2 --greedy` exited with status {}",
                out.status_code
            ));
            return state;
        }
        Err(CommandError::NotFound) => {
            warnings.push("`brew` not found; skipping Homebrew outdated check.".to_string());
            return state;
        }
        Err(err) => {
            warnings.push(format!("`brew outdated --json=v2 --greedy` error: {err}"));
            return state;
        }
    }

    // Fetch currently installed Homebrew versions so historical/foreign snapshots are never
    // falsely marked `up-to-date` when absent from `brew outdated`.
    match runner.run("brew", &["info", "--json=v2", "--installed"]) {
        Ok(out) if out.success() => {
            match serde_json::from_str::<BrewInstalledInfoV2>(&out.stdout) {
                Ok(parsed) => {
                    for f in parsed.formulae {
                        if let Some(ver) = f.installed.first().map(|i| i.version.clone()) {
                            state
                                .installed_formulae
                                .insert(f.name.to_ascii_lowercase(), ver);
                        }
                    }
                    for c in parsed.casks {
                        if let Some(ver) = c.installed.or(c.version) {
                            state
                                .installed_casks
                                .insert(c.token.to_ascii_lowercase(), ver);
                        }
                    }
                }
                Err(err) => {
                    warnings.push(format!(
                        "failed to parse `brew info --json=v2 --installed` output: {err}"
                    ));
                }
            }
        }
        Ok(out) => {
            warnings.push(format!(
                "`brew info --json=v2 --installed` exited with status {}",
                out.status_code
            ));
        }
        Err(err) => {
            warnings.push(format!("`brew info --json=v2 --installed` error: {err}"));
        }
    }

    state
}

#[derive(Debug, Deserialize)]
struct CaskCatalogEntry {
    token: String,
    #[serde(default)]
    name: Vec<String>,
    #[serde(default)]
    version: Option<String>,
    #[serde(default)]
    auto_updates: Option<bool>,
    #[serde(default)]
    artifacts: Vec<serde_json::Value>,
}

#[derive(Debug, Default)]
pub struct CaskCatalog {
    entries: Vec<CaskCatalogEntry>,
    by_token: HashMap<String, usize>,
    by_app_bundle: HashMap<String, usize>,
    by_uninstall_app: HashMap<String, usize>,
    by_uninstall_quit: HashMap<String, usize>,
    by_uninstall_other: HashMap<String, usize>,
    by_normalized_name: HashMap<String, usize>,
}

fn is_prerelease_cask_token(token: &str) -> bool {
    let lower = token.to_ascii_lowercase();
    lower.contains('@')
        || lower.ends_with("-beta")
        || lower.ends_with("-nightly")
        || lower.ends_with("-dev")
        || lower.ends_with("-canary")
        || lower.ends_with("-insiders")
}

fn insert_prefer_stable(
    map: &mut HashMap<String, usize>,
    key: String,
    idx: usize,
    entries: &[CaskCatalogEntry],
) {
    match map.get(&key).copied() {
        None => {
            map.insert(key, idx);
        }
        Some(existing_idx) => {
            let existing_pre = is_prerelease_cask_token(&entries[existing_idx].token);
            let candidate_pre = is_prerelease_cask_token(&entries[idx].token);
            if existing_pre && !candidate_pre {
                map.insert(key, idx);
            }
        }
    }
}

fn normalize_app_key(raw: &str) -> String {
    raw.chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

fn extract_app_filename(path_str: &str) -> Option<String> {
    let fname = Path::new(path_str).file_name()?.to_str()?;
    if fname.to_ascii_lowercase().ends_with(".app") {
        Some(fname.to_ascii_lowercase())
    } else {
        None
    }
}

fn collect_json_strings<'a>(val: &'a serde_json::Value, out: &mut Vec<&'a str>) {
    match val {
        serde_json::Value::String(s) => out.push(s.as_str()),
        serde_json::Value::Array(arr) => {
            for item in arr {
                collect_json_strings(item, out);
            }
        }
        _ => {}
    }
}

impl CaskCatalog {
    pub fn parse_json(raw: &str) -> Result<Self> {
        let entries: Vec<CaskCatalogEntry> = serde_json::from_str(raw)?;
        let mut by_token = HashMap::new();
        let mut by_app_bundle = HashMap::new();
        let mut by_uninstall_app = HashMap::new();
        let mut by_uninstall_quit = HashMap::new();
        let mut by_uninstall_other = HashMap::new();
        let mut by_normalized_name = HashMap::new();

        for (idx, entry) in entries.iter().enumerate() {
            by_token
                .entry(entry.token.to_ascii_lowercase())
                .or_insert(idx);

            let token_norm = normalize_app_key(&entry.token);
            if token_norm.len() >= 3 {
                insert_prefer_stable(&mut by_normalized_name, token_norm, idx, &entries);
            }
            for display in &entry.name {
                let norm = normalize_app_key(display);
                if norm.len() >= 3 {
                    insert_prefer_stable(&mut by_normalized_name, norm, idx, &entries);
                }
            }

            for artifact in &entry.artifacts {
                if let Some(app_arr) = artifact.get("app").and_then(|v| v.as_array()) {
                    let target = app_arr
                        .iter()
                        .find_map(|item| item.get("target").and_then(|t| t.as_str()));
                    if let Some(t) = target {
                        if let Some(fname) = extract_app_filename(t) {
                            insert_prefer_stable(&mut by_app_bundle, fname, idx, &entries);
                        }
                    } else if let Some(first) = app_arr.first().and_then(|v| v.as_str())
                        && let Some(fname) = extract_app_filename(first)
                    {
                        insert_prefer_stable(&mut by_app_bundle, fname, idx, &entries);
                    }
                }

                if let Some(uninstall_arr) = artifact.get("uninstall").and_then(|v| v.as_array()) {
                    for step in uninstall_arr {
                        if let Some(del_val) = step.get("delete") {
                            let mut paths = Vec::new();
                            collect_json_strings(del_val, &mut paths);
                            for p in paths {
                                if let Some(fname) = extract_app_filename(p) {
                                    insert_prefer_stable(
                                        &mut by_uninstall_app,
                                        fname,
                                        idx,
                                        &entries,
                                    );
                                }
                            }
                        }

                        if let Some(quit_val) = step.get("quit") {
                            let mut ids = Vec::new();
                            collect_json_strings(quit_val, &mut ids);
                            for id in ids {
                                let trimmed = id.trim();
                                if !trimmed.is_empty() && !trimmed.contains('*') {
                                    insert_prefer_stable(
                                        &mut by_uninstall_quit,
                                        trimmed.to_ascii_lowercase(),
                                        idx,
                                        &entries,
                                    );
                                }
                            }
                        }

                        for id_key in ["pkgutil", "launchctl"] {
                            if let Some(id_val) = step.get(id_key) {
                                let mut ids = Vec::new();
                                collect_json_strings(id_val, &mut ids);
                                for id in ids {
                                    let trimmed = id.trim();
                                    if !trimmed.is_empty() && !trimmed.contains('*') {
                                        insert_prefer_stable(
                                            &mut by_uninstall_other,
                                            trimmed.to_ascii_lowercase(),
                                            idx,
                                            &entries,
                                        );
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        Ok(Self {
            entries,
            by_token,
            by_app_bundle,
            by_uninstall_app,
            by_uninstall_quit,
            by_uninstall_other,
            by_normalized_name,
        })
    }

    fn match_by_token(&self, token: &str) -> Option<&CaskCatalogEntry> {
        self.by_token
            .get(&token.to_ascii_lowercase())
            .and_then(|&i| self.entries.get(i))
    }

    fn match_component(&self, comp: &Component) -> Option<&CaskCatalogEntry> {
        let app_file = comp
            .source_path
            .as_deref()
            .and_then(extract_app_filename)
            .or_else(|| Some(format!("{}.app", comp.name.to_ascii_lowercase())));

        // Tier 1: Exact `.app` bundle artifact match
        if let Some(ref fname) = app_file
            && let Some(&idx) = self.by_app_bundle.get(fname)
        {
            return self.entries.get(idx);
        }

        // Tier 2a: Exact `.app` path in `uninstall.delete` (e.g. `/Applications/lghub.app`)
        if let Some(ref fname) = app_file
            && let Some(&idx) = self.by_uninstall_app.get(fname)
        {
            return self.entries.get(idx);
        }

        // Tier 2b: Exact `bundle_id` in `uninstall.quit` (highest-confidence bundle ID)
        if let Some(ref bid) = comp.bundle_id
            && let Some(&idx) = self.by_uninstall_quit.get(&bid.to_ascii_lowercase())
        {
            return self.entries.get(idx);
        }

        // Tier 2c: Exact `bundle_id` in `uninstall.pkgutil` / `launchctl`
        if let Some(ref bid) = comp.bundle_id
            && let Some(&idx) = self.by_uninstall_other.get(&bid.to_ascii_lowercase())
        {
            return self.entries.get(idx);
        }

        // Tier 3: Normalized display name / app stem match against cask token or name[]
        let name_key = normalize_app_key(&comp.name);
        if name_key.len() >= 3
            && let Some(&idx) = self.by_normalized_name.get(&name_key)
        {
            return self.entries.get(idx);
        }

        if let Some(ref fname) = app_file {
            let stem = fname.trim_end_matches(".app");
            let stem_key = normalize_app_key(stem);
            if stem_key.len() >= 3
                && let Some(&idx) = self.by_normalized_name.get(&stem_key)
            {
                return self.entries.get(idx);
            }
        }

        None
    }
}

fn unknown_result(component: &Component, note: Option<String>) -> UpdateCheckResult {
    UpdateCheckResult {
        component: component.clone(),
        latest_version: None,
        status: UpdateStatus::Unknown,
        source_checked: None,
        matched_id: None,
        note,
    }
}

fn result_from_cask(component: &Component, cask: &CaskCatalogEntry) -> UpdateCheckResult {
    let latest = cask
        .version
        .as_deref()
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .map(ToString::to_string);

    match (&component.version, &latest) {
        (_, Some(lat)) if lat.eq_ignore_ascii_case("latest") => UpdateCheckResult {
            component: component.clone(),
            latest_version: Some(lat.clone()),
            status: UpdateStatus::Unknown,
            source_checked: Some("brew_cask_api".to_string()),
            matched_id: Some(cask.token.clone()),
            note: Some(format!(
                "Homebrew Cask '{}' tracks unversioned 'latest'",
                cask.token
            )),
        },
        (Some(cur), Some(lat)) => {
            let status = compare_versions(cur, lat);
            let note = if status == UpdateStatus::Ahead {
                if cask.auto_updates == Some(true) {
                    Some(format!(
                        "local version is newer than Homebrew Cask '{}' (app auto-updates)",
                        cask.token
                    ))
                } else {
                    Some(format!(
                        "local version is newer than Homebrew Cask '{}'",
                        cask.token
                    ))
                }
            } else {
                None
            };
            UpdateCheckResult {
                component: component.clone(),
                latest_version: Some(lat.clone()),
                status,
                source_checked: Some("brew_cask_api".to_string()),
                matched_id: Some(cask.token.clone()),
                note,
            }
        }
        _ => UpdateCheckResult {
            component: component.clone(),
            latest_version: latest,
            status: UpdateStatus::Unknown,
            source_checked: Some("brew_cask_api".to_string()),
            matched_id: Some(cask.token.clone()),
            note: None,
        },
    }
}

/// Checks latest versions for `components` using the default `curl` + system command runner.
pub fn check_updates(components: &[&Component]) -> UpdateReport {
    let runner = SystemCommandRunner {
        timeout: Duration::from_secs(25),
    };
    let http = CurlHttpClient::new(&runner);
    check_updates_with_clients(components, &runner, &http)
}

fn ensure_cask_catalog<'a>(
    cache: &'a mut Option<Option<CaskCatalog>>,
    http: &dyn HttpClient,
    warnings: &mut Vec<String>,
) -> Option<&'a CaskCatalog> {
    if cache.is_none() {
        match http.get_text(HOMEBREW_CASK_CATALOG_URL) {
            Ok(raw) => match CaskCatalog::parse_json(&raw) {
                Ok(cat) => *cache = Some(Some(cat)),
                Err(err) => {
                    warnings.push(format!(
                        "failed to parse Homebrew Cask catalog ({HOMEBREW_CASK_CATALOG_URL}): {err}"
                    ));
                    *cache = Some(None);
                }
            },
            Err(err) => {
                warnings.push(format!("failed to fetch Homebrew Cask catalog: {err}"));
                *cache = Some(None);
            }
        }
    }
    cache.as_ref().and_then(|opt| opt.as_ref())
}

/// Checks latest versions for `components` using injectable `CommandRunner` and `HttpClient`.
pub fn check_updates_with_clients(
    components: &[&Component],
    runner: &dyn CommandRunner,
    http: &dyn HttpClient,
) -> UpdateReport {
    let mut report = UpdateReport::default();
    if components.is_empty() {
        return report;
    }

    let needs_brew = components
        .iter()
        .any(|c| matches!(c.kind, ComponentKind::BrewFormula | ComponentKind::BrewCask));
    let brew_state = if needs_brew {
        fetch_brew_state(runner, &mut report.warnings)
    } else {
        BrewLocalState::default()
    };

    let mut cask_catalog: Option<Option<CaskCatalog>> = None;

    for &comp in components {
        let is_apple_system = comp.source != InstallSource::MacAppStore
            && comp
                .bundle_id
                .as_deref()
                .is_some_and(|bid| bid.starts_with("com.apple."));
        if is_apple_system {
            report
                .results
                .push(unknown_result(comp, Some("Apple system app".to_string())));
            continue;
        }

        // 1. Homebrew Formulae / Casks
        if comp.kind == ComponentKind::BrewFormula {
            if brew_state.available {
                let key = comp.name.to_ascii_lowercase();
                let tap_key = comp
                    .metadata
                    .get("tap")
                    .map(|t| format!("{}/{}", t.to_ascii_lowercase(), key));
                let outdated_ver = tap_key
                    .as_deref()
                    .and_then(|tk| brew_state.outdated_formulae.get(tk))
                    .or_else(|| brew_state.outdated_formulae.get(&key));
                if let Some(latest) = outdated_ver {
                    let status = comp
                        .version
                        .as_deref()
                        .map(|cur| compare_versions(cur, latest))
                        .unwrap_or(UpdateStatus::Unknown);
                    report.results.push(UpdateCheckResult {
                        component: comp.clone(),
                        latest_version: Some(latest.clone()),
                        status,
                        source_checked: Some("brew".to_string()),
                        matched_id: Some(comp.name.clone()),
                        note: None,
                    });
                } else if let Some(installed_ver) = brew_state.installed_formulae.get(&key) {
                    let status = comp
                        .version
                        .as_deref()
                        .map(|cur| compare_versions(cur, installed_ver))
                        .unwrap_or(UpdateStatus::Unknown);
                    report.results.push(UpdateCheckResult {
                        component: comp.clone(),
                        latest_version: Some(installed_ver.clone()),
                        status,
                        source_checked: Some("brew".to_string()),
                        matched_id: Some(comp.name.clone()),
                        note: None,
                    });
                } else {
                    report.results.push(unknown_result(
                        comp,
                        Some("not installed in local Homebrew".to_string()),
                    ));
                }
            } else {
                report.results.push(unknown_result(comp, None));
            }
            continue;
        }

        if comp.kind == ComponentKind::BrewCask {
            let key = comp.name.to_ascii_lowercase();
            let tap_key = comp
                .metadata
                .get("tap")
                .map(|t| format!("{}/{}", t.to_ascii_lowercase(), key));
            if brew_state.available {
                let outdated_ver = tap_key
                    .as_deref()
                    .and_then(|tk| brew_state.outdated_casks.get(tk))
                    .or_else(|| brew_state.outdated_casks.get(&key));
                if let Some(latest) = outdated_ver {
                    let status = comp
                        .version
                        .as_deref()
                        .map(|cur| compare_versions(cur, latest))
                        .unwrap_or(UpdateStatus::Unknown);
                    report.results.push(UpdateCheckResult {
                        component: comp.clone(),
                        latest_version: Some(latest.clone()),
                        status,
                        source_checked: Some("brew".to_string()),
                        matched_id: Some(comp.name.clone()),
                        note: None,
                    });
                    continue;
                } else if let Some(installed_ver) = brew_state.installed_casks.get(&key) {
                    let status = comp
                        .version
                        .as_deref()
                        .map(|cur| compare_versions(cur, installed_ver))
                        .unwrap_or(UpdateStatus::Unknown);
                    report.results.push(UpdateCheckResult {
                        component: comp.clone(),
                        latest_version: Some(installed_ver.clone()),
                        status,
                        source_checked: Some("brew".to_string()),
                        matched_id: Some(comp.name.clone()),
                        note: None,
                    });
                    continue;
                }
            }

            // Fallback to Homebrew Cask Catalog API when `brew` is unavailable or cask is not installed locally.
            if let Some(catalog) =
                ensure_cask_catalog(&mut cask_catalog, http, &mut report.warnings)
                && let Some(cask) = catalog.match_by_token(&comp.name)
            {
                report.results.push(result_from_cask(comp, cask));
            } else {
                report.results.push(unknown_result(comp, None));
            }
            continue;
        }

        // 2. macOS .app bundles
        if comp.kind == ComponentKind::OsApp {
            // 2a. Sparkle Appcast feed
            if let Some(feed_url) = comp.metadata.get("sparkle_feed_url")
                && is_safe_http_url(feed_url)
            {
                match http.get_text(feed_url) {
                    Ok(xml) => {
                        if let Some(latest) = parse_sparkle_appcast_latest(&xml) {
                            let status = comp
                                .version
                                .as_deref()
                                .map(|cur| compare_versions(cur, &latest))
                                .unwrap_or(UpdateStatus::Unknown);
                            report.results.push(UpdateCheckResult {
                                component: comp.clone(),
                                latest_version: Some(latest),
                                status,
                                source_checked: Some("sparkle".to_string()),
                                matched_id: Some(sanitize_url_for_log(feed_url)),
                                note: None,
                            });
                            continue;
                        }
                    }
                    Err(err) => {
                        report.warnings.push(format!(
                            "Sparkle feed fetch failed for '{}': {err}",
                            comp.name
                        ));
                    }
                }
            }

            // 2b. Mac App Store iTunes Lookup API
            if comp.source == InstallSource::MacAppStore {
                if let Some(ref bid) = comp.bundle_id {
                    let encoded = percent_encode_query(bid);
                    let primary_url = format!("{ITUNES_LOOKUP_BASE_URL}{encoded}");
                    let mut mas_version: Option<String> = None;
                    match http.get_text(&primary_url) {
                        Ok(raw) => match parse_itunes_lookup_version(&raw) {
                            Ok(Some(v)) => mas_version = Some(v),
                            Ok(None) => {
                                let jp_url = format!("{primary_url}&country=jp");
                                if let Ok(jp_raw) = http.get_text(&jp_url)
                                    && let Ok(Some(v)) = parse_itunes_lookup_version(&jp_raw)
                                {
                                    mas_version = Some(v);
                                }
                            }
                            Err(err) => {
                                report.warnings.push(format!(
                                    "iTunes lookup parse failed for '{}': {err}",
                                    comp.name
                                ));
                            }
                        },
                        Err(err) => {
                            report
                                .warnings
                                .push(format!("iTunes lookup failed for '{}': {err}", comp.name));
                        }
                    }

                    if let Some(latest) = mas_version {
                        let status = comp
                            .version
                            .as_deref()
                            .map(|cur| compare_versions(cur, &latest))
                            .unwrap_or(UpdateStatus::Unknown);
                        report.results.push(UpdateCheckResult {
                            component: comp.clone(),
                            latest_version: Some(latest),
                            status,
                            source_checked: Some("mas".to_string()),
                            matched_id: Some(bid.clone()),
                            note: None,
                        });
                    } else {
                        report.results.push(unknown_result(comp, None));
                    }
                } else {
                    report.results.push(unknown_result(comp, None));
                }
                continue;
            }

            // 2c. Manual .app -> Homebrew Cask Catalog API
            if let Some(catalog) =
                ensure_cask_catalog(&mut cask_catalog, http, &mut report.warnings)
                && let Some(cask) = catalog.match_component(comp)
            {
                report.results.push(result_from_cask(comp, cask));
                continue;
            }
        }

        // 3. GlobalCli / StrayBinary / unmatched apps
        report.results.push(unknown_result(comp, None));
    }

    report
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicUsize, Ordering as AtomicOrdering};

    use super::*;
    use crate::collectors::CommandOutput;

    struct MockHttp {
        responses: HashMap<String, Result<String, String>>,
        cask_fetches: AtomicUsize,
    }

    impl MockHttp {
        fn new(entries: Vec<(&str, Result<&str, &str>)>) -> Self {
            let responses = entries
                .into_iter()
                .map(|(k, v)| (k.to_string(), v.map(str::to_string).map_err(str::to_string)))
                .collect();
            Self {
                responses,
                cask_fetches: AtomicUsize::new(0),
            }
        }
    }

    impl HttpClient for MockHttp {
        fn get_text(&self, url: &str) -> Result<String> {
            if url == HOMEBREW_CASK_CATALOG_URL {
                self.cask_fetches.fetch_add(1, AtomicOrdering::Relaxed);
            }
            match self.responses.get(url) {
                Some(Ok(body)) => Ok(body.clone()),
                Some(Err(msg)) => bail!("{msg}"),
                None => bail!("unexpected URL: {url}"),
            }
        }
    }

    struct MockRunner {
        brew_outdated: Option<Result<CommandOutput, CommandError>>,
        brew_installed: Option<Result<CommandOutput, CommandError>>,
        recorded_calls: Mutex<Vec<(String, Vec<String>)>>,
    }

    impl MockRunner {
        fn new(
            brew_outdated: Option<Result<CommandOutput, CommandError>>,
            brew_installed: Option<Result<CommandOutput, CommandError>>,
        ) -> Self {
            Self {
                brew_outdated,
                brew_installed,
                recorded_calls: Mutex::new(Vec::new()),
            }
        }
    }

    impl CommandRunner for MockRunner {
        fn run(
            &self,
            program: &str,
            args: &[&str],
        ) -> std::result::Result<CommandOutput, CommandError> {
            self.recorded_calls.lock().unwrap().push((
                program.to_string(),
                args.iter().map(|s| (*s).to_string()).collect(),
            ));
            if program == "brew" {
                if args.first() == Some(&"outdated")
                    && let Some(ref res) = self.brew_outdated
                {
                    return res.clone();
                }
                if args.first() == Some(&"info")
                    && let Some(ref res) = self.brew_installed
                {
                    return res.clone();
                }
            }
            if program == "curl" {
                return Ok(CommandOutput {
                    status_code: 0,
                    stdout: "ok".into(),
                    stderr: String::new(),
                });
            }
            Err(CommandError::NotFound)
        }
    }

    #[test]
    fn compare_versions_handles_numeric_revisions_prereleases_builds_alphanum_and_latest() {
        assert_eq!(
            compare_versions("2026.8.1050085", "2026.8.1032159"),
            UpdateStatus::Ahead
        );
        assert_eq!(
            compare_versions("3.10.1050079", "3.0.1033034"),
            UpdateStatus::Ahead
        );
        assert_eq!(compare_versions("1.2.0", "1.10.0"), UpdateStatus::Outdated);
        assert_eq!(compare_versions("1.2", "1.2.0"), UpdateStatus::UpToDate);
        assert_eq!(compare_versions("v2.3.4", "2.3.4"), UpdateStatus::UpToDate);
        assert_eq!(
            compare_versions("14.1.0_1", "14.1.0_2"),
            UpdateStatus::Outdated
        );
        assert_eq!(
            compare_versions("1.2.3-beta.1", "1.2.3"),
            UpdateStatus::Outdated
        );
        assert_eq!(
            compare_versions("2.8.0,2.8.0-1", "2.8.0,2.8.0-2"),
            UpdateStatus::Outdated
        );
        assert_eq!(
            compare_versions("2.8.0,2.8.0-1", "2.8.0"),
            UpdateStatus::UpToDate
        );
        assert_eq!(compare_versions("3.8a", "3.10a"), UpdateStatus::Outdated);
        assert_eq!(
            compare_versions("1.0.0+build.1", "1.0.0"),
            UpdateStatus::UpToDate
        );
        assert_eq!(compare_versions("1.0.0", "latest"), UpdateStatus::Unknown);
    }

    #[test]
    fn parses_sparkle_appcast_without_tag_prefix_or_build_number_collision() {
        let xml = r#"<?xml version="1.0" encoding="utf-8"?>
<rss version="2.0" xmlns:sparkle="http://www.andymatuschak.org/xml-namespaces/sparkle">
  <channel>
    <items>
      <!-- <item><sparkle:shortVersionString>99.0.0</sparkle:shortVersionString></item> -->
      <item>
        <sparkle:version-extra>9999</sparkle:version-extra>
        <enclosure url="https://example.com/app-1.9.dmg" sparkle:shortVersionString="1.9.0" sparkle:version="190" />
      </item>
      <item>
        <sparkle:version>500</sparkle:version>
      </item>
      <item>
        <sparkle:shortVersionString>2.0.0</sparkle:shortVersionString>
        <sparkle:version>200</sparkle:version>
      </item>
    </items>
  </channel>
</rss>"#;
        // Must pick marketing version 2.0.0, NOT raw build number 500 or commented 99.0.0.
        assert_eq!(parse_sparkle_appcast_latest(xml), Some("2.0.0".to_string()));

        let build_only_xml = r#"<rss><channel><item><sparkle:version>42</sparkle:version></item><item><sparkle:version>100</sparkle:version></item></channel></rss>"#;
        assert_eq!(
            parse_sparkle_appcast_latest(build_only_xml),
            Some("100".to_string())
        );
    }

    #[test]
    fn url_validation_rejects_userinfo_private_loopback_and_non_http() {
        assert!(is_safe_http_url("https://example.com/appcast.xml"));
        assert!(is_safe_http_url("http://example.com:8080/appcast.xml"));
        assert!(!is_safe_http_url("file:///etc/passwd"));
        assert!(!is_safe_http_url("https://example.com/<REDACTED>"));
        assert!(!is_safe_http_url("https://example.com/a b"));
        assert!(!is_safe_http_url(
            "https://user:pass@example.com/appcast.xml"
        ));
        assert!(!is_safe_http_url("http://localhost:8080/admin"));
        assert!(!is_safe_http_url("http://127.0.0.1/secret"));
        assert!(!is_safe_http_url(
            "http://169.254.169.254/latest/meta-data/"
        ));
        assert!(!is_safe_http_url("http://10.0.0.1/internal"));
        assert!(!is_safe_http_url("http://192.168.1.1/router"));
        assert!(!is_safe_http_url("http://[::1]:8080/local"));
        assert!(!is_safe_http_url("http://[::ffff:127.0.0.1]/mapped"));
    }

    #[test]
    fn curl_http_client_enforces_redirect_and_filesize_limits_and_redacts_error_urls() {
        let runner = MockRunner::new(None, None);
        let client = CurlHttpClient::new(&runner);

        assert!(client.get_text("https://example.com/feed.xml").is_ok());
        let calls = runner.recorded_calls.lock().unwrap();
        assert_eq!(calls.len(), 1);
        let args = &calls[0].1;
        assert!(args.contains(&"--proto-redir".to_string()));
        assert!(args.contains(&"--max-redirs".to_string()));
        assert!(args.contains(&"--max-filesize".to_string()));
        drop(calls);

        let err = client
            .get_text("https://alice:supersecret@example.com/feed.xml?token=xyz")
            .unwrap_err()
            .to_string();
        assert!(!err.contains("supersecret"));
        assert!(!err.contains("token=xyz"));
    }

    #[test]
    fn brew_check_handles_stale_snapshot_uninstalled_formula_and_greedy_outdated() {
        let brew_outdated_json = r#"{
          "formulae": [{"name": "outdated-pkg", "current_version": "2.0.0"}],
          "casks": [{"name": "auto-cask", "current_version": "3.0.0"}]
        }"#;
        let brew_installed_json = r#"{
          "formulae": [
            {"name": "ripgrep", "installed": [{"version": "14.1.0"}]},
            {"name": "outdated-pkg", "installed": [{"version": "1.0.0"}]}
          ],
          "casks": [
            {"token": "raycast", "installed": "2.18.1"},
            {"token": "auto-cask", "installed": "2.0.0"}
          ]
        }"#;
        let cask_catalog_json = r#"[
          {"token": "foreign-cask", "name": ["Foreign Cask"], "version": "5.0.0", "artifacts": []}
        ]"#;

        let comps = [
            // Snapshot has older version (14.0.0) while host already upgraded to 14.1.0 (not in brew outdated)
            Component {
                name: "ripgrep".into(),
                kind: ComponentKind::BrewFormula,
                source: InstallSource::BrewFormula,
                version: Some("14.0.0".into()),
                bundle_id: None,
                source_path: None,
                has_auto_updater: Some(true),
                metadata: BTreeMap::new(),
            },
            // Foreign snapshot formula not installed on this host -> MUST be Unknown, NOT UpToDate
            Component {
                name: "not-installed-here".into(),
                kind: ComponentKind::BrewFormula,
                source: InstallSource::BrewFormula,
                version: Some("1.0.0".into()),
                bundle_id: None,
                source_path: None,
                has_auto_updater: Some(true),
                metadata: BTreeMap::new(),
            },
            // Auto-updating cask caught via --greedy
            Component {
                name: "auto-cask".into(),
                kind: ComponentKind::BrewCask,
                source: InstallSource::BrewCask,
                version: Some("2.0.0".into()),
                bundle_id: None,
                source_path: None,
                has_auto_updater: Some(true),
                metadata: BTreeMap::new(),
            },
            // Foreign snapshot cask not installed locally -> falls back to Cask Catalog API
            Component {
                name: "foreign-cask".into(),
                kind: ComponentKind::BrewCask,
                source: InstallSource::BrewCask,
                version: Some("4.0.0".into()),
                bundle_id: None,
                source_path: None,
                has_auto_updater: Some(true),
                metadata: BTreeMap::new(),
            },
        ];
        let refs: Vec<&Component> = comps.iter().collect();

        let runner = MockRunner::new(
            Some(Ok(CommandOutput {
                status_code: 0,
                stdout: brew_outdated_json.into(),
                stderr: String::new(),
            })),
            Some(Ok(CommandOutput {
                status_code: 0,
                stdout: brew_installed_json.into(),
                stderr: String::new(),
            })),
        );
        let http = MockHttp::new(vec![(HOMEBREW_CASK_CATALOG_URL, Ok(cask_catalog_json))]);

        let report = check_updates_with_clients(&refs, &runner, &http);
        let by_name = |n: &str| {
            report
                .results
                .iter()
                .find(|r| r.component.name == n)
                .unwrap()
        };

        // Ensure `--greedy` was passed to `brew outdated`
        let calls = runner.recorded_calls.lock().unwrap();
        assert!(calls[0].1.contains(&"--greedy".to_string()));
        drop(calls);

        let rg = by_name("ripgrep");
        assert_eq!(rg.status, UpdateStatus::Outdated);
        assert_eq!(rg.latest_version.as_deref(), Some("14.1.0"));

        let foreign_formula = by_name("not-installed-here");
        assert_eq!(foreign_formula.status, UpdateStatus::Unknown);
        assert_eq!(foreign_formula.latest_version, None);

        let auto_cask = by_name("auto-cask");
        assert_eq!(auto_cask.status, UpdateStatus::Outdated);
        assert_eq!(auto_cask.latest_version.as_deref(), Some("3.0.0"));

        let foreign_cask = by_name("foreign-cask");
        assert_eq!(foreign_cask.status, UpdateStatus::Outdated);
        assert_eq!(foreign_cask.latest_version.as_deref(), Some("5.0.0"));
        assert_eq!(
            foreign_cask.source_checked.as_deref(),
            Some("brew_cask_api")
        );
    }

    #[test]
    fn cask_catalog_prefers_stable_channel_over_prerelease_variants() {
        let cask_json = r#"[
          {
            "token": "demo-app@beta",
            "name": ["Demo App"],
            "version": "9.0.0-beta.1",
            "artifacts": [{"app": ["Demo App.app"]}]
          },
          {
            "token": "demo-app",
            "name": ["Demo App"],
            "version": "2.1.0",
            "artifacts": [{"app": ["Demo App.app"]}]
          }
        ]"#;
        let catalog = CaskCatalog::parse_json(cask_json).unwrap();
        let comp = Component {
            name: "Demo App".into(),
            kind: ComponentKind::OsApp,
            source: InstallSource::Manual,
            version: Some("2.0.0".into()),
            bundle_id: None,
            source_path: Some("/Applications/Demo App.app".into()),
            has_auto_updater: Some(false),
            metadata: BTreeMap::new(),
        };
        let matched = catalog.match_component(&comp).unwrap();
        assert_eq!(matched.token, "demo-app");
    }

    #[test]
    fn checks_sparkle_mas_brew_and_tiered_cask_catalog_including_logitech_apps() {
        let cask_json = r#"[
          {
            "token": "logitech-g-hub",
            "name": ["Logitech G HUB"],
            "version": "2026.8.1032159",
            "auto_updates": true,
            "artifacts": [
              { "uninstall": [{ "quit": ["com.logi.ghub"], "delete": ["/Applications/lghub.app"] }] }
            ]
          },
          {
            "token": "logi-options+",
            "name": ["Logitech Options+"],
            "version": "3.0.1033034",
            "auto_updates": true,
            "artifacts": [
              { "uninstall": [{ "quit": "com.logi.optionsplus", "delete": "/Applications/logioptionsplus.app" }] }
            ]
          },
          {
            "token": "boom-3d",
            "name": ["Boom 3D"],
            "version": "3.1.0",
            "artifacts": [
              { "app": ["Boom 3D.app"] }
            ]
          },
          {
            "token": "rolling-tool",
            "name": ["Rolling Tool"],
            "version": "latest",
            "artifacts": [
              { "app": ["Rolling Tool.app"] }
            ]
          }
        ]"#;

        let sparkle_xml = r#"<rss><channel><item><enclosure sparkle:shortVersionString="2.5.0" /></item></channel></rss>"#;
        let mas_json = r#"{"resultCount": 1, "results": [{"version": "7.75"}]}"#;
        let brew_outdated_json = r#"{
          "formulae": [{"name": "ripgrep", "current_version": "14.2.0"}],
          "casks": []
        }"#;
        let brew_installed_json = r#"{
          "formulae": [{"name": "ripgrep", "installed": [{"version": "14.1.0"}]}],
          "casks": [{"token": "raycast", "installed": "2.18.1"}]
        }"#;

        let mut sparkle_meta = BTreeMap::new();
        sparkle_meta.insert("updater".into(), "sparkle".into());
        sparkle_meta.insert(
            "sparkle_feed_url".into(),
            "https://example.com/sparkle.xml".into(),
        );

        let comps = vec![
            Component {
                name: "lghub".into(),
                kind: ComponentKind::OsApp,
                source: InstallSource::Manual,
                version: Some("2026.8.1050085".into()),
                bundle_id: Some("com.logi.ghub".into()),
                source_path: Some("/Applications/lghub.app".into()),
                has_auto_updater: Some(false),
                metadata: BTreeMap::new(),
            },
            Component {
                name: "logioptionsplus".into(),
                kind: ComponentKind::OsApp,
                source: InstallSource::Manual,
                version: Some("3.10.1050079".into()),
                bundle_id: Some("com.logi.optionsplus".into()),
                source_path: Some("/Applications/logioptionsplus.app".into()),
                has_auto_updater: Some(false),
                metadata: BTreeMap::new(),
            },
            Component {
                name: "Boom 3D".into(),
                kind: ComponentKind::OsApp,
                source: InstallSource::Manual,
                version: Some("3.0.1".into()),
                bundle_id: Some("com.globaldelight.Boom3D".into()),
                source_path: Some("/Applications/Boom 3D.app".into()),
                has_auto_updater: Some(false),
                metadata: BTreeMap::new(),
            },
            Component {
                name: "Rolling Tool".into(),
                kind: ComponentKind::OsApp,
                source: InstallSource::Manual,
                version: Some("1.0.0".into()),
                bundle_id: Some("com.example.rolling".into()),
                source_path: Some("/Applications/Rolling Tool.app".into()),
                has_auto_updater: Some(false),
                metadata: BTreeMap::new(),
            },
            Component {
                name: "SparkleApp".into(),
                kind: ComponentKind::OsApp,
                source: InstallSource::Manual,
                version: Some("2.0.0".into()),
                bundle_id: Some("com.example.sparkle".into()),
                source_path: Some("/Applications/SparkleApp.app".into()),
                has_auto_updater: Some(true),
                metadata: sparkle_meta,
            },
            Component {
                name: "Amazon Kindle".into(),
                kind: ComponentKind::OsApp,
                source: InstallSource::MacAppStore,
                version: Some("7.72".into()),
                bundle_id: Some("com.amazon.Lassen".into()),
                source_path: Some("/Applications/Amazon Kindle.app".into()),
                has_auto_updater: Some(true),
                metadata: BTreeMap::new(),
            },
            Component {
                name: "Safari".into(),
                kind: ComponentKind::OsApp,
                source: InstallSource::Manual,
                version: Some("27.3".into()),
                bundle_id: Some("com.apple.Safari".into()),
                source_path: Some("/Applications/Safari.app".into()),
                has_auto_updater: Some(false),
                metadata: BTreeMap::new(),
            },
            Component {
                name: "Xcode".into(),
                kind: ComponentKind::OsApp,
                source: InstallSource::MacAppStore,
                version: Some("26.0".into()),
                bundle_id: Some("com.apple.dt.Xcode".into()),
                source_path: Some("/Applications/Xcode.app".into()),
                has_auto_updater: Some(true),
                metadata: BTreeMap::new(),
            },
            Component {
                name: "ripgrep".into(),
                kind: ComponentKind::BrewFormula,
                source: InstallSource::BrewFormula,
                version: Some("14.1.0".into()),
                bundle_id: None,
                source_path: None,
                has_auto_updater: Some(true),
                metadata: BTreeMap::new(),
            },
            Component {
                name: "raycast".into(),
                kind: ComponentKind::BrewCask,
                source: InstallSource::BrewCask,
                version: Some("2.18.1".into()),
                bundle_id: None,
                source_path: None,
                has_auto_updater: Some(true),
                metadata: BTreeMap::new(),
            },
        ];
        let refs: Vec<&Component> = comps.iter().collect();

        let http = MockHttp::new(vec![
            (HOMEBREW_CASK_CATALOG_URL, Ok(cask_json)),
            ("https://example.com/sparkle.xml", Ok(sparkle_xml)),
            (
                "https://itunes.apple.com/lookup?bundleId=com.amazon.Lassen",
                Ok(mas_json),
            ),
            (
                "https://itunes.apple.com/lookup?bundleId=com.apple.dt.Xcode",
                Ok(r#"{"resultCount": 1, "results": [{"version": "26.2"}]}"#),
            ),
        ]);
        let runner = MockRunner::new(
            Some(Ok(CommandOutput {
                status_code: 0,
                stdout: brew_outdated_json.into(),
                stderr: String::new(),
            })),
            Some(Ok(CommandOutput {
                status_code: 0,
                stdout: brew_installed_json.into(),
                stderr: String::new(),
            })),
        );

        let report = check_updates_with_clients(&refs, &runner, &http);
        assert!(
            report.warnings.is_empty(),
            "warnings: {:?}",
            report.warnings
        );
        // Catalog fetched only once for all manual apps
        assert_eq!(http.cask_fetches.load(AtomicOrdering::Relaxed), 1);

        let by_name = |n: &str| {
            report
                .results
                .iter()
                .find(|r| r.component.name == n)
                .unwrap()
        };

        let lghub = by_name("lghub");
        assert_eq!(lghub.status, UpdateStatus::Ahead);
        assert_eq!(lghub.latest_version.as_deref(), Some("2026.8.1032159"));
        assert_eq!(lghub.matched_id.as_deref(), Some("logitech-g-hub"));
        assert_eq!(lghub.source_checked.as_deref(), Some("brew_cask_api"));

        let logi = by_name("logioptionsplus");
        assert_eq!(logi.status, UpdateStatus::Ahead);
        assert_eq!(logi.matched_id.as_deref(), Some("logi-options+"));

        let boom = by_name("Boom 3D");
        assert_eq!(boom.status, UpdateStatus::Outdated);
        assert_eq!(boom.latest_version.as_deref(), Some("3.1.0"));
        assert_eq!(boom.matched_id.as_deref(), Some("boom-3d"));

        let rolling = by_name("Rolling Tool");
        assert_eq!(rolling.status, UpdateStatus::Unknown);
        assert_eq!(rolling.latest_version.as_deref(), Some("latest"));

        let sparkle = by_name("SparkleApp");
        assert_eq!(sparkle.status, UpdateStatus::Outdated);
        assert_eq!(sparkle.latest_version.as_deref(), Some("2.5.0"));
        assert_eq!(sparkle.source_checked.as_deref(), Some("sparkle"));

        let kindle = by_name("Amazon Kindle");
        assert_eq!(kindle.status, UpdateStatus::Outdated);
        assert_eq!(kindle.latest_version.as_deref(), Some("7.75"));
        assert_eq!(kindle.source_checked.as_deref(), Some("mas"));

        let safari = by_name("Safari");
        assert_eq!(safari.status, UpdateStatus::Unknown);
        assert_eq!(safari.note.as_deref(), Some("Apple system app"));

        let xcode = by_name("Xcode");
        assert_eq!(xcode.status, UpdateStatus::Outdated);
        assert_eq!(xcode.latest_version.as_deref(), Some("26.2"));
        assert_eq!(xcode.source_checked.as_deref(), Some("mas"));

        let rg = by_name("ripgrep");
        assert_eq!(rg.status, UpdateStatus::Outdated);
        assert_eq!(rg.latest_version.as_deref(), Some("14.2.0"));
        assert_eq!(rg.source_checked.as_deref(), Some("brew"));

        let raycast = by_name("raycast");
        assert_eq!(raycast.status, UpdateStatus::UpToDate);
        assert_eq!(raycast.latest_version.as_deref(), Some("2.18.1"));
        assert_eq!(raycast.source_checked.as_deref(), Some("brew"));
    }

    #[test]
    fn records_warning_and_returns_unknown_when_network_fails() {
        let comp = Component {
            name: "lghub".into(),
            kind: ComponentKind::OsApp,
            source: InstallSource::Manual,
            version: Some("2026.8.1050085".into()),
            bundle_id: Some("com.logi.ghub".into()),
            source_path: Some("/Applications/lghub.app".into()),
            has_auto_updater: Some(false),
            metadata: BTreeMap::new(),
        };
        let http = MockHttp::new(vec![(HOMEBREW_CASK_CATALOG_URL, Err("network offline"))]);
        let runner = MockRunner::new(None, None);

        let report = check_updates_with_clients(&[&comp], &runner, &http);
        assert_eq!(report.results.len(), 1);
        assert_eq!(report.results[0].status, UpdateStatus::Unknown);
        assert_eq!(report.warnings.len(), 1);
        assert!(report.warnings[0].contains("network offline"));
    }
}
