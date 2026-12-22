use std::collections::BTreeMap;
use std::path::Path;

/// Normalizes all occurrences of `home_dir` inside `input` to `~`,
/// avoiding false matches on sibling prefixes such as `/Users/alice2`.
pub fn normalize_home_path(input: &str, home_dir: &Path) -> String {
    let home_str = home_dir.to_string_lossy();
    let trimmed_home = home_str.trim_end_matches('/');
    if trimmed_home.is_empty() {
        return input.to_string();
    }

    let mut result = String::with_capacity(input.len());
    let mut rest = input;

    while let Some(idx) = rest.find(trimmed_home) {
        let before = &rest[..idx];
        let after = &rest[idx + trimmed_home.len()..];

        let valid_before = before
            .chars()
            .next_back()
            .is_none_or(|c| !c.is_ascii_alphanumeric() && c != '_' && c != '-' && c != '.');
        let valid_after = after.chars().next().is_none_or(|c| {
            c == '/' || c.is_whitespace() || matches!(c, '"' | '\'' | ')' | ']' | ',' | ';' | ':')
        });

        result.push_str(before);
        if valid_before && valid_after {
            result.push('~');
        } else {
            result.push_str(trimmed_home);
        }
        rest = after;
    }

    result.push_str(rest);
    result
}

/// Returns true if an environment variable, flag, query param, or header key name indicates a secret.
pub fn is_secret_key(key: &str) -> bool {
    let upper = key.to_ascii_uppercase();
    const KEYWORDS: &[&str] = &[
        "KEY",
        "TOKEN",
        "SECRET",
        "PASSWORD",
        "PASSWD",
        "CREDENTIAL",
        "AUTHORIZATION",
        "AUTH",
        "PRIVATE",
        "COOKIE",
        "BEARER",
    ];
    KEYWORDS.iter().any(|kw| upper.contains(kw))
}

fn is_valid_env_var_name(name: &str) -> bool {
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// Returns true only for strict env var references like `${OPENAI_API_KEY}` or `$API_KEY`.
pub fn is_strict_env_ref(value: &str) -> bool {
    let trimmed = value.trim();
    if let Some(inner) = trimmed.strip_prefix("${").and_then(|s| s.strip_suffix('}')) {
        return is_valid_env_var_name(inner);
    }
    if let Some(inner) = trimmed.strip_prefix('$') {
        return is_valid_env_var_name(inner);
    }
    false
}

fn has_known_token_prefix(trimmed: &str) -> bool {
    const CASE_SENSITIVE_PREFIXES: &[&str] = &[
        "sk-",
        "ghp_",
        "gho_",
        "github_pat_",
        "xoxb-",
        "xoxp-",
        "AIza",
        "AKIA",
        "glpat-",
    ];
    if CASE_SENSITIVE_PREFIXES
        .iter()
        .any(|p| trimmed.starts_with(p))
    {
        return true;
    }
    let lower = trimmed.to_ascii_lowercase();
    lower.starts_with("bearer ") || lower.starts_with("basic ")
}

/// Returns true if a non-placeholder value appears to be a plaintext secret.
pub fn looks_like_inline_secret(key: &str, value: &str) -> bool {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return false;
    }

    if is_strict_env_ref(trimmed)
        || (trimmed.starts_with('<') && trimmed.ends_with('>') && !trimmed.contains(' '))
        || trimmed.eq_ignore_ascii_case("changeme")
        || trimmed.eq_ignore_ascii_case("your_api_key")
        || trimmed.eq_ignore_ascii_case("your-api-key")
        || trimmed == "<REDACTED>"
    {
        return false;
    }

    if has_known_token_prefix(trimmed) {
        return true;
    }

    is_secret_key(key) && trimmed.len() >= 8
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RedactedEnvSummary {
    /// Sorted list of all environment variable keys (values are never stored).
    pub env_keys: Vec<String>,
    /// Sorted list of keys whose values appeared to be inline plaintext secrets.
    pub inline_secret_keys: Vec<String>,
}

/// Extracts only key names and inline-secret flags from an env/header map,
/// discarding all raw values at parse time.
pub fn redact_env_map<'a, I>(entries: I) -> RedactedEnvSummary
where
    I: IntoIterator<Item = (&'a str, &'a str)>,
{
    let mut env_keys = Vec::new();
    let mut inline_secret_keys = Vec::new();

    for (key, value) in entries {
        env_keys.push(key.to_string());
        if looks_like_inline_secret(key, value) {
            inline_secret_keys.push(key.to_string());
        }
    }

    env_keys.sort();
    env_keys.dedup();
    inline_secret_keys.sort();
    inline_secret_keys.dedup();

    RedactedEnvSummary {
        env_keys,
        inline_secret_keys,
    }
}

/// Convenience helper for `BTreeMap<String, String>`.
pub fn redact_btreemap(map: &BTreeMap<String, String>) -> RedactedEnvSummary {
    redact_env_map(map.iter().map(|(k, v)| (k.as_str(), v.as_str())))
}

/// Extracts a string representation for JSON values (including non-string numbers/objects)
/// so secret scanning does not skip non-string `env` or `headers` entries.
pub fn json_value_to_inspectable(val: &serde_json::Value) -> String {
    match val {
        serde_json::Value::String(s) => s.clone(),
        serde_json::Value::Null => String::new(),
        other => other.to_string(),
    }
}

fn redact_url_value(input: &str, home_dir: &Path) -> Option<(String, Vec<String>)> {
    let scheme_pos = input.find("://")?;
    let scheme = &input[..scheme_pos];
    if scheme.is_empty()
        || !scheme
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '+' || c == '-' || c == '.')
    {
        return None;
    }

    let mut detected = Vec::new();
    let after_scheme = &input[scheme_pos + 3..];
    let (before_frag, frag_opt) = match after_scheme.split_once('#') {
        Some((b, f)) => (b, Some(f)),
        None => (after_scheme, None),
    };
    let (base_and_path, query_opt) = match before_frag.split_once('?') {
        Some((b, q)) => (b, Some(q)),
        None => (before_frag, None),
    };

    let (authority, path_rest) = match base_and_path.find('/') {
        Some(idx) => (&base_and_path[..idx], &base_and_path[idx..]),
        None => (base_and_path, ""),
    };

    let sanitized_authority = if let Some((_userinfo, host)) = authority.rsplit_once('@') {
        detected.push("url:userinfo".to_string());
        format!("<REDACTED>@{host}")
    } else {
        authority.to_string()
    };

    let sanitized_query = query_opt.map(|q| {
        q.split('&')
            .map(|pair| {
                if let Some((k, v)) = pair.split_once('=')
                    && looks_like_inline_secret(k, v)
                {
                    detected.push(format!("url_query:{k}"));
                    return format!("{k}=<REDACTED>");
                }
                pair.to_string()
            })
            .collect::<Vec<_>>()
            .join("&")
    });

    let sanitized_frag = frag_opt.map(|f| {
        if f.contains('=') {
            f.split('&')
                .map(|pair| {
                    if let Some((k, v)) = pair.split_once('=')
                        && looks_like_inline_secret(k, v)
                    {
                        detected.push(format!("url_fragment:{k}"));
                        return format!("{k}=<REDACTED>");
                    }
                    pair.to_string()
                })
                .collect::<Vec<_>>()
                .join("&")
        } else if has_known_token_prefix(f.trim()) {
            detected.push("url:fragment_token".to_string());
            "<REDACTED>".to_string()
        } else {
            f.to_string()
        }
    });

    let mut rebuilt = format!("{scheme}://{sanitized_authority}{path_rest}");
    if let Some(q) = sanitized_query {
        rebuilt.push('?');
        rebuilt.push_str(&q);
    }
    if let Some(f) = sanitized_frag {
        rebuilt.push('#');
        rebuilt.push_str(&f);
    }
    Some((normalize_home_path(&rebuilt, home_dir), detected))
}

fn redact_header_value(input: &str) -> Option<(String, Vec<String>)> {
    let (raw_name, raw_val) = input.split_once(':')?;
    let name = raw_name.trim();
    if name.is_empty()
        || !name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return None;
    }
    // Avoid misclassifying URLs (scheme://...) as headers.
    if raw_val.starts_with("//") {
        return None;
    }

    let val_trimmed = raw_val.trim();
    if val_trimmed.is_empty()
        || is_strict_env_ref(val_trimmed)
        || val_trimmed == "<REDACTED>"
        || (val_trimmed.starts_with('<')
            && val_trimmed.ends_with('>')
            && !val_trimmed.contains(' '))
    {
        return None;
    }

    if is_secret_key(name) || has_known_token_prefix(val_trimmed) {
        return Some((
            format!("{name}: <REDACTED>"),
            vec![format!("header:{name}")],
        ));
    }
    None
}

/// Sanitizes credentials in a URL (userinfo, query params, fragments), HTTP header (`Name: Value`),
/// or a single CLI argument (`--flag=value`), and normalizes any embedded home directory paths.
pub fn redact_arg_or_url(input: &str, home_dir: &Path) -> (String, Vec<String>) {
    // 1. Direct URL form: scheme://...
    if let Some(res) = redact_url_value(input, home_dir) {
        return res;
    }

    // 2. Direct HTTP header form: Authorization: Bearer ... / X-Api-Key: ...
    if let Some(res) = redact_header_value(input) {
        return res;
    }

    // 3. Flag/key=value form: --url=https://..., --header=Authorization: ..., --api-key=sk-...
    if let Some((flag, val)) = input.split_once('=') {
        if let Some((clean_url, found)) = redact_url_value(val, home_dir) {
            return (format!("{flag}={clean_url}"), found);
        }
        if let Some((clean_header, found)) = redact_header_value(val) {
            return (format!("{flag}={clean_header}"), found);
        }
        let key_name = flag.trim_start_matches('-');
        if looks_like_inline_secret(key_name, val) {
            return (
                format!("{flag}=<REDACTED>"),
                vec![format!("arg:{key_name}")],
            );
        }
    }

    // 4. Standalone token value
    if has_known_token_prefix(input.trim()) {
        return (
            "<REDACTED>".to_string(),
            vec!["arg:inline_token".to_string()],
        );
    }

    (normalize_home_path(input, home_dir), Vec::new())
}

enum NextArgExpect {
    SecretForFlag(String),
    Header,
}

/// Sanitizes a slice of CLI arguments, handling `--token=SECRET`, `--token SECRET`,
/// `--header=...`, `-H "Authorization: Bearer ..."`, and embedded URLs.
pub fn redact_args(args: &[String], home_dir: &Path) -> (Vec<String>, Vec<String>) {
    let mut sanitized = Vec::with_capacity(args.len());
    let mut detected = Vec::new();
    let mut expect_next: Option<NextArgExpect> = None;

    for arg in args {
        if let Some(expected) = expect_next.take() {
            match expected {
                NextArgExpect::SecretForFlag(flag_key) => {
                    if !arg.starts_with('-') && looks_like_inline_secret(&flag_key, arg) {
                        detected.push(format!("arg:{flag_key}"));
                        sanitized.push("<REDACTED>".to_string());
                        continue;
                    }
                }
                NextArgExpect::Header => {
                    if let Some((clean_header, mut found)) = redact_header_value(arg) {
                        sanitized.push(clean_header);
                        detected.append(&mut found);
                        continue;
                    }
                }
            }
        }

        if arg == "-H" || arg == "--header" {
            expect_next = Some(NextArgExpect::Header);
            sanitized.push(arg.clone());
            continue;
        }

        if arg.starts_with('-') && !arg.contains('=') {
            let key_name = arg.trim_start_matches('-');
            if is_secret_key(key_name) {
                expect_next = Some(NextArgExpect::SecretForFlag(key_name.to_string()));
                sanitized.push(arg.clone());
                continue;
            }
        }

        let (clean, mut found) = redact_arg_or_url(arg, home_dir);
        sanitized.push(clean);
        detected.append(&mut found);
    }

    detected.sort();
    detected.dedup();
    (sanitized, detected)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_embedded_home_directory_paths_without_prefix_collisions() {
        let home = Path::new("/Users/alice");
        assert_eq!(
            normalize_home_path("/Users/alice/apps/demo/.agents/mcp_config.json", home),
            "~/apps/demo/.agents/mcp_config.json"
        );
        assert_eq!(
            normalize_home_path("--config=/Users/alice/apps/demo/cfg.toml", home),
            "--config=~/apps/demo/cfg.toml"
        );
        assert_eq!(
            normalize_home_path("error at /Users/alice/a and /Users/alice/b", home),
            "error at ~/a and ~/b"
        );
        assert_eq!(normalize_home_path("/Users/alice", home), "~");
        assert_eq!(
            normalize_home_path("/Users/alice2/other", home),
            "/Users/alice2/other"
        );
        assert_eq!(
            normalize_home_path("/Applications/Safari.app", home),
            "/Applications/Safari.app"
        );
    }

    #[test]
    fn tightens_env_ref_exemption_and_case_insensitive_bearer() {
        assert!(is_strict_env_ref("${OPENAI_API_KEY}"));
        assert!(is_strict_env_ref("$API_KEY"));
        assert!(!is_strict_env_ref("$1234secret"));
        assert!(!is_strict_env_ref("${API_KEY}extra_secret"));

        assert!(looks_like_inline_secret("API_KEY", "$1234secret_value"));
        assert!(looks_like_inline_secret("HEADER", "bearer abc123456789"));
        assert!(looks_like_inline_secret("HEADER", "BEARER abc123456789"));
        assert!(!looks_like_inline_secret("API_KEY", "${OPENAI_API_KEY}"));
    }

    #[test]
    fn redacts_args_urls_fragments_and_headers() {
        let home = Path::new("/Users/alice");
        let flag_url = format!(
            "--url={}://alice:supersecret@localhost:8080/mcp?token=ghp_1234567890abcdef#access_token=sk-proj-fragsecret123&view=1",
            "https"
        );
        let args = vec![
            "--config=/Users/alice/cfg.toml".to_string(),
            "--api-key=sk-proj-secret1234567890".to_string(),
            "--token".to_string(),
            "ghp_1234567890abcdef".to_string(),
            flag_url,
            "-H".to_string(),
            "Authorization: Bearer topsecret999".to_string(),
            "--header=X-Api-Key: shortkey".to_string(),
        ];
        let (clean_args, found) = redact_args(&args, home);
        assert_eq!(clean_args[0], "--config=~/cfg.toml");
        assert_eq!(clean_args[1], "--api-key=<REDACTED>");
        assert_eq!(clean_args[2], "--token");
        assert_eq!(clean_args[3], "<REDACTED>");
        assert!(!clean_args[4].contains("supersecret"));
        assert!(!clean_args[4].contains("ghp_1234567890abcdef"));
        assert!(!clean_args[4].contains("sk-proj-fragsecret123"));
        assert!(clean_args[4].contains("<REDACTED>@localhost:8080"));
        assert!(clean_args[4].contains("token=<REDACTED>#access_token=<REDACTED>&view=1"));
        assert_eq!(clean_args[5], "-H");
        assert_eq!(clean_args[6], "Authorization: <REDACTED>");
        assert_eq!(clean_args[7], "--header=X-Api-Key: <REDACTED>");

        assert!(found.contains(&"arg:api-key".to_string()));
        assert!(found.contains(&"arg:token".to_string()));
        assert!(found.contains(&"url:userinfo".to_string()));
        assert!(found.contains(&"url_query:token".to_string()));
        assert!(found.contains(&"url_fragment:access_token".to_string()));
        assert!(found.contains(&"header:Authorization".to_string()));
        assert!(found.contains(&"header:X-Api-Key".to_string()));

        // Raw token directly in fragment
        let raw_frag_url = format!("{}://localhost/cb#Bearer secret_token_xyz", "https");
        let (clean_frag, frag_found) = redact_arg_or_url(&raw_frag_url, home);
        assert!(!clean_frag.contains("secret_token_xyz"));
        assert!(clean_frag.ends_with("#<REDACTED>"));
        assert_eq!(frag_found, vec!["url:fragment_token"]);
    }

    #[test]
    fn redacts_inline_secrets_and_ignores_env_references() {
        let mut env = BTreeMap::new();
        env.insert(
            "OPENAI_API_KEY".to_string(),
            "sk-proj-secret1234567890".to_string(),
        );
        env.insert(
            "ANTHROPIC_API_KEY".to_string(),
            "${ANTHROPIC_API_KEY}".to_string(),
        );
        env.insert("LOG_LEVEL".to_string(), "debug".to_string());
        env.insert(
            "CUSTOM_HEADER".to_string(),
            "ghp_1234567890abcdef".to_string(),
        );

        let summary = redact_btreemap(&env);
        assert_eq!(
            summary.env_keys,
            vec![
                "ANTHROPIC_API_KEY",
                "CUSTOM_HEADER",
                "LOG_LEVEL",
                "OPENAI_API_KEY"
            ]
        );
        assert_eq!(
            summary.inline_secret_keys,
            vec!["CUSTOM_HEADER", "OPENAI_API_KEY"]
        );

        let serialized = format!("{summary:?}");
        assert!(!serialized.contains("sk-proj-secret1234567890"));
        assert!(!serialized.contains("ghp_1234567890abcdef"));
    }
}
