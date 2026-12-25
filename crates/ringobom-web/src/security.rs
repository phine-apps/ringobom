use anyhow::{Result, anyhow};
use axum::extract::{Request, State};
use axum::http::{HeaderMap, HeaderValue, Method, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};

use crate::error::ApiError;
use crate::state::AppState;

pub const CSRF_TOKEN_HEADER: &str = "x-ringobom-token";

pub const CSP_HEADER_VALUE: &str = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'";

/// Generates a 32-byte CSPRNG session token hex-encoded to 64 lowercase ASCII chars.
pub fn generate_csrf_token() -> Result<String> {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes)
        .map_err(|e| anyhow!("failed to read OS randomness for CSRF token: {e}"))?;
    let mut out = String::with_capacity(64);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    Ok(out)
}

/// Constant-time byte slice equality check for CSRF tokens.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn parse_loopback_authority(raw: &str, expected_port: Option<u16>) -> Option<(String, u16)> {
    if raw.is_empty()
        || raw.contains('@')
        || raw.contains('/')
        || raw.contains('\\')
        || raw.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return None;
    }

    let (host, port_str) = if let Some(rest) = raw.strip_prefix('[') {
        let (ipv6, tail) = rest.split_once(']')?;
        if ipv6 != "::1" {
            return None;
        }
        if tail.is_empty() {
            ("[::1]", None)
        } else {
            let p = tail.strip_prefix(':')?;
            ("[::1]", Some(p))
        }
    } else if let Some((h, p)) = raw.split_once(':') {
        // Reject multiple colons (non-bracketed IPv6 or malformed port)
        if p.contains(':') {
            return None;
        }
        (h, Some(p))
    } else {
        (raw, None)
    };

    let host_lower = host.to_ascii_lowercase();
    if host_lower != "127.0.0.1" && host_lower != "localhost" && host_lower != "[::1]" {
        return None;
    }

    let parsed_port = match port_str {
        Some(p) => {
            if p.is_empty() || p.starts_with('0') || !p.chars().all(|c| c.is_ascii_digit()) {
                return None;
            }
            match p.parse::<u16>() {
                Ok(n) if n > 0 => Some(n),
                _ => return None,
            }
        }
        None => None,
    };

    if let Some(exp) = expected_port {
        let matches = match parsed_port {
            Some(p) => p == exp,
            None => exp == 80,
        };
        if !matches {
            return None;
        }
    }

    Some((host_lower, parsed_port.unwrap_or(80)))
}

fn parse_validated_host(headers: &HeaderMap, expected_port: Option<u16>) -> Option<(String, u16)> {
    let mut values = headers.get_all(header::HOST).iter();
    let first = values.next()?;
    if values.next().is_some() {
        // Duplicate Host header
        return None;
    }
    first
        .to_str()
        .ok()
        .and_then(|raw| parse_loopback_authority(raw, expected_port))
}

/// Validates that exactly one `Host` header exists and points strictly to loopback.
pub fn validate_host_header(headers: &HeaderMap, expected_port: Option<u16>) -> bool {
    parse_validated_host(headers, expected_port).is_some()
}

/// Validates optional `Origin` and `Sec-Fetch-Site` headers against loopback same-origin policy.
pub fn validate_origin_and_fetch_site(headers: &HeaderMap, expected_port: Option<u16>) -> bool {
    let mut fetch_sites = headers.get_all("sec-fetch-site").iter();
    if let Some(first) = fetch_sites.next() {
        if fetch_sites.next().is_some() {
            return false;
        }
        let Ok(val) = first.to_str() else {
            return false;
        };
        let lower = val.trim().to_ascii_lowercase();
        if lower != "same-origin" && lower != "none" {
            return false;
        }
    }

    let mut origins = headers.get_all(header::ORIGIN).iter();
    if let Some(first) = origins.next() {
        if origins.next().is_some() {
            return false;
        }
        let Ok(origin_str) = first.to_str() else {
            return false;
        };
        let Some(authority) = origin_str.strip_prefix("http://") else {
            return false;
        };
        let Some(origin_auth) = parse_loopback_authority(authority, expected_port) else {
            return false;
        };
        if headers.contains_key(header::HOST) {
            let Some(host_auth) = parse_validated_host(headers, expected_port) else {
                return false;
            };
            if origin_auth != host_auth {
                return false;
            }
        }
    }

    true
}

fn attach_security_headers(response: &mut Response, no_store: bool) {
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(CSP_HEADER_VALUE),
    );
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    headers.insert(
        header::HeaderName::from_static("cross-origin-resource-policy"),
        HeaderValue::from_static("same-origin"),
    );
    if no_store {
        headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    } else {
        headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
    }
}

pub async fn security_middleware(
    State(state): State<AppState>,
    req: Request,
    next: Next,
) -> Response {
    let path = req.uri().path().to_string();
    let method = req.method().clone();
    let is_api = path.starts_with("/api/");
    let no_store = is_api || path == "/";

    if !validate_host_header(req.headers(), state.expected_port) {
        let mut resp =
            ApiError::forbidden("Host header must be a valid loopback address").into_response();
        attach_security_headers(&mut resp, true);
        return resp;
    }

    if (is_api || method != Method::GET && method != Method::HEAD)
        && !validate_origin_and_fetch_site(req.headers(), state.expected_port)
    {
        let mut resp = ApiError::forbidden("Cross-origin request rejected").into_response();
        attach_security_headers(&mut resp, true);
        return resp;
    }

    if method != Method::GET && method != Method::HEAD {
        let mut tokens = req.headers().get_all(CSRF_TOKEN_HEADER).iter();
        let valid_token = match (tokens.next(), tokens.next()) {
            (Some(first), None) => first
                .to_str()
                .ok()
                .is_some_and(|tok| constant_time_eq(tok.as_bytes(), state.csrf_token.as_bytes())),
            _ => false,
        };

        if !valid_token {
            let mut resp =
                ApiError::forbidden("Missing or invalid X-Ringobom-Token header").into_response();
            attach_security_headers(&mut resp, true);
            return resp;
        }
    }

    let mut resp = next.run(req).await;
    attach_security_headers(&mut resp, no_store);
    resp
}
