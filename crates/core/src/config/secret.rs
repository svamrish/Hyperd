use std::fmt;

use serde::{Deserialize, Serialize};

const REDACTED: &str = "***REDACTED***";

/// Wrapper for secret configuration strings that redacts values in `Debug` and `Display`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Secret(String);

impl Secret {
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    /// Expose the underlying secret value. Use only at the point of authentication.
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(REDACTED)
    }
}

impl fmt::Display for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(REDACTED)
    }
}

/// Scrub common credential patterns from error messages and log strings so secrets are never
/// leaked in `/readyz`, `hyperd doctor`, or MCP error responses.
///
/// Redacts:
/// - Passwords embedded in URLs/DSNs (`scheme://user:password@host`)
/// - `Bearer <token>` values
/// - Sensitive key-value pairs (`password=`, `secret=`, `token=`, `api_key=`, `access_key=`)
/// - AWS access key IDs (`AKIA...` / `ASIA...`)
pub fn scrub_secrets(input: &str) -> String {
    let s = scrub_url_passwords(input);
    let s = scrub_bearer_tokens(&s);
    let s = scrub_kv_secrets(&s);
    scrub_aws_keys(&s)
}

fn scrub_url_passwords(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;

    while let Some(scheme_idx) = rest.find("://") {
        let after_scheme = scheme_idx + 3;
        out.push_str(&rest[..after_scheme]);
        let tail = &rest[after_scheme..];

        // Authority ends at whitespace, '/', '?', '#', '"', or '\''.
        let auth_end = tail
            .find(|c: char| c.is_whitespace() || matches!(c, '/' | '?' | '#' | '"' | '\''))
            .unwrap_or(tail.len());
        let authority = &tail[..auth_end];

        if let Some(at_pos) = authority.rfind('@') {
            let userinfo = &authority[..at_pos];
            if let Some(colon_pos) = userinfo.find(':') {
                out.push_str(&userinfo[..=colon_pos]);
                out.push_str(REDACTED);
                out.push_str(&authority[at_pos..]);
            } else {
                out.push_str(authority);
            }
        } else {
            out.push_str(authority);
        }
        rest = &tail[auth_end..];
    }

    out.push_str(rest);
    out
}

fn scrub_bearer_tokens(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let lower = input.to_ascii_lowercase();
    let bytes = input.as_bytes();
    let mut i = 0;

    while i < bytes.len() {
        if lower[i..].starts_with("bearer ") {
            out.push_str(&input[i..i + 7]);
            i += 7;
            while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                out.push(bytes[i] as char);
                i += 1;
            }
            let start = i;
            while i < bytes.len()
                && !bytes[i].is_ascii_whitespace()
                && !matches!(bytes[i], b'"' | b'\'' | b',' | b';' | b')' | b'}')
            {
                i += 1;
            }
            if i > start {
                out.push_str(REDACTED);
            }
        } else {
            let ch = input[i..].chars().next().unwrap_or(' ');
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

fn scrub_kv_secrets(input: &str) -> String {
    const KEYS: &[&str] = &[
        "password=",
        "passwd=",
        "secret=",
        "secret_access_key=",
        "access_key_id=",
        "access_key=",
        "api_key=",
        "apikey=",
        "token=",
    ];

    let mut out = String::with_capacity(input.len());
    let lower = input.to_ascii_lowercase();
    let bytes = input.as_bytes();
    let mut i = 0;

    while i < bytes.len() {
        let matched = KEYS.iter().find(|k| lower[i..].starts_with(**k));
        if let Some(key) = matched {
            let klen = key.len();
            out.push_str(&input[i..i + klen]);
            i += klen;
            let start = i;
            while i < bytes.len()
                && !bytes[i].is_ascii_whitespace()
                && !matches!(bytes[i], b'&' | b';' | b',' | b'"' | b'\'' | b')' | b'}')
            {
                i += 1;
            }
            if i > start {
                out.push_str(REDACTED);
            }
        } else {
            let ch = input[i..].chars().next().unwrap_or(' ');
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

fn scrub_aws_keys(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut i = 0;

    while i < bytes.len() {
        if i + 20 <= bytes.len()
            && (input[i..].starts_with("AKIA") || input[i..].starts_with("ASIA"))
            && bytes[i + 4..i + 20]
                .iter()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
        {
            out.push_str(REDACTED);
            i += 20;
        } else {
            let ch = input[i..].chars().next().unwrap_or(' ');
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}
