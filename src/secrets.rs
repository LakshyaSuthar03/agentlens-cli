//! Secret detection for agent config values.

use std::sync::LazyLock;

use regex::Regex;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecretMatch {
    pub secret_type: String,
    /// The secret itself. Only used to compute a fingerprint; never stored or uploaded.
    pub secret: String,
}

struct Pattern {
    secret_type: &'static str,
    re: Regex,
    /// Capture group holding the secret (0 = whole match).
    group: usize,
}

static PATTERNS: LazyLock<Vec<Pattern>> = LazyLock::new(|| {
    let p = |secret_type, re: &str, group| Pattern {
        secret_type,
        re: Regex::new(re).expect("valid secret regex"),
        group,
    };
    vec![
        p("anthropic_api_key", r"\bsk-ant-[A-Za-z0-9_\-]{20,}", 0),
        p("openai_api_key", r"\bsk-(?:proj|svcacct|admin)-[A-Za-z0-9_\-]{20,}", 0),
        p("openai_api_key", r"\bsk-[A-Za-z0-9]{32,}\b", 0),
        p("github_token", r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}\b", 0),
        p("github_token", r"\bgithub_pat_[A-Za-z0-9_]{22,}", 0),
        p("slack_token", r"\bxox[abposr]-[A-Za-z0-9\-]{10,}", 0),
        p("aws_access_key_id", r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b", 0),
        p("stripe_secret_key", r"\b(?:sk|rk)_live_[A-Za-z0-9]{16,}", 0),
        p("google_api_key", r"\bAIza[0-9A-Za-z_\-]{35}", 0),
        p("private_key", r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----", 0),
        p("jwt", r"\beyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}", 0),
    ]
});

static CONN_STRING: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\b(postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|rediss?|amqps?|mssql|sqlserver|cockroachdb)://[^:/?#\s@]*:([^@/\s]+)@",
    )
    .expect("valid regex")
});

static AUTH_HEADER: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)^\s*(bearer|basic|token)\s+(\S{16,})\s*$").expect("valid regex"));

/// True for values that reference a secret instead of containing one
/// (`${VAR}`, `$VAR`, `%VAR%`, `${input:x}`, `<your-key>`, ...).
pub fn is_placeholder(v: &str) -> bool {
    let t = v.trim();
    t.is_empty()
        || t.contains("${")
        || t.starts_with('$')
        || t.contains("{{")
        || (t.starts_with('%') && t.ends_with('%'))
        || (t.starts_with('<') && t.ends_with('>'))
        || t.chars().all(|c| c == '*' || c == 'x' || c == 'X')
        || t.to_lowercase().contains("your")
        || t.to_lowercase().contains("changeme")
        || t.to_lowercase().contains("example")
}

/// Key names that conventionally hold secrets: `*_KEY`, `*_TOKEN`, `*_SECRET`, `*PASSWORD*`.
/// Dashes are treated as underscores so header names like `X-API-Key` match.
pub fn key_looks_secret(key: &str) -> bool {
    let k = key.to_uppercase().replace('-', "_");
    k.ends_with("_KEY")
        || k.ends_with("_TOKEN")
        || k.ends_with("_SECRET")
        || k.contains("PASSWORD")
        || k.contains("PASSWD")
        || matches!(k.as_str(), "KEY" | "TOKEN" | "SECRET" | "APIKEY" | "API_KEY")
}

pub fn shannon_entropy(s: &str) -> f64 {
    let mut counts = std::collections::HashMap::new();
    let len = s.chars().count() as f64;
    if len == 0.0 {
        return 0.0;
    }
    for c in s.chars() {
        *counts.entry(c).or_insert(0usize) += 1;
    }
    counts
        .values()
        .map(|&n| {
            let p = n as f64 / len;
            -p * p.log2()
        })
        .sum()
}

fn high_entropy_token(v: &str) -> bool {
    let t = v.trim();
    t.len() >= 24 && !t.contains(char::is_whitespace) && !is_placeholder(t) && shannon_entropy(t) > 4.0
}

fn push(out: &mut Vec<SecretMatch>, t: &str, s: &str) {
    if !out.iter().any(|m| m.secret == s || m.secret.contains(s) || s.contains(&m.secret)) {
        out.push(SecretMatch { secret_type: t.to_string(), secret: s.to_string() });
    }
}

/// Detect secrets in `value`, the string found under object key `key` (if any).
pub fn detect(key: Option<&str>, value: &str) -> Vec<SecretMatch> {
    let mut out: Vec<SecretMatch> = Vec::new();

    for p in PATTERNS.iter() {
        for caps in p.re.captures_iter(value) {
            if let Some(m) = caps.get(p.group) {
                if p.secret_type == "private_key" {
                    push(&mut out, p.secret_type, value);
                } else {
                    push(&mut out, p.secret_type, m.as_str());
                }
            }
        }
    }

    for caps in CONN_STRING.captures_iter(value) {
        let scheme = caps[1].to_lowercase();
        let password = &caps[2];
        if is_placeholder(password) {
            continue;
        }
        let kind = match scheme.as_str() {
            s if s.starts_with("postgres") || s == "cockroachdb" => "postgres_connection_string",
            "mysql" | "mariadb" => "mysql_connection_string",
            s if s.starts_with("mongodb") => "mongodb_connection_string",
            s if s.starts_with("redis") => "redis_connection_string",
            s if s.starts_with("amqp") => "amqp_connection_string",
            _ => "mssql_connection_string",
        };
        push(&mut out, kind, password);
    }

    if out.is_empty() {
        let is_auth_key = key.is_some_and(|k| {
            let k = k.to_lowercase();
            k == "authorization" || k == "proxy-authorization"
        });
        if let Some(caps) = AUTH_HEADER.captures(value) {
            let token = &caps[2];
            if (is_auth_key || caps[1].eq_ignore_ascii_case("bearer")) && !is_placeholder(token) {
                push(&mut out, "bearer_token", token);
            }
        }
    }

    if out.is_empty() {
        if let Some(k) = key
            && key_looks_secret(k)
            && high_entropy_token(value)
        {
            push(&mut out, "high_entropy_secret", value.trim());
        }
        // `NAME=value` inside a string, e.g. an argument like `API_KEY=abc...`.
        if let Some((name, v)) = value.split_once('=')
            && !name.contains(char::is_whitespace)
            && !name.starts_with('-')
            && key_looks_secret(name)
            && high_entropy_token(v)
        {
            push(&mut out, "high_entropy_secret", v.trim());
        }
        // `--api-key=value` style flags.
        if let Some(rest) = value.strip_prefix("--")
            && let Some((name, v)) = rest.split_once('=')
            && key_looks_secret(name)
            && high_entropy_token(v)
        {
            push(&mut out, "high_entropy_secret", v.trim());
        }
    }
    out
}

/// Replace every detected secret inside `s` with `***`.
pub fn mask(s: &str) -> String {
    let mut out = s.to_string();
    for m in detect(None, s) {
        if m.secret_type == "private_key" {
            return "***".into();
        }
        out = out.replace(&m.secret, "***");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// (key, value, expected secret_type or None)
    const CASES: &[(Option<&str>, &str, Option<&str>)] = &[
        (None, concat!("sk-", "ant-api03-FAKEfakeFAKEfake0123456789"), Some("anthropic_api_key")),
        (None, concat!("sk-", "proj-FAKEfakeFAKEfakeFAKEfake0123"), Some("openai_api_key")),
        (None, concat!("sk-", "FAKEfakeFAKEfakeFAKEfake0123456789"), Some("openai_api_key")),
        (None, concat!("ghp", "_FAKEfakeFAKEfakeFAKEfakeFAKEfake0123"), Some("github_token")),
        (None, concat!("github", "_pat_11FAKE0123456789_fakefakefakefakefake"), Some("github_token")),
        (None, concat!("xox", "b-000000000000-FAKEfakeFAKE"), Some("slack_token")),
        (None, concat!("AKIA", "IOSFODNN7EXAMPLE"), Some("aws_access_key_id")),
        (None, concat!("sk_", "live_FAKE4eC39HqLyjWDarjtT1zdp"), Some("stripe_secret_key")),
        (None, concat!("rk_", "live_FAKE4eC39HqLyjWDarjtT1zdp"), Some("stripe_secret_key")),
        (None, concat!("AIza", "FAKE-1234567890abcdefghijklmnopqrst"), Some("google_api_key")),
        (None, "postgresql://app:FAKEpw123@db:5432/app", Some("postgres_connection_string")),
        (None, "mongodb+srv://u:FAKEpass@cluster0.x.net/db", Some("mongodb_connection_string")),
        (None, "redis://:FAKEsecret@cache:6379", Some("redis_connection_string")),
        (None, concat!("-----BEGIN RSA ", "PRIVATE KEY-----\nFAKE-TEST-KEY"), Some("private_key")),
        (None, concat!("-----BEGIN OPENSSH ", "PRIVATE KEY-----"), Some("private_key")),
        (
            None,
            concat!("eyJhbGciOiJIUzI1NiJ9", ".eyJzdWIiOiJGQUtFIn0", ".FAKEsignatureFAKEsignature"),
            Some("jwt"),
        ),
        (Some("Authorization"), "Bearer FAKE9f8e7d6c5b4a39281706f5e4d3c2b1", Some("bearer_token")),
        (Some("MY_SERVICE_TOKEN"), "FAKEq8Z2vL0xR7mN4pK9sT1wY6bC3dF5g", Some("high_entropy_secret")),
        (Some("db_password"), "FAKE!kQ2@vL7#pM4$wR8%tY3^bN6&cF1", Some("high_entropy_secret")),
        (None, "API_KEY=FAKEq8Z2vL0xR7mN4pK9sT1wY6bC3dF5g", Some("high_entropy_secret")),
        (None, "--api-key=FAKEq8Z2vL0xR7mN4pK9sT1wY6bC3dF5g", Some("high_entropy_secret")),
        // negatives
        (None, "postgresql://app:${DB_PASSWORD}@db:5432/app", None),
        (None, "postgresql://db:5432/app", None),
        (Some("GITHUB_TOKEN"), "${GITHUB_TOKEN}", None),
        (Some("GITHUB_TOKEN"), "${input:github-token}", None),
        (Some("API_KEY"), "your-api-key-here-please-change-it", None),
        (Some("API_KEY"), "short", None),
        (Some("NOT_SECRET_NAME"), "FAKEq8Z2vL0xR7mN4pK9sT1wY6bC3dF5g", None),
        (Some("API_KEY"), "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", None),
        (None, "@modelcontextprotocol/server-filesystem", None),
        (None, "sk-learn-is-a-python-package-name-here", None),
        (None, "https://mcp.stripe.com/v1/sse", None),
        (Some("Authorization"), "Bearer ${TOKEN}", None),
    ];

    #[test]
    fn table() {
        for (key, value, expected) in CASES {
            let got = detect(*key, value);
            match expected {
                Some(t) => {
                    assert!(
                        got.iter().any(|m| m.secret_type == *t),
                        "expected {t} for {key:?}={value:?}, got {got:?}"
                    );
                }
                None => assert!(got.is_empty(), "expected none for {key:?}={value:?}, got {got:?}"),
            }
        }
    }

    #[test]
    fn anthropic_key_is_not_double_reported_as_openai() {
        let got = detect(None, concat!("sk-", "ant-api03-FAKEfakeFAKEfake0123456789"));
        assert_eq!(got.len(), 1);
    }

    #[test]
    fn conn_string_fingerprints_the_password_only() {
        let got = detect(None, "postgres://app:FAKEpw123@db/app");
        assert_eq!(got[0].secret, "FAKEpw123");
    }

    #[test]
    fn mask_replaces_secrets() {
        assert_eq!(mask(concat!("--token ghp", "_FAKEfakeFAKEfakeFAKEfakeFAKEfake0123")), "--token ***");
        assert_eq!(mask("postgres://app:FAKEpw123@db/app"), "postgres://app:***@db/app");
    }
}
