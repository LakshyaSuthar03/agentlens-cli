//! Redaction of everything that leaves the machine (privacy rules §4).

use crate::env::Env;
use crate::secrets::{self, shannon_entropy};

/// Query parameter names whose values are always masked.
fn sensitive_param(name: &str) -> bool {
    let n = name.to_lowercase();
    [
        "token",
        "key",
        "secret",
        "password",
        "passwd",
        "pwd",
        "auth",
        "sig",
        "signature",
        "credential",
        "session",
        "code",
        "jwt",
        "bearer",
    ]
    .iter()
    .any(|s| n.contains(s))
}

fn looks_random(v: &str) -> bool {
    v.len() >= 16 && shannon_entropy(v) > 3.5
}

/// `https://user:pass@host/p?token=x#frag` → `https://***@host/p?token=***`.
/// Fragments are dropped. Non-URL input is returned unchanged.
pub fn redact_url(u: &str) -> String {
    let Some(scheme_end) = u.find("://") else {
        return u.to_string();
    };
    let (scheme, rest) = u.split_at(scheme_end + 3);
    let rest = rest.split('#').next().unwrap_or("");
    let auth_end = rest.find(['/', '?']).unwrap_or(rest.len());
    let (authority, tail) = rest.split_at(auth_end);
    let authority = match authority.rfind('@') {
        Some(at) => format!("***@{}", &authority[at + 1..]),
        None => authority.to_string(),
    };
    let (path, query) = match tail.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (tail, None),
    };
    let mut out = format!("{scheme}{authority}{}", secrets::mask(path));
    if let Some(q) = query {
        let parts: Vec<String> = q
            .split('&')
            .filter(|p| !p.is_empty())
            .map(|pair| match pair.split_once('=') {
                Some((k, v))
                    if sensitive_param(k) || looks_random(v) || !secrets::detect(Some(k), v).is_empty() =>
                {
                    format!("{k}=***")
                }
                Some((k, v)) => format!("{k}={v}"),
                None => pair.to_string(),
            })
            .collect();
        if !parts.is_empty() {
            out.push('?');
            out.push_str(&parts.join("&"));
        }
    }
    out
}

/// The host of a URL, lower-cased, without credentials or port.
pub fn url_host(u: &str) -> Option<String> {
    let rest = &u[u.find("://")? + 3..];
    let authority = rest.split(['/', '?', '#']).next()?;
    let hostport = authority.rsplit('@').next()?;
    let host = if let Some(stripped) = hostport.strip_prefix('[') {
        stripped.split(']').next()?
    } else {
        hostport.split(':').next()?
    };
    (!host.is_empty()).then(|| host.to_lowercase())
}

/// Replace the home directory prefix with `~` so user names don't leak through paths.
pub fn home_relative(s: &str, env: &Env) -> String {
    let home = env.home.to_string_lossy();
    if home.len() < 2 {
        return s.to_string();
    }
    let mut out = s.replace(home.as_ref(), "~");
    if env.os == crate::env::Os::Windows {
        let alt = home.replace('\\', "/");
        out = out.replace(&alt, "~");
    }
    out
}

fn flag_is_sensitive(flag: &str) -> bool {
    let n = flag.trim_start_matches('-').to_lowercase().replace('-', "_");
    [
        "token",
        "key",
        "secret",
        "password",
        "passwd",
        "pwd",
        "auth",
        "credential",
        "bearer",
        "header",
        "cookie",
    ]
    .iter()
    .any(|s| n.contains(s))
}

/// Redact a single argument (or command) string.
pub fn redact_arg(arg: &str, env: &Env) -> String {
    // `NAME=value` / `--flag=value` with a sensitive name.
    if let Some((name, _)) = arg.split_once('=')
        && !name.contains(char::is_whitespace)
        && !name.contains("://")
        && (secrets::key_looks_secret(name.trim_start_matches('-'))
            || (name.starts_with('-') && flag_is_sensitive(name)))
    {
        return format!("{name}=***");
    }
    let mut s = if arg.contains("://") { redact_url(arg) } else { arg.to_string() };
    s = secrets::mask(&s);
    // Unknown opaque blobs (long, high-entropy, not path-like).
    if s.len() >= 32 && !s.contains(['/', '\\', '.', ' ']) && shannon_entropy(&s) > 4.3 {
        return "***".into();
    }
    home_relative(&s, env)
}

/// Redact an argument list. The value following a sensitive flag (`--token X`) is masked.
pub fn redact_args(args: &[String], env: &Env) -> Vec<String> {
    let mut out = Vec::with_capacity(args.len());
    let mut mask_next = false;
    for a in args {
        if mask_next && !a.starts_with('-') {
            out.push("***".to_string());
            mask_next = false;
            continue;
        }
        mask_next = a.starts_with('-') && !a.contains('=') && flag_is_sensitive(a);
        out.push(redact_arg(a, env));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::env::Os;
    use std::path::Path;

    fn env() -> Env {
        let mut e = Env::fixture(Os::Linux, Path::new("/fx"));
        e.home = "/home/alice".into();
        e
    }

    #[test]
    fn url_credentials_and_tokens() {
        assert_eq!(redact_url("https://user:pass@host.io/mcp"), "https://***@host.io/mcp");
        assert_eq!(
            redact_url("https://host.io/sse?api_key=abc&region=eu#x"),
            "https://host.io/sse?api_key=***&region=eu"
        );
        assert_eq!(
            redact_url("https://host.io/sse?t=9f8e7d6c5b4a39281706f5e4d3c2b1a0"),
            "https://host.io/sse?t=***"
        );
        assert_eq!(redact_url("https://mcp.stripe.com"), "https://mcp.stripe.com");
    }

    #[test]
    fn hosts() {
        assert_eq!(url_host("https://u:p@Mcp.Example.com:8443/x").as_deref(), Some("mcp.example.com"));
        assert_eq!(url_host("http://[::1]:3000/mcp").as_deref(), Some("::1"));
        assert_eq!(url_host("not a url"), None);
    }

    #[test]
    fn args() {
        let e = env();
        let args: Vec<String> = [
            "-y",
            "@modelcontextprotocol/server-postgres",
            "postgresql://app:FAKEpw123@db:5432/app",
            "--token",
            "plainvalue",
            "--api-key=abc",
            "GITHUB_TOKEN=ghp_x",
            "/home/alice/Desktop",
            "FAKEFAKEq8Z2vL0xR7mN4pK9sT1wY6bC3dF5gq8Z",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        assert_eq!(
            redact_args(&args, &e),
            vec![
                "-y",
                "@modelcontextprotocol/server-postgres",
                "postgresql://***@db:5432/app",
                "--token",
                "***",
                "--api-key=***",
                "GITHUB_TOKEN=***",
                "~/Desktop",
                "***",
            ]
        );
    }
}
