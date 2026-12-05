//! MCP server command analysis: package runners, version pinning, local scripts, hosts.

use std::sync::LazyLock;

use regex::Regex;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackageInfo {
    pub runner: String,
    /// Package name without version, e.g. `@modelcontextprotocol/server-postgres`.
    pub package: String,
    pub pinned: bool,
}

/// Basename of a command without directory or Windows extension, lower-cased.
pub fn command_base(cmd: &str) -> String {
    let base = cmd.rsplit(['/', '\\']).next().unwrap_or(cmd).to_lowercase();
    for ext in [".exe", ".cmd", ".bat", ".ps1"] {
        if let Some(b) = base.strip_suffix(ext) {
            return b.to_string();
        }
    }
    base
}

static SEMVER_EXACT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^v?\d+\.\d+\.\d+(?:-[0-9A-Za-z.\-]+)?(?:\+[0-9A-Za-z.\-]+)?$").unwrap());
static PY_EXACT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^\d+(?:\.\d+)*(?:(?:a|b|rc|\.post|\.dev)\d+)*$").unwrap());

/// Flags of each runner that consume the following argument.
fn takes_value(runner: &str, flag: &str) -> bool {
    match runner {
        "npx" | "bunx" | "dlx" | "npm-exec" => {
            matches!(flag, "-p" | "--package" | "-c" | "--call" | "--registry" | "--cache")
        }
        "uvx" => matches!(
            flag,
            "--from"
                | "--with"
                | "--with-requirements"
                | "--python"
                | "-p"
                | "--index-url"
                | "--extra-index-url"
                | "--index"
                | "--default-index"
        ),
        "pipx" => matches!(flag, "--spec" | "--python" | "--index-url" | "--pip-args"),
        _ => false,
    }
}

/// Which flag names the package explicitly instead of the first positional.
fn package_flag(runner: &str, flag: &str) -> bool {
    match runner {
        "npx" | "bunx" | "dlx" | "npm-exec" => matches!(flag, "-p" | "--package"),
        "uvx" => flag == "--from",
        "pipx" => flag == "--spec",
        _ => false,
    }
}

/// Identify `npx`/`uvx`/`pipx`/`bunx` (and `pnpm dlx`, `yarn dlx`, `npm exec`,
/// `uv tool run`, `pipx run`) invocations and whether the package version is exact.
pub fn analyze_package(command: &str, args: &[String]) -> Option<PackageInfo> {
    let base = command_base(command);
    let (runner, rest): (&str, &[String]) = match base.as_str() {
        "npx" => ("npx", args),
        "bunx" => ("bunx", args),
        "uvx" => ("uvx", args),
        "pnpm" | "yarn" if args.first().map(String::as_str) == Some("dlx") => ("dlx", &args[1..]),
        "npm" if matches!(args.first().map(String::as_str), Some("exec" | "x")) => ("npm-exec", &args[1..]),
        "pipx" if args.first().map(String::as_str) == Some("run") => ("pipx", &args[1..]),
        "uv" if args.len() >= 2 && args[0] == "tool" && args[1] == "run" => ("uvx", &args[2..]),
        "bun" if args.first().map(String::as_str) == Some("x") => ("bunx", &args[1..]),
        _ => return None,
    };

    let mut explicit: Option<String> = None;
    let mut positional: Option<String> = None;
    let mut i = 0;
    while i < rest.len() {
        let a = rest[i].as_str();
        if a == "--" {
            if positional.is_none() {
                positional = rest.get(i + 1).cloned();
            }
            break;
        }
        if a.starts_with('-') {
            if let Some((flag, val)) = a.split_once('=') {
                if package_flag(runner, flag) && explicit.is_none() {
                    explicit = Some(val.to_string());
                }
            } else if takes_value(runner, a) {
                if package_flag(runner, a) && explicit.is_none() {
                    explicit = rest.get(i + 1).cloned();
                }
                i += 1;
            }
        } else if positional.is_none() {
            positional = Some(a.to_string());
        }
        i += 1;
    }

    let spec = explicit.or(positional)?;
    let python = matches!(runner, "uvx" | "pipx");
    let (package, pinned) = if python { split_python(&spec) } else { split_npm(&spec) };
    Some(PackageInfo { runner: runner.to_string(), package, pinned })
}

fn split_npm(spec: &str) -> (String, bool) {
    if spec.contains("://") || spec.starts_with(['.', '/', '~']) || spec.contains(':') {
        // URLs, git specs, local paths, `github:` shorthands: not an exact registry version.
        return (spec.to_string(), false);
    }
    let search_from = usize::from(spec.starts_with('@'));
    match spec[search_from..].find('@') {
        Some(rel) => {
            let at = rel + search_from;
            let (name, ver) = (&spec[..at], &spec[at + 1..]);
            (name.to_string(), SEMVER_EXACT.is_match(ver))
        }
        None => (spec.to_string(), false),
    }
}

fn split_python(spec: &str) -> (String, bool) {
    if let Some((name, ver)) = spec.split_once("===").or_else(|| spec.split_once("==")) {
        return (strip_extras(name), PY_EXACT.is_match(ver.trim()));
    }
    if let Some((name, ver)) = spec.split_once('@')
        && !ver.contains("://")
    {
        return (strip_extras(name), PY_EXACT.is_match(ver.trim()));
    }
    let name = spec.split(['<', '>', '~', '!', '=']).next().unwrap_or(spec);
    (strip_extras(name), false)
}

fn strip_extras(name: &str) -> String {
    name.split('[').next().unwrap_or(name).trim().to_string()
}

const INTERPRETERS: &[&str] = &[
    "node",
    "python",
    "python3",
    "deno",
    "bun",
    "ruby",
    "php",
    "sh",
    "bash",
    "zsh",
    "pwsh",
    "powershell",
    "java",
    "tsx",
    "ts-node",
    "uv",
];
const SCRIPT_EXTS: &[&str] =
    &[".js", ".mjs", ".cjs", ".ts", ".mts", ".py", ".rb", ".php", ".sh", ".ps1", ".jar"];
const KNOWN_LAUNCHERS: &[&str] = &["npx", "uvx", "pipx", "bunx", "pnpm", "yarn", "npm", "docker", "podman"];

fn path_like(s: &str) -> bool {
    s.contains('/')
        || s.contains('\\')
        || s.starts_with('.')
        || s.starts_with('~')
        || SCRIPT_EXTS.iter().any(|e| s.to_lowercase().ends_with(e))
}

/// If the server runs a local script/binary outside a package manager, return that path.
pub fn local_path(command: &str, args: &[String]) -> Option<String> {
    let base = command_base(command);
    if KNOWN_LAUNCHERS.contains(&base.as_str()) {
        return None;
    }
    if INTERPRETERS.contains(&base.as_str()) || base.starts_with("python3.") {
        // `uv run [--directory D] script.py`, `deno run x.ts`, `node server.js`, `python -m mod` (not local).
        if base == "uv" {
            if let Some(pos) = args.iter().position(|a| a == "--directory") {
                return args.get(pos + 1).cloned();
            }
            if !args.iter().any(|a| a == "run") || args.iter().any(|a| a == "tool") {
                return None;
            }
        }
        let iter = args.iter().peekable();
        for a in iter {
            match a.as_str() {
                "-m" | "-e" | "-c" | "--eval" => return None,
                "run" | "-jar" => continue,
                s if s.starts_with('-') => continue,
                s => return path_like(s).then(|| s.to_string()),
            }
        }
        return None;
    }
    let is_path = command.contains('/')
        || command.contains('\\')
        || command.starts_with('.')
        || command.starts_with('~');
    is_path.then(|| command.to_string())
}

pub fn is_loopback(host: &str) -> bool {
    host == "localhost"
        || host.ends_with(".localhost")
        || host == "::1"
        || host.starts_with("127.")
        || host == "0.0.0.0"
        || host == "host.docker.internal"
}

/// The generic hosting platform a host belongs to (e.g. `*.run.app` → Google Cloud Run).
/// The longest matching suffix wins.
pub fn hosting_provider<'a>(
    host: &str,
    providers: &'a [crate::registry::HostingProvider],
) -> Option<&'a str> {
    providers
        .iter()
        .filter(|p| host == p.suffix || host.ends_with(&format!(".{}", p.suffix)))
        .max_by_key(|p| p.suffix.len())
        .map(|p| p.name.as_str())
}

pub fn is_known_host(host: &str, known: &[String]) -> bool {
    known.iter().any(|k| host == k || host.ends_with(&format!(".{k}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(a: &[&str]) -> Vec<String> {
        a.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn package_table() {
        // (command, args, package, pinned)
        let cases: &[(&str, &[&str], &str, bool)] = &[
            (
                "npx",
                &["-y", "@modelcontextprotocol/server-filesystem", "/tmp"],
                "@modelcontextprotocol/server-filesystem",
                false,
            ),
            (
                "npx",
                &["-y", "@modelcontextprotocol/server-filesystem@2.4.1"],
                "@modelcontextprotocol/server-filesystem",
                true,
            ),
            ("npx", &["@scope/pkg@^1.2.0"], "@scope/pkg", false),
            ("npx", &["mcp-remote@latest", "https://x"], "mcp-remote", false),
            ("npx", &["mcp-remote@0.1.29"], "mcp-remote", true),
            ("npx", &["-p", "pkg@1.0.0", "bin"], "pkg", true),
            ("npx.cmd", &["--package=pkg", "bin"], "pkg", false),
            ("/usr/local/bin/npx", &["-y", "pkg@1.2.3-beta.1"], "pkg", true),
            ("uvx", &["mcp-server-fetch"], "mcp-server-fetch", false),
            ("uvx", &["mcp-server-fetch==2025.1.17"], "mcp-server-fetch", true),
            ("uvx", &["mcp-server-git@0.6.2"], "mcp-server-git", true),
            ("uvx", &["--from", "awslabs.core-mcp-server>=1.0", "core"], "awslabs.core-mcp-server", false),
            ("uvx", &["--python", "3.12", "pkg[extra]==1.0"], "pkg", true),
            ("pipx", &["run", "pkg"], "pkg", false),
            ("bunx", &["pkg@1.2.3"], "pkg", true),
            ("pnpm", &["dlx", "pkg"], "pkg", false),
            ("uv", &["tool", "run", "pkg==1.0.0"], "pkg", true),
            ("npx", &["github:user/repo"], "github:user/repo", false),
        ];
        for (cmd, args, pkg, pinned) in cases {
            let info = analyze_package(cmd, &v(args)).unwrap_or_else(|| panic!("{cmd} {args:?}"));
            assert_eq!(&info.package, pkg, "{cmd} {args:?}");
            assert_eq!(info.pinned, *pinned, "{cmd} {args:?}");
        }
        assert!(analyze_package("node", &v(&["server.js"])).is_none());
        assert!(analyze_package("docker", &v(&["run", "img"])).is_none());
        assert!(analyze_package("pnpm", &v(&["install"])).is_none());
    }

    #[test]
    fn local_paths() {
        assert_eq!(
            local_path("node", &v(&["/home/u/mcp/server.js"])).as_deref(),
            Some("/home/u/mcp/server.js")
        );
        assert_eq!(local_path("python3", &v(&["-u", "server.py"])).as_deref(), Some("server.py"));
        assert_eq!(local_path("/opt/tools/mcp-server", &[]).as_deref(), Some("/opt/tools/mcp-server"));
        assert_eq!(
            local_path("uv", &v(&["--directory", "/src/mcp", "run", "server.py"])).as_deref(),
            Some("/src/mcp")
        );
        assert_eq!(local_path("python", &v(&["-m", "mcp_server_time"])), None);
        assert_eq!(local_path("npx", &v(&["./local.js"])), None);
        assert_eq!(local_path("docker", &v(&["run", "-i", "mcp/fetch"])), None);
        assert_eq!(local_path("mcp-server-time", &[]), None);
    }

    #[test]
    fn hosting_providers() {
        let reg = crate::registry::Registry::bundled();
        let p = |h: &str| hosting_provider(h, &reg.hosting_providers);
        assert_eq!(p("gdrive-sheets-mcp-a6bj43ztua-uc.a.run.app"), Some("Google Cloud Run"));
        assert_eq!(p("my-mcp.vercel.app"), Some("Vercel"));
        assert_eq!(p("x.y.workers.dev"), Some("Cloudflare Workers"));
        assert_eq!(p("app.up.railway.app"), Some("Railway"));
        assert_eq!(p("mcp.fly.dev"), Some("Fly.io"));
        assert_eq!(p("mcp.onrender.com"), Some("Render"));
        assert_eq!(p("evilrun.app"), None, "suffix must match on a label boundary");
        assert_eq!(p("mcp.example.com"), None);
    }

    #[test]
    fn hosts() {
        let known = vec!["mcp.atlassian.com".to_string()];
        assert!(is_known_host("mcp.atlassian.com", &known));
        assert!(is_known_host("eu.mcp.atlassian.com", &known));
        assert!(!is_known_host("evilmcp.atlassian.com.attacker.io", &known));
        assert!(!is_known_host("notmcp.atlassian.com", &known));
        assert!(is_loopback("127.0.0.1") && is_loopback("localhost") && !is_loopback("10.0.0.1"));
    }
}
