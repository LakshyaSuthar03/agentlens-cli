//! Registry path templates → real paths plus a privacy-safe display form.

use std::path::{Path, PathBuf};

use crate::env::{Env, Os};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Resolved {
    /// Path on disk.
    pub real: PathBuf,
    /// Path as shown in reports and snapshots: home becomes `~`, Windows dirs become
    /// `%APPDATA%` etc., project dirs become `{project}`. Never contains the user name.
    pub display: String,
}

/// Resolve a template. `project` is substituted for paths of `scope = "project"`, which
/// are relative paths without any `{var}`. Returns `None` if a referenced dir is unknown.
pub fn resolve(tpl: &str, env: &Env, project: Option<&Path>) -> Option<Resolved> {
    let (mut real, mut display) = expand(tpl, env)?;
    if let Some(p) = project {
        real = format!("{}/{}", p.to_string_lossy(), real);
        display = format!("{{project}}/{display}");
    }
    if env.os == Os::Windows {
        display = display.replace('/', "\\");
    }
    Some(Resolved { real: PathBuf::from(real), display })
}

fn expand(tpl: &str, env: &Env) -> Option<(String, String)> {
    let mut real = String::new();
    let mut disp = String::new();
    let chars: Vec<char> = tpl.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        if chars[i] == '$' && chars.get(i + 1) == Some(&'{') {
            let close = matching_brace(&chars, i + 1)?;
            let inner: String = chars[i + 2..close].iter().collect();
            let (name, default) = match inner.split_once(":-") {
                Some((n, d)) => (n.to_string(), Some(d.to_string())),
                None => (inner.clone(), None),
            };
            if let Some(v) = env.var(&name) {
                real.push_str(v);
                if env.os == Os::Windows {
                    disp.push_str(&format!("%{name}%"));
                } else {
                    disp.push_str(&format!("${name}"));
                }
            } else {
                let (r, d) = expand(&default?, env)?;
                real.push_str(&r);
                disp.push_str(&d);
            }
            i = close + 1;
        } else if chars[i] == '{' {
            let close = matching_brace(&chars, i)?;
            let name: String = chars[i + 1..close].iter().collect();
            let dir = env.dir(&name)?;
            real.push_str(&dir.to_string_lossy());
            disp.push_str(&display_for(&name, env));
            i = close + 1;
        } else {
            real.push(chars[i]);
            disp.push(chars[i]);
            i += 1;
        }
    }
    Some((real, disp))
}

fn display_for(name: &str, env: &Env) -> String {
    match name {
        "home" => "~".into(),
        "appdata" => "%APPDATA%".into(),
        "localappdata" => "%LOCALAPPDATA%".into(),
        "programfiles" => "%ProgramFiles%".into(),
        "programdata" => "%ProgramData%".into(),
        "sysroot" => String::new(),
        "xdg_config" => {
            if env.var("XDG_CONFIG_HOME").is_some() {
                "$XDG_CONFIG_HOME".into()
            } else {
                "~/.config".into()
            }
        }
        other => format!("{{{other}}}"),
    }
}

fn matching_brace(chars: &[char], open: usize) -> Option<usize> {
    let mut depth = 0usize;
    for (j, c) in chars.iter().enumerate().skip(open) {
        match c {
            '{' => depth += 1,
            '}' => {
                depth -= 1;
                if depth == 0 {
                    return Some(j);
                }
            }
            _ => {}
        }
    }
    None
}

/// Expand a resolved path whose final component may contain `*` into existing files.
pub fn expand_glob(r: &Resolved) -> Vec<Resolved> {
    expand_glob_matching(r, |p| p.is_file())
}

/// Like [`expand_glob`] but matches existing files *or* directories (for app paths such as
/// editor extension folders).
pub fn expand_glob_any(r: &Resolved) -> Vec<Resolved> {
    expand_glob_matching(r, |p| p.exists())
}

fn expand_glob_matching(r: &Resolved, keep: impl Fn(&Path) -> bool) -> Vec<Resolved> {
    let name = match r.real.file_name() {
        Some(n) => n.to_string_lossy().into_owned(),
        None => return vec![],
    };
    if !name.contains('*') {
        return if keep(&r.real) { vec![r.clone()] } else { vec![] };
    }
    let parent = match r.real.parent() {
        Some(p) => p,
        None => return vec![],
    };
    let mut out = Vec::new();
    if let Ok(rd) = std::fs::read_dir(parent) {
        let mut names: Vec<String> = rd
            .filter_map(|e| e.ok())
            .filter(|e| keep(&e.path()))
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|n| wildcard_match(&name, n))
            .collect();
        names.sort();
        for n in names {
            let sep = if r.display.contains('\\') { '\\' } else { '/' };
            let disp_parent = match r.display.rfind(sep) {
                Some(idx) => &r.display[..idx],
                None => "",
            };
            out.push(Resolved { real: parent.join(&n), display: format!("{disp_parent}{sep}{n}") });
        }
    }
    out
}

/// `*` matches any run of characters; everything else is literal.
pub fn wildcard_match(pattern: &str, s: &str) -> bool {
    let parts: Vec<&str> = pattern.split('*').collect();
    if parts.len() == 1 {
        return pattern == s;
    }
    let mut rest = s;
    for (idx, part) in parts.iter().enumerate() {
        if idx == 0 {
            match rest.strip_prefix(part) {
                Some(r) => rest = r,
                None => return false,
            }
        } else if idx == parts.len() - 1 {
            return rest.ends_with(part);
        } else {
            match rest.find(part) {
                Some(pos) => rest = &rest[pos + part.len()..],
                None => return false,
            }
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    fn linux_env() -> Env {
        Env::fixture(Os::Linux, Path::new("/fx"))
    }

    #[test]
    fn home_is_displayed_as_tilde() {
        let r = resolve("{home}/.cursor/mcp.json", &linux_env(), None).unwrap();
        assert_eq!(r.real, PathBuf::from("/fx/home/.cursor/mcp.json"));
        assert_eq!(r.display, "~/.cursor/mcp.json");
    }

    #[test]
    fn env_override_and_default() {
        let mut env = linux_env();
        let r = resolve("${CODEX_HOME:-{home}/.codex}/config.toml", &env, None).unwrap();
        assert_eq!(r.display, "~/.codex/config.toml");
        env.vars.insert("CODEX_HOME".into(), "/opt/codex".into());
        let r = resolve("${CODEX_HOME:-{home}/.codex}/config.toml", &env, None).unwrap();
        assert_eq!(r.real, PathBuf::from("/opt/codex/config.toml"));
        assert_eq!(r.display, "$CODEX_HOME/config.toml");
    }

    #[test]
    fn sysroot_is_empty_in_display() {
        let r = resolve("{sysroot}/etc/claude-code/managed-mcp.json", &linux_env(), None).unwrap();
        assert_eq!(r.display, "/etc/claude-code/managed-mcp.json");
        assert_eq!(r.real, PathBuf::from("/fx/sysroot/etc/claude-code/managed-mcp.json"));
    }

    #[test]
    fn windows_display_uses_backslashes() {
        let env = Env::fixture(Os::Windows, Path::new("/fx"));
        let r = resolve("{appdata}/Claude/claude_desktop_config.json", &env, None).unwrap();
        assert_eq!(r.display, r"%APPDATA%\Claude\claude_desktop_config.json");
        assert!(resolve("{sysroot}/etc/x", &env, None).is_none());
    }

    #[test]
    fn project_paths() {
        let r = resolve(".cursor/mcp.json", &linux_env(), Some(Path::new("/src/app"))).unwrap();
        assert_eq!(r.real, PathBuf::from("/src/app/.cursor/mcp.json"));
        assert_eq!(r.display, "{project}/.cursor/mcp.json");
    }

    #[test]
    fn wildcards() {
        assert!(wildcard_match("*.json", "10-policy.json"));
        assert!(wildcard_match("*.config.toml", "work.config.toml"));
        assert!(!wildcard_match("*.config.toml", "config.toml"));
        assert!(!wildcard_match("*.json", "x.json.bak"));
    }
}
