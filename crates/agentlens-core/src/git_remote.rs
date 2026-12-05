//! Work attribution: classify a working directory as company code, personal code or no repo,
//! using the organization's "company code locations" patterns.
//!
//! Everything here is local and read-only: `.git` and `.git/config` are read directly (no `git`
//! process, no network). The result of a classification carries the repository's full name only
//! when it is company code; personal repositories are never named.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Classification {
    Company,
    Personal,
    NoRepo,
}

impl Classification {
    pub fn as_str(self) -> &'static str {
        match self {
            Classification::Company => "company",
            Classification::Personal => "personal",
            Classification::NoRepo => "no_repo",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attribution {
    pub classification: Classification,
    /// `host/owner/repo` of the matching remote. Only set for company code.
    pub company_repo: Option<String>,
}

/// Walk up from `start` to the nearest directory containing `.git` (a directory, or a file with
/// `gitdir: …` for worktrees and submodules). Returns the git directory that holds `config`.
pub fn find_git_config(start: &Path) -> Option<PathBuf> {
    let mut dir = Some(start);
    while let Some(d) = dir {
        let dotgit = d.join(".git");
        if dotgit.is_dir() {
            return config_dir(&dotgit);
        }
        if dotgit.is_file() {
            let text = std::fs::read_to_string(&dotgit).ok()?;
            let target = text.lines().find_map(|l| l.trim().strip_prefix("gitdir:"))?.trim();
            let gitdir = if Path::new(target).is_absolute() { PathBuf::from(target) } else { d.join(target) };
            return config_dir(&gitdir);
        }
        dir = d.parent();
    }
    None
}

/// The directory whose `config` applies: linked worktrees keep a `commondir` file pointing at
/// the main repository's git dir; submodules and normal repos have their own `config`.
fn config_dir(gitdir: &Path) -> Option<PathBuf> {
    if let Ok(common) = std::fs::read_to_string(gitdir.join("commondir")) {
        let c = common.trim();
        let p = if Path::new(c).is_absolute() { PathBuf::from(c) } else { gitdir.join(c) };
        return Some(p);
    }
    gitdir.is_dir().then(|| gitdir.to_path_buf())
}

/// `url` values of every `[remote "…"]` section, in file order. Minimal git-config reader:
/// section headers, `key = value`, comments (`#`, `;`), optional double quotes.
pub fn parse_remote_urls(config: &str) -> Vec<String> {
    let mut urls = Vec::new();
    let mut in_remote = false;
    for raw in config.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if line.starts_with('[') {
            let header = line.trim_start_matches('[').split(']').next().unwrap_or_default().trim();
            in_remote = header.split_whitespace().next().is_some_and(|s| s.eq_ignore_ascii_case("remote"));
            continue;
        }
        if !in_remote {
            continue;
        }
        if let Some((k, v)) = line.split_once('=')
            && k.trim().eq_ignore_ascii_case("url")
        {
            let v = v.trim();
            let v = v.strip_prefix('"').and_then(|x| x.strip_suffix('"')).unwrap_or(v);
            if !v.is_empty() {
                urls.push(v.to_string());
            }
        }
    }
    urls
}

/// Normalize a remote URL to lowercase `host/path` without scheme, user, password, port or
/// `.git` suffix. Handles `https://`, `http://`, `ssh://`, `git://` and scp-style
/// `user@host:owner/repo`. Local paths and `file://` URLs return None.
pub fn normalize_remote(url: &str) -> Option<String> {
    let url = url.trim();
    let (host, path) = if let Some((scheme, rest)) = url.split_once("://") {
        if !matches!(
            scheme.to_ascii_lowercase().as_str(),
            "https" | "http" | "ssh" | "git" | "git+ssh" | "ssh+git"
        ) {
            return None;
        }
        let (authority, path) = rest.split_once('/').unwrap_or((rest, ""));
        let host = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
        // ssh://git@host:22/owner/repo or https://host:8443/owner/repo: drop the port.
        let host = match host.rsplit_once(':') {
            Some((h, port)) if port.chars().all(|c| c.is_ascii_digit()) => h,
            _ => host,
        };
        (host.to_string(), path.to_string())
    } else {
        // scp-like: [user@]host:path (not a Windows drive letter, not a local path).
        let (left, path) = url.split_once(':')?;
        if left.contains('/') || left.len() < 2 || path.starts_with('\\') {
            return None;
        }
        let host = left.rsplit_once('@').map_or(left, |(_, h)| h);
        (host.to_string(), path.to_string())
    };
    let host = host.trim().to_ascii_lowercase();
    if host.is_empty() || host.contains(char::is_whitespace) {
        return None;
    }
    let path = path.trim_matches('/');
    let path = path.strip_suffix(".git").unwrap_or(path).trim_matches('/');
    if path.is_empty() {
        return None;
    }
    Some(format!("{host}/{}", path.to_ascii_lowercase()))
}

/// Check one org pattern (e.g. `github.com/acme/*`, `github.com/acme-*`, `gitlab.acme.internal/*`).
/// `*` matches any characters including `/` (GitLab subgroups). Case-insensitive.
pub fn pattern_matches(pattern: &str, normalized: &str) -> bool {
    let p = pattern.trim().to_ascii_lowercase();
    let p = p.trim_end_matches('/');
    glob(p.as_bytes(), normalized.as_bytes())
}

fn glob(p: &[u8], s: &[u8]) -> bool {
    // Iterative wildcard matching with backtracking to the last `*`.
    let (mut pi, mut si, mut star, mut mark) = (0, 0, None, 0);
    while si < s.len() {
        if pi < p.len() && p[pi] == b'*' {
            star = Some(pi);
            mark = si;
            pi += 1;
        } else if pi < p.len() && p[pi] == s[si] {
            pi += 1;
            si += 1;
        } else if let Some(st) = star {
            pi = st + 1;
            mark += 1;
            si = mark;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == b'*' {
        pi += 1;
    }
    pi == p.len()
}

/// Classify the remotes of a repository against the org's patterns. Any matching remote makes
/// it company code (first matching remote is reported). A repository without a matching remote,
/// including one without remotes, counts as personal.
pub fn classify_remotes(urls: &[String], patterns: &[String]) -> Attribution {
    for url in urls {
        if let Some(n) = normalize_remote(url)
            && patterns.iter().any(|p| pattern_matches(p, &n))
        {
            return Attribution { classification: Classification::Company, company_repo: Some(n) };
        }
    }
    Attribution { classification: Classification::Personal, company_repo: None }
}

/// Classify a working directory. Unreadable git metadata counts as no repo.
pub fn classify_dir(cwd: &Path, patterns: &[String]) -> Attribution {
    let Some(dir) = find_git_config(cwd) else {
        return Attribution { classification: Classification::NoRepo, company_repo: None };
    };
    let urls = std::fs::read_to_string(dir.join("config")).map(|c| parse_remote_urls(&c)).unwrap_or_default();
    classify_remotes(&urls, patterns)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_common_remote_forms() {
        let cases = [
            ("https://github.com/Acme/App.git", "github.com/acme/app"),
            ("https://user:ghp_secret@github.com/acme/app", "github.com/acme/app"),
            ("http://gitlab.acme.internal:8080/team/sub/app.git/", "gitlab.acme.internal/team/sub/app"),
            ("git@github.com:acme/app.git", "github.com/acme/app"),
            ("github.com:acme/app", "github.com/acme/app"),
            ("ssh://git@github.com:22/acme/app.git", "github.com/acme/app"),
            ("ssh://git@bitbucket.org/acme/app", "bitbucket.org/acme/app"),
            ("git://example.org/x/y.git", "example.org/x/y"),
        ];
        for (url, want) in cases {
            assert_eq!(normalize_remote(url).as_deref(), Some(want), "{url}");
        }
        for url in ["/home/me/repo", "../other", "file:///tmp/repo", "C:\\repos\\x", "C:/repos/x", ""] {
            assert_eq!(normalize_remote(url), None, "{url}");
        }
    }

    #[test]
    fn patterns() {
        let n = "github.com/acme/app";
        assert!(pattern_matches("github.com/acme/*", n));
        assert!(pattern_matches("GitHub.com/ACME/*", n));
        assert!(pattern_matches("github.com/acme/app", n));
        assert!(!pattern_matches("github.com/acme-*", n));
        assert!(pattern_matches("github.com/acme-*", "github.com/acme-labs/tool"));
        assert!(pattern_matches("gitlab.acme.internal/*", "gitlab.acme.internal/team/sub/app"));
        assert!(!pattern_matches("github.com/acme/*", "github.com/acmecorp/app"));
        assert!(!pattern_matches("github.com/acme/*", "evil.com/github.com/acme/app"));
        assert!(pattern_matches("bitbucket.org/acme/*", "bitbucket.org/acme/app"));
    }

    #[test]
    fn git_config_remotes() {
        let cfg = "[core]\n\turl = not-a-remote\n[remote \"origin\"]\n\turl = git@github.com:me/dotfiles.git\n\tfetch = +refs/heads/*:refs/remotes/origin/*\n# comment\n[remote \"work\"]\n\turl = \"https://github.com/acme/app\"\n[branch \"main\"]\n\tremote = origin\n";
        let urls = parse_remote_urls(cfg);
        assert_eq!(urls, vec!["git@github.com:me/dotfiles.git", "https://github.com/acme/app"]);
        let pats = vec!["github.com/acme/*".to_string()];
        let a = classify_remotes(&urls, &pats);
        assert_eq!(a.classification, Classification::Company);
        assert_eq!(a.company_repo.as_deref(), Some("github.com/acme/app"));
        let p = classify_remotes(&urls[..1], &pats);
        assert_eq!(p, Attribution { classification: Classification::Personal, company_repo: None });
        assert_eq!(classify_remotes(&[], &pats).classification, Classification::Personal);
    }

    fn write(p: &Path, s: &str) {
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, s).unwrap();
    }

    #[test]
    fn repos_worktrees_submodules_and_no_repo() {
        let t = tempfile::tempdir().unwrap();
        let root = t.path();
        let pats = vec!["github.com/acme/*".to_string()];
        // Normal repo, classified from a nested directory.
        write(&root.join("app/.git/config"), "[remote \"origin\"]\n url = git@github.com:acme/app.git\n");
        std::fs::create_dir_all(root.join("app/src/deep")).unwrap();
        let a = classify_dir(&root.join("app/src/deep"), &pats);
        assert_eq!(a.company_repo.as_deref(), Some("github.com/acme/app"));
        // Linked worktree: .git file -> app/.git/worktrees/wt, whose commondir is ../..
        write(&root.join("app/.git/worktrees/wt/commondir"), "../..\n");
        write(&root.join("wt/.git"), &format!("gitdir: {}\n", root.join("app/.git/worktrees/wt").display()));
        assert_eq!(classify_dir(&root.join("wt"), &pats).classification, Classification::Company);
        // Submodule with a relative gitdir and its own config (a personal fork).
        write(
            &root.join("app/.git/modules/lib/config"),
            "[remote \"origin\"]\n url = https://github.com/someone/lib\n",
        );
        write(&root.join("app/lib/.git"), "gitdir: ../.git/modules/lib\n");
        let s = classify_dir(&root.join("app/lib"), &pats);
        assert_eq!(s, Attribution { classification: Classification::Personal, company_repo: None });
        // No repository anywhere up the tree.
        std::fs::create_dir_all(root.join("plain/dir")).unwrap();
        assert_eq!(classify_dir(&root.join("plain/dir"), &pats).classification, Classification::NoRepo);
    }
}
