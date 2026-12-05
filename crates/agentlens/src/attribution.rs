//! Work attribution: a Claude Code `SessionStart` hook that classifies the session's working
//! directory as company code, personal code or no repo, locally, and queues one small event:
//!   { session_id, classification, company_repo (company code only), timestamp }
//! The working directory, paths, and personal repository names are never sent.
//!
//! Hook names and payload fields come from code.claude.com/docs/en/hooks (see PROGRESS.md).
//! The hook is registered with `"async": true` and always exits 0 without printing anything:
//! SessionStart stdout would be added to Claude's context, and a failing hook shows a notice.

use std::io::{Read, Write};
use std::path::Path;
use std::time::Duration;

use serde_json::{Map, Value, json};

use agentlens_core::git_remote::{self, Classification};
use agentlens_core::state::Enrollment;

use crate::claude_settings::{SettingsFile, self_command};
use crate::client::{Client, OrgConfig};

pub const ORG_CONFIG_FILE: &str = "org-config.json";
pub const QUEUE_FILE: &str = "attribution-queue.jsonl";
const LOCK_FILE: &str = "attribution-queue.lock";
const HOOK_ARGS: &str = "hook session-start";
/// Most queued events kept while offline (oldest dropped first).
const MAX_QUEUE: usize = 5000;

pub fn load_org_config(state_dir: &Path) -> Option<OrgConfig> {
    serde_json::from_str(&std::fs::read_to_string(state_dir.join(ORG_CONFIG_FILE)).ok()?).ok()
}

pub fn save_org_config(state_dir: &Path, cfg: &OrgConfig) -> anyhow::Result<()> {
    agentlens_core::state::write_private_replace(
        &state_dir.join(ORG_CONFIG_FILE),
        serde_json::to_string_pretty(cfg)?.as_bytes(),
    )
}

/// Fetch and cache the org settings. Errors are returned; callers decide whether they matter.
pub fn refresh_org_config(enrollment: &Enrollment, state_dir: &Path) -> anyhow::Result<OrgConfig> {
    let cfg = Client::new(&enrollment.server, &enrollment.token)?.org_config()?;
    save_org_config(state_dir, &cfg)?;
    Ok(cfg)
}

fn is_our_hook(h: &Value) -> bool {
    h.get("command").and_then(Value::as_str).is_some_and(|c| c.contains("agentlens") && c.contains(HOOK_ARGS))
}

/// Whether the settings file has the AgentLens SessionStart hook.
pub fn hook_installed(settings: &SettingsFile) -> bool {
    settings.root.get("hooks").and_then(|h| h.get("SessionStart")).and_then(Value::as_array).is_some_and(
        |groups| {
            groups.iter().any(|g| {
                g.get("hooks").and_then(Value::as_array).is_some_and(|hs| hs.iter().any(is_our_hook))
            })
        },
    )
}

/// Add the hook (idempotent). Other hooks are untouched. Returns whether anything changed.
pub fn install_hook(settings: &mut SettingsFile) -> anyhow::Result<bool> {
    if hook_installed(settings) {
        return Ok(false);
    }
    let entry = json!({
        "hooks": [{ "type": "command", "command": self_command(HOOK_ARGS)?, "async": true, "timeout": 10 }]
    });
    let hooks = settings.root.entry("hooks").or_insert_with(|| Value::Object(Map::new()));
    let Some(hooks) = hooks.as_object_mut() else {
        anyhow::bail!("`hooks` in {} is not an object", settings.path.display())
    };
    let start = hooks.entry("SessionStart").or_insert_with(|| Value::Array(vec![]));
    let Some(start) = start.as_array_mut() else { anyhow::bail!("`hooks.SessionStart` is not an array") };
    start.push(entry);
    Ok(true)
}

/// Remove only AgentLens's hook entries; drop emptied groups, event lists and the `hooks` key.
pub fn remove_hook(settings: &mut SettingsFile) -> bool {
    let mut changed = false;
    let Some(hooks) = settings.root.get_mut("hooks").and_then(Value::as_object_mut) else { return false };
    if let Some(groups) = hooks.get_mut("SessionStart").and_then(Value::as_array_mut) {
        for g in groups.iter_mut() {
            if let Some(hs) = g.get_mut("hooks").and_then(Value::as_array_mut) {
                let before = hs.len();
                hs.retain(|h| !is_our_hook(h));
                changed |= hs.len() != before;
            }
        }
        groups.retain(|g| g.get("hooks").and_then(Value::as_array).is_none_or(|hs| !hs.is_empty()));
        if groups.is_empty() {
            hooks.shift_remove("SessionStart");
        }
    }
    if hooks.is_empty() {
        settings.root.shift_remove("hooks");
    }
    changed
}

/// Build the event for a hook payload. None when attribution is off or the payload is unusable.
pub fn event_for_payload(payload: &Value, cfg: &OrgConfig) -> Option<Value> {
    if !cfg.attribution.enabled {
        return None;
    }
    let session_id = payload.get("session_id")?.as_str()?.trim();
    if session_id.is_empty() || session_id.len() > 200 {
        return None;
    }
    let cwd = payload.get("cwd").and_then(Value::as_str).map(Path::new);
    let a = match cwd {
        Some(dir) if dir.is_absolute() => git_remote::classify_dir(dir, &cfg.attribution.patterns),
        _ => git_remote::Attribution { classification: Classification::NoRepo, company_repo: None },
    };
    let mut ev = json!({
        "session_id": session_id,
        "classification": a.classification.as_str(),
        "timestamp": crate::telemetry::now_rfc3339(),
    });
    if a.classification == Classification::Company
        && let Some(repo) = a.company_repo
    {
        ev["company_repo"] = Value::String(repo);
    }
    Some(ev)
}

pub fn enqueue(state_dir: &Path, ev: &Value) -> std::io::Result<()> {
    std::fs::create_dir_all(state_dir)?;
    let mut f = std::fs::OpenOptions::new().create(true).append(true).open(state_dir.join(QUEUE_FILE))?;
    f.write_all(format!("{ev}\n").as_bytes())
}

pub fn queued(state_dir: &Path) -> Vec<Value> {
    std::fs::read_to_string(state_dir.join(QUEUE_FILE))
        .unwrap_or_default()
        .lines()
        .filter_map(|l| serde_json::from_str(l).ok())
        .collect()
}

/// Exclusive lock on the queue (create-new lock file; stale after 60 s).
struct QueueLock(std::path::PathBuf);

impl QueueLock {
    fn acquire(state_dir: &Path) -> Option<QueueLock> {
        let p = state_dir.join(LOCK_FILE);
        if let Ok(meta) = std::fs::metadata(&p)
            && meta
                .modified()
                .ok()
                .and_then(|m| m.elapsed().ok())
                .is_some_and(|age| age > Duration::from_secs(60))
        {
            let _ = std::fs::remove_file(&p);
        }
        std::fs::OpenOptions::new().write(true).create_new(true).open(&p).ok().map(|_| QueueLock(p))
    }
}

impl Drop for QueueLock {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Flush {
    Nothing,
    Sent(usize),
    /// The org turned attribution off: the queue was discarded.
    Discarded(usize),
    Busy,
}

/// Send queued events. On any error the queue is kept for the next attempt.
pub fn flush(state_dir: &Path, client: &Client, device_id: &str) -> Result<Flush, crate::client::ApiError> {
    let Some(_lock) = QueueLock::acquire(state_dir) else { return Ok(Flush::Busy) };
    let mut events = queued(state_dir);
    if events.is_empty() {
        return Ok(Flush::Nothing);
    }
    if events.len() > MAX_QUEUE {
        events.drain(..events.len() - MAX_QUEUE);
    }
    let mut sent = 0;
    let mut disabled = false;
    for chunk in events.chunks(500) {
        let r = client.attribution(device_id, chunk)?;
        disabled |= r.disabled;
        sent += chunk.len();
    }
    let _ = std::fs::remove_file(state_dir.join(QUEUE_FILE));
    Ok(if disabled { Flush::Discarded(sent) } else { Flush::Sent(sent) })
}

/// The hook itself. Never fails and never prints: every error is swallowed.
pub fn run_hook(state_dir: &Path) {
    let _ = std::panic::catch_unwind(|| {
        let mut input = String::new();
        if std::io::stdin().take(1 << 20).read_to_string(&mut input).is_err() {
            return;
        }
        let Ok(payload) = serde_json::from_str::<Value>(&input) else { return };
        let Some(cfg) = load_org_config(state_dir) else { return };
        let Some(ev) = event_for_payload(&payload, &cfg) else { return };
        if enqueue(state_dir, &ev).is_err() {
            return;
        }
        // Best effort right away; otherwise the next `scan --upload` sends it.
        if let (Some(enr), Ok(keys)) =
            (Enrollment::load(state_dir), agentlens_core::state::Keys::load_or_create(state_dir))
            && let Ok(client) = Client::new(&enr.server, &enr.token)
        {
            let _ = flush(state_dir, &client.with_short_timeouts(), &keys.device_id);
        }
    });
}

pub const NOTICE: &str = "\
How work attribution works:
  - When a Claude Code session starts, AgentLens looks at the folder's git remotes on this
    machine and classifies it as company code, personal code, or no repository, using your
    organization's company code locations.
  - Sent: the session id, the classification, the time, and for company code only the
    repository name (e.g. github.com/acme/app).
  - Never sent: prompts, responses, code, file names, folder paths, or the names of personal
    repositories. Nothing else on this computer is observed.";

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::AttributionConfig;

    fn cfg(enabled: bool) -> OrgConfig {
        OrgConfig { attribution: AttributionConfig { enabled, patterns: vec!["github.com/acme/*".into()] } }
    }

    #[test]
    fn events_never_carry_paths_or_personal_repo_names() {
        let t = tempfile::tempdir().unwrap();
        let company = t.path().join("work");
        let personal = t.path().join("secret-side-project");
        let plain = t.path().join("downloads");
        for (d, url) in [
            (&company, "git@github.com:acme/app.git"),
            (&personal, "https://github.com/me/secret-side-project"),
        ] {
            std::fs::create_dir_all(d.join(".git")).unwrap();
            std::fs::write(d.join(".git/config"), format!("[remote \"origin\"]\n url = {url}\n")).unwrap();
        }
        std::fs::create_dir_all(&plain).unwrap();
        let ev = |dir: &Path| {
            event_for_payload(
                &json!({"session_id": "s1", "cwd": dir, "transcript_path": "/x/y.jsonl"}),
                &cfg(true),
            )
            .unwrap()
        };
        let c = ev(&company);
        assert_eq!(c["classification"], "company");
        assert_eq!(c["company_repo"], "github.com/acme/app");
        let p = ev(&personal);
        assert_eq!(p["classification"], "personal");
        assert!(p.get("company_repo").is_none());
        assert_eq!(ev(&plain)["classification"], "no_repo");
        for e in [c, p, ev(&plain)] {
            let s = e.to_string();
            assert!(!s.contains(t.path().to_str().unwrap()), "no paths: {s}");
            assert!(!s.contains("secret-side-project") && !s.contains("transcript"), "{s}");
            let keys: Vec<_> = e.as_object().unwrap().keys().cloned().collect();
            assert!(keys.iter().all(|k| {
                ["session_id", "classification", "company_repo", "timestamp"].contains(&k.as_str())
            }));
        }
        assert!(event_for_payload(&json!({"session_id": "s1", "cwd": company}), &cfg(false)).is_none());
        assert!(event_for_payload(&json!({"cwd": "/tmp"}), &cfg(true)).is_none());
    }

    #[test]
    fn classification_is_fast() {
        let t = tempfile::tempdir().unwrap();
        let deep = t.path().join("repo/a/b/c/d/e");
        std::fs::create_dir_all(&deep).unwrap();
        std::fs::create_dir_all(t.path().join("repo/.git")).unwrap();
        std::fs::write(
            t.path().join("repo/.git/config"),
            "[remote \"origin\"]\n url = git@github.com:acme/app.git\n",
        )
        .unwrap();
        let payload = json!({"session_id": "s", "cwd": deep});
        let start = std::time::Instant::now();
        for _ in 0..20 {
            assert!(event_for_payload(&payload, &cfg(true)).is_some());
        }
        let each = start.elapsed() / 20;
        assert!(each < Duration::from_millis(50), "classification took {each:?}");
    }

    #[test]
    fn hook_install_and_remove_leave_other_hooks_alone() {
        let t = tempfile::tempdir().unwrap();
        let p = t.path().join("settings.json");
        let other = r#"{"hooks":{"SessionStart":[{"matcher":"compact","hooks":[{"type":"command","command":"echo hi"}]}],"PreToolUse":[{"matcher":"Bash","hooks":[{"type":"command","command":"lint"}]}]}}"#;
        std::fs::write(&p, other).unwrap();
        let mut s = SettingsFile::load(&p).unwrap();
        assert!(install_hook(&mut s).unwrap());
        assert!(!install_hook(&mut s).unwrap(), "idempotent");
        assert!(hook_installed(&s));
        let added = &s.root["hooks"]["SessionStart"][1]["hooks"][0];
        assert_eq!(added["async"], true);
        assert!(added["command"].as_str().unwrap().ends_with("hook session-start"));
        assert!(remove_hook(&mut s));
        let want: Value = serde_json::from_str(other).unwrap();
        assert_eq!(Value::Object(s.root.clone()), want);
        let mut empty = SettingsFile::load(&t.path().join("none.json")).unwrap();
        install_hook(&mut empty).unwrap();
        remove_hook(&mut empty);
        assert!(empty.root.is_empty());
    }
}
