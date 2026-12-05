//! Careful edits of the user-level Claude Code settings file (`~/.claude/settings.json`, or
//! `$CLAUDE_CONFIG_DIR/settings.json`). Only the keys AgentLens owns are touched, key order is
//! kept, an invalid file is never rewritten, and a timestamped backup is written first.

use std::path::{Path, PathBuf};

use anyhow::{Context, bail};
use serde_json::{Map, Value};

/// Path of the user settings file (code.claude.com/docs/en/settings: `~/.claude/settings.json`;
/// `CLAUDE_CONFIG_DIR` relocates the `~/.claude` directory).
pub fn user_settings_path(home: &Path) -> PathBuf {
    match std::env::var_os("CLAUDE_CONFIG_DIR") {
        Some(d) if !d.is_empty() => PathBuf::from(d).join("settings.json"),
        _ => home.join(".claude").join("settings.json"),
    }
}

/// Managed settings file location for this OS (code.claude.com/docs/en/managed-settings).
pub fn managed_settings_path() -> PathBuf {
    if cfg!(target_os = "macos") {
        PathBuf::from("/Library/Application Support/ClaudeCode/managed-settings.json")
    } else if cfg!(windows) {
        PathBuf::from(r"C:\Program Files\ClaudeCode\managed-settings.json")
    } else {
        PathBuf::from("/etc/claude-code/managed-settings.json")
    }
}

pub struct SettingsFile {
    pub path: PathBuf,
    pub root: Map<String, Value>,
    existed: bool,
}

impl SettingsFile {
    /// Load the file (an absent file is an empty object). Refuses files that aren't a JSON object.
    pub fn load(path: &Path) -> anyhow::Result<SettingsFile> {
        match std::fs::read_to_string(path) {
            Ok(text) if text.trim().is_empty() => {
                Ok(SettingsFile { path: path.into(), root: Map::new(), existed: true })
            }
            Ok(text) => {
                let text = text.strip_prefix('\u{feff}').unwrap_or(&text);
                match serde_json::from_str::<Value>(text) {
                    Ok(Value::Object(root)) => Ok(SettingsFile { path: path.into(), root, existed: true }),
                    Ok(_) => bail!("{} is not a JSON object; not changing it", path.display()),
                    Err(e) => {
                        bail!("{} is not valid JSON ({e}); fix it first, nothing was changed", path.display())
                    }
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                Ok(SettingsFile { path: path.into(), root: Map::new(), existed: false })
            }
            Err(e) => Err(e).with_context(|| format!("cannot read {}", path.display())),
        }
    }

    pub fn env(&self) -> Option<&Map<String, Value>> {
        self.root.get("env").and_then(Value::as_object)
    }

    pub fn env_value(&self, key: &str) -> Option<String> {
        self.env().and_then(|e| e.get(key)).and_then(Value::as_str).map(str::to_string)
    }

    /// Set (Some) or remove (None) one `env` entry. Removes an emptied `env` block.
    pub fn set_env(&mut self, key: &str, value: Option<&str>) -> anyhow::Result<()> {
        let env = self.root.entry("env").or_insert_with(|| Value::Object(Map::new()));
        let Some(env) = env.as_object_mut() else {
            bail!("`env` in {} is not an object", self.path.display())
        };
        match value {
            Some(v) => {
                env.insert(key.to_string(), Value::String(v.to_string()));
            }
            None => {
                env.shift_remove(key);
            }
        }
        if env.is_empty() {
            self.root.shift_remove("env");
        }
        Ok(())
    }

    pub fn str_value(&self, key: &str) -> Option<String> {
        self.root.get(key).and_then(Value::as_str).map(str::to_string)
    }

    pub fn set_str(&mut self, key: &str, value: Option<&str>) {
        match value {
            Some(v) => {
                self.root.insert(key.to_string(), Value::String(v.to_string()));
            }
            None => {
                self.root.shift_remove(key);
            }
        }
    }

    /// Write a backup of the current file (if it existed), then the new content atomically.
    /// Returns the backup path.
    pub fn save(&self) -> anyhow::Result<Option<PathBuf>> {
        let dir = self.path.parent().context("settings path has no parent")?;
        std::fs::create_dir_all(dir).with_context(|| format!("cannot create {}", dir.display()))?;
        let backup = if self.existed {
            let stamp = time::OffsetDateTime::now_utc().unix_timestamp();
            let b = self.path.with_file_name(format!("settings.json.agentlens-backup-{stamp}"));
            std::fs::copy(&self.path, &b)
                .with_context(|| format!("cannot back up {}", self.path.display()))?;
            Some(b)
        } else {
            None
        };
        let mut text = serde_json::to_string_pretty(&Value::Object(self.root.clone()))?;
        text.push('\n');
        let tmp = self.path.with_file_name(".settings.json.agentlens-tmp");
        std::fs::write(&tmp, text).with_context(|| format!("cannot write {}", tmp.display()))?;
        std::fs::rename(&tmp, &self.path)
            .with_context(|| format!("cannot replace {}", self.path.display()))?;
        Ok(backup)
    }
}

/// Quote a path for a shell command line (hooks and `otelHeadersHelper` run through a shell).
pub fn shell_quote(s: &str) -> String {
    if cfg!(windows) { format!("\"{s}\"") } else { format!("'{}'", s.replace('\'', r"'\''")) }
}

/// The command line Claude Code should run to call this binary with `args`. A custom
/// `AGENTLENS_STATE_DIR` is passed along on Unix so tests and side installs stay separate.
pub fn self_command(args: &str) -> anyhow::Result<String> {
    let exe = std::env::current_exe()?.canonicalize()?;
    let mut cmd = format!("{} {args}", shell_quote(&exe.to_string_lossy()));
    if !cfg!(windows)
        && let Some(dir) = std::env::var_os("AGENTLENS_STATE_DIR")
    {
        cmd = format!("AGENTLENS_STATE_DIR={} {cmd}", shell_quote(&dir.to_string_lossy()));
    }
    Ok(cmd)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn edits_keep_other_keys_and_order_and_back_up() {
        let t = tempfile::tempdir().unwrap();
        let p = t.path().join("settings.json");
        std::fs::write(&p, "{\n  \"model\": \"opus\",\n  \"env\": {\"FOO\": \"1\"},\n  \"permissions\": {\"allow\": []}\n}\n").unwrap();
        let mut f = SettingsFile::load(&p).unwrap();
        f.set_env("CLAUDE_CODE_ENABLE_TELEMETRY", Some("1")).unwrap();
        let backup = f.save().unwrap().unwrap();
        assert!(backup.exists());
        let v: Value = serde_json::from_str(&std::fs::read_to_string(&p).unwrap()).unwrap();
        let keys: Vec<_> = v.as_object().unwrap().keys().cloned().collect();
        assert_eq!(keys, ["model", "env", "permissions"]);
        assert_eq!(v["env"]["FOO"], "1");
        assert_eq!(v["env"]["CLAUDE_CODE_ENABLE_TELEMETRY"], "1");
        let mut f = SettingsFile::load(&p).unwrap();
        f.set_env("CLAUDE_CODE_ENABLE_TELEMETRY", None).unwrap();
        f.set_env("FOO", None).unwrap();
        f.save().unwrap();
        let v: Value = serde_json::from_str(&std::fs::read_to_string(&p).unwrap()).unwrap();
        assert!(v.get("env").is_none(), "emptied env block is removed");
    }

    #[test]
    fn refuses_invalid_files() {
        let t = tempfile::tempdir().unwrap();
        let p = t.path().join("settings.json");
        std::fs::write(&p, "{ \"a\": 1, // comment\n }").unwrap();
        assert!(SettingsFile::load(&p).is_err());
        std::fs::write(&p, "[1]").unwrap();
        assert!(SettingsFile::load(&p).is_err());
        assert!(SettingsFile::load(&t.path().join("missing.json")).unwrap().root.is_empty());
    }
}
