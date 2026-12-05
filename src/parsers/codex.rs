//! Codex CLI `config.toml` (and profile files).
//! Docs: https://learn.chatgpt.com/docs/config-file/config-reference (verified 2026-12-05).

use serde_json::Value;

use super::{ModeSignal, Parsed, RawServer, join_key};
use crate::model::{PermissionMode, Transport};

/// Classify one table holding approval/sandbox keys (the root or a `[profiles.x]` table).
fn classify(t: &serde_json::Map<String, Value>, prefix: &str) -> Option<ModeSignal> {
    let s = |k: &str| t.get(k).and_then(Value::as_str);
    let approval = s("approval_policy");
    let sandbox = s("sandbox_mode");
    let perms = s("default_permissions");
    let reviewer = s("approvals_reviewer");
    let full_access = sandbox == Some("danger-full-access") || perms == Some(":danger-full-access");

    let (mode, key, detail) = if approval == Some("never") && full_access {
        let key = if sandbox.is_some() { "sandbox_mode" } else { "default_permissions" };
        (PermissionMode::Bypass, key, "approval_policy = never with danger-full-access".to_string())
    } else if approval == Some("never") {
        (PermissionMode::AutoApprove, "approval_policy", "approval_policy = never (sandboxed)".to_string())
    } else if reviewer == Some("auto_review") {
        (PermissionMode::AutoClassifier, "approvals_reviewer", "approvals_reviewer = auto_review".to_string())
    } else if approval.is_some() || sandbox.is_some() || perms.is_some() {
        let key = if approval.is_some() {
            "approval_policy"
        } else if sandbox.is_some() {
            "sandbox_mode"
        } else {
            "default_permissions"
        };
        (PermissionMode::Default, key, format!("{key} = {}", s(key).unwrap_or_default()))
    } else {
        return None;
    };
    Some(ModeSignal { mode, key_path: Some(join_key(prefix, key)), detail })
}

pub fn parse(text: &str) -> anyhow::Result<Parsed> {
    let toml_value: toml::Value = toml::from_str(text)?;
    let root: Value = serde_json::to_value(toml_value)?;
    let mut p = Parsed::default();
    let Some(obj) = root.as_object() else { return Ok(p) };

    match classify(obj, "") {
        Some(sig) => p.modes.push(sig),
        None => p.modes.push(ModeSignal {
            mode: PermissionMode::Default,
            key_path: None,
            detail: "no approval_policy set".into(),
        }),
    }
    if let Some(profiles) = obj.get("profiles").and_then(Value::as_object) {
        for (name, prof) in profiles {
            if let Some(t) = prof.as_object()
                && let Some(sig) = classify(t, &format!("profiles.{name}"))
            {
                p.modes.push(sig);
            }
        }
    }

    if let Some(servers) = obj.get("mcp_servers").and_then(Value::as_object) {
        for (name, entry) in servers {
            let Some(o) = entry.as_object() else { continue };
            let command = o.get("command").and_then(Value::as_str).map(str::to_string);
            let url = o.get("url").and_then(Value::as_str).map(str::to_string);
            let args = o
                .get("args")
                .and_then(Value::as_array)
                .map(|a| a.iter().filter_map(Value::as_str).map(str::to_string).collect())
                .unwrap_or_default();
            let mut env_names: Vec<String> = o
                .get("env")
                .and_then(Value::as_object)
                .map(|e| e.keys().cloned().collect())
                .unwrap_or_default();
            if let Some(vars) = o.get("env_vars").and_then(Value::as_array) {
                for v in vars {
                    if let Some(n) = v.as_str().or_else(|| v.get("name").and_then(Value::as_str)) {
                        env_names.push(n.to_string());
                    }
                }
            }
            env_names.sort();
            env_names.dedup();
            let transport =
                if command.is_none() && url.is_some() { Transport::Http } else { Transport::Stdio };
            p.servers.push(RawServer {
                name: name.clone(),
                key_path: format!("mcp_servers.{name}"),
                transport,
                command,
                args,
                url,
                env_names,
                enabled: o.get("enabled").and_then(Value::as_bool) != Some(false),
                scope_override: None,
            });
        }
    }

    // Codex has no per-rule shell allowlist comparable to `Bash(*)` in the documented keys,
    // so `broad_shell` stays empty for Codex.

    p.secret_scan.push((String::new(), root));
    Ok(p)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn approval_classification() {
        let cases = [
            ("approval_policy = \"never\"\nsandbox_mode = \"danger-full-access\"", PermissionMode::Bypass),
            (
                "approval_policy = \"never\"\ndefault_permissions = \":danger-full-access\"",
                PermissionMode::Bypass,
            ),
            ("approval_policy = \"never\"\nsandbox_mode = \"workspace-write\"", PermissionMode::AutoApprove),
            ("approvals_reviewer = \"auto_review\"", PermissionMode::AutoClassifier),
            (
                "approval_policy = \"on-request\"\nsandbox_mode = \"danger-full-access\"",
                PermissionMode::Default,
            ),
            ("model = \"x\"", PermissionMode::Default),
        ];
        for (text, expected) in cases {
            let p = parse(text).unwrap();
            assert_eq!(p.modes[0].mode, expected, "{text}");
        }
    }

    #[test]
    fn profiles_and_servers() {
        let p = parse(
            r#"
[profiles.yolo]
approval_policy = "never"
sandbox_mode = "danger-full-access"

[mcp_servers.docs]
command = "uvx"
args = ["mcp-server-fetch"]
env = { API_KEY = "x" }
env_vars = ["HOME_TOKEN", { name = "OTHER", source = "local" }]

[mcp_servers.remote]
url = "https://mcp.example.dev/mcp"
enabled = false
"#,
        )
        .unwrap();
        assert!(p.modes.iter().any(|m| m.mode == PermissionMode::Bypass
            && m.key_path.as_deref() == Some("profiles.yolo.sandbox_mode")));
        let docs = p.servers.iter().find(|s| s.name == "docs").unwrap();
        assert_eq!(docs.env_names, vec!["API_KEY", "HOME_TOKEN", "OTHER"]);
        let remote = p.servers.iter().find(|s| s.name == "remote").unwrap();
        assert_eq!(remote.transport, Transport::Http);
        assert!(!remote.enabled);
    }
}
