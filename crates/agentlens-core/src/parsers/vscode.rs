//! VS Code user `settings.json`. Only the legacy `mcp` block and agent auto-approve keys are
//! read; every other setting (which may hold unrelated extension secrets) is ignored.
//! The setting names here are UNVERIFIED (docs page unavailable on 2026-12-05).

use serde_json::Value;

use super::{Flavor, ModeSignal, Parsed, parse_jsonish, servers_from_map};
use crate::model::PermissionMode;

const AUTO_APPROVE_KEYS: &[&str] = &["chat.tools.global.autoApprove", "chat.tools.autoApprove"];

pub fn parse_settings(text: &str) -> anyhow::Result<Parsed> {
    let root = parse_jsonish(text)?;
    let mut p = Parsed::default();

    // VS Code settings use flat dotted keys ("mcp": {...} or "mcp.servers": {...}).
    let mcp = root.get("mcp").cloned();
    if let Some(map) = mcp.as_ref().and_then(|m| m.get("servers")).and_then(Value::as_object) {
        p.servers.extend(servers_from_map(map, "mcp.servers", Flavor::Generic));
    }
    if let Some(map) = root.get("mcp.servers").and_then(Value::as_object) {
        p.servers.extend(servers_from_map(map, "mcp.servers", Flavor::Generic));
        p.secret_scan.push(("mcp.servers".into(), Value::Object(map.clone())));
    }
    if let Some(m) = mcp {
        p.secret_scan.push(("mcp".into(), m));
    }

    let mut explicit = false;
    for key in AUTO_APPROVE_KEYS {
        if root.get(*key).and_then(Value::as_bool) == Some(true) {
            explicit = true;
            p.unverified_keys.push((*key).to_string());
            p.modes.push(ModeSignal {
                mode: PermissionMode::AutoApprove,
                key_path: Some((*key).to_string()),
                detail: format!("{key} = true"),
            });
        }
    }
    if !explicit {
        p.modes.push(ModeSignal {
            mode: PermissionMode::Default,
            key_path: None,
            detail: "no auto-approve setting".into(),
        });
    }
    Ok(p)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_mcp_and_auto_approve_are_read() {
        let p = parse_settings(
            r#"{
              // unrelated extension secret must be ignored
              "sqltools.connections": [{"password": "FAKE-Zx9kQ2vL7pM4wR8tY3bN6cF1qWeR"}],
              "chat.tools.autoApprove": true,
              "mcp": {"servers": {"fs": {"command": "npx", "args": ["-y", "pkg"]}}},
            }"#,
        )
        .unwrap();
        assert_eq!(p.servers.len(), 1);
        assert_eq!(p.modes[0].mode, PermissionMode::AutoApprove);
        assert!(!format!("{p:?}").contains("Zx9kQ2"));
    }
}
