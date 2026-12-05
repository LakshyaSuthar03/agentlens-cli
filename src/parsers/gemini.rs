//! Gemini CLI `settings.json` (user, project, system).
//! Docs: https://geminicli.com/docs/reference/configuration and /docs/tools/mcp-server/
//! (verified 2026-12-05). YOLO mode can only be enabled on the command line, so it is not
//! detectable from files; per-server `trust: true` is the file-based equivalent.

use serde_json::Value;

use super::{Flavor, KeyedSignal, ModeSignal, Parsed, parse_jsonish, servers_from_map};
use crate::model::PermissionMode;

fn is_broad_shell_tool(t: &str) -> bool {
    let t: String = t.chars().filter(|c| !c.is_whitespace()).collect();
    matches!(
        t.as_str(),
        "run_shell_command" | "run_shell_command(*)" | "run_shell_command()" | "ShellTool" | "ShellTool(*)"
    )
}

pub fn parse(text: &str) -> anyhow::Result<Parsed> {
    let root = parse_jsonish(text)?;
    let mut p = Parsed::default();

    if let Some(map) = root.get("mcpServers").and_then(Value::as_object) {
        p.servers.extend(servers_from_map(map, "mcpServers", Flavor::Gemini));
        for (name, entry) in map {
            if entry.get("trust").and_then(Value::as_bool) == Some(true) {
                p.server_auto_approve.push(KeyedSignal {
                    key_path: format!("mcpServers.{name}.trust"),
                    detail: format!("\"{name}\" has trust: true (skips all tool confirmations)"),
                    server: Some(name.clone()),
                });
            }
        }
    }

    let mode = root.pointer("/general/defaultApprovalMode").and_then(Value::as_str);
    p.modes.push(match mode {
        Some(m @ ("default" | "auto_edit" | "plan")) => ModeSignal {
            mode: PermissionMode::Default,
            key_path: Some("general.defaultApprovalMode".into()),
            detail: format!("defaultApprovalMode = {m}"),
        },
        // Not settable per docs, but treat a file-based "yolo" as what it says.
        Some(m @ "yolo") => ModeSignal {
            mode: PermissionMode::Bypass,
            key_path: Some("general.defaultApprovalMode".into()),
            detail: format!("defaultApprovalMode = {m}"),
        },
        Some(m) => ModeSignal {
            mode: PermissionMode::Unknown,
            key_path: Some("general.defaultApprovalMode".into()),
            detail: format!("defaultApprovalMode = {m}"),
        },
        None => ModeSignal {
            mode: PermissionMode::Default,
            key_path: None,
            detail: "no defaultApprovalMode set".into(),
        },
    });

    if let Some(allowed) = root.pointer("/tools/allowed").and_then(Value::as_array) {
        for (i, t) in allowed.iter().enumerate() {
            if let Some(s) = t.as_str()
                && is_broad_shell_tool(s)
            {
                p.broad_shell.push(KeyedSignal {
                    key_path: format!("tools.allowed[{i}]"),
                    detail: s.to_string(),
                    server: None,
                });
            }
        }
    }

    p.secret_scan.push((String::new(), root));
    Ok(p)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trust_and_broad_shell() {
        let p = parse(
            r#"{
              "mcpServers": {"local": {"command": "node", "args": ["s.js"], "trust": true},
                             "remote": {"url": "https://h/sse"}},
              "tools": {"allowed": ["run_shell_command(git)", "run_shell_command"]}
            }"#,
        )
        .unwrap();
        assert_eq!(p.server_auto_approve.len(), 1);
        assert_eq!(p.server_auto_approve[0].key_path, "mcpServers.local.trust");
        assert_eq!(p.broad_shell.len(), 1);
        assert_eq!(p.broad_shell[0].key_path, "tools.allowed[1]");
        assert_eq!(p.modes[0].mode, PermissionMode::Default);
    }
}
