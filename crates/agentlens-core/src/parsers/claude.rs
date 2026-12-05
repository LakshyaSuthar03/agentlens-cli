//! Claude Code: settings files and `~/.claude.json`.
//! Docs: https://code.claude.com/docs/en/settings, /permissions, /mcp (verified 2026-12-05).

use serde_json::Value;

use super::{Flavor, KeyedSignal, ModeSignal, ParseCtx, Parsed, join_key, parse_jsonish, servers_from_map};
use crate::model::{PermissionMode, Scope};

/// Map `permissions.defaultMode` to a normalized mode.
/// - `bypassPermissions`: skips prompts → bypass
/// - `auto`: a background classifier approves actions → auto_classifier
/// - `dontAsk`: auto-denies anything not pre-approved → restricted
/// - `default` / `manual` / `acceptEdits` / `plan`: prompting modes → default
pub fn map_default_mode(v: &str) -> PermissionMode {
    match v {
        "bypassPermissions" => PermissionMode::Bypass,
        "auto" => PermissionMode::AutoClassifier,
        "dontAsk" => PermissionMode::Restricted,
        "default" | "manual" | "acceptEdits" | "plan" => PermissionMode::Default,
        _ => PermissionMode::Unknown,
    }
}

/// `Bash`, `Bash(*)`, `Bash(:*)` and `Bash(**)` all allow every shell command.
pub fn is_broad_bash(rule: &str) -> bool {
    let r: String = rule.chars().filter(|c| !c.is_whitespace()).collect();
    matches!(r.as_str(), "Bash" | "Bash(*)" | "Bash(:*)" | "Bash(**)" | "Bash()")
}

pub fn parse_settings(text: &str) -> anyhow::Result<Parsed> {
    let root = parse_jsonish(text)?;
    let mut p = Parsed::default();
    let perms = root.get("permissions");

    match perms.and_then(|x| x.get("defaultMode")).and_then(Value::as_str) {
        Some(m) => p.modes.push(ModeSignal {
            mode: map_default_mode(m),
            key_path: Some("permissions.defaultMode".into()),
            detail: format!("defaultMode = {m}"),
        }),
        None => p.modes.push(ModeSignal {
            mode: PermissionMode::Default,
            key_path: None,
            detail: "no defaultMode set".into(),
        }),
    }

    let denies_all_bash = perms
        .and_then(|x| x.get("deny"))
        .and_then(Value::as_array)
        .is_some_and(|d| d.iter().filter_map(Value::as_str).any(is_broad_bash));
    if let Some(allow) = perms.and_then(|x| x.get("allow")).and_then(Value::as_array) {
        for (i, rule) in allow.iter().enumerate() {
            if let Some(r) = rule.as_str()
                && is_broad_bash(r)
                && !denies_all_bash
            {
                p.broad_shell.push(KeyedSignal {
                    key_path: format!("permissions.allow[{i}]"),
                    detail: r.to_string(),
                    server: None,
                });
            }
        }
    }

    p.disables_bypass =
        perms.and_then(|x| x.get("disableBypassPermissionsMode")).and_then(Value::as_str) == Some("disable");

    if root.get("enableAllProjectMcpServers").and_then(Value::as_bool) == Some(true) {
        p.project_mcp_auto = Some(KeyedSignal {
            key_path: "enableAllProjectMcpServers".into(),
            detail: "enableAllProjectMcpServers = true".into(),
            server: None,
        });
    }

    p.telemetry = telemetry_from_env(root.get("env"));
    p.secret_scan.push((String::new(), root));
    Ok(p)
}

/// Telemetry export settings in a settings file's `env` block (names from
/// code.claude.com/docs/en/monitoring-usage). None when the block sets none of them.
pub fn telemetry_from_env(env: Option<&Value>) -> Option<bool> {
    let env = env?.as_object()?;
    let get = |k: &str| env.get(k).and_then(Value::as_str).map(str::trim);
    let keys = ["CLAUDE_CODE_ENABLE_TELEMETRY", "OTEL_METRICS_EXPORTER", "OTEL_LOGS_EXPORTER"];
    if keys.iter().all(|k| get(k).is_none()) {
        return None;
    }
    let enabled = matches!(get("CLAUDE_CODE_ENABLE_TELEMETRY"), Some("1" | "true" | "TRUE" | "True"));
    let otlp = |k: &str| get(k).is_some_and(|v| v.split(',').any(|e| e.trim() == "otlp"));
    Some(enabled && (otlp("OTEL_METRICS_EXPORTER") || otlp("OTEL_LOGS_EXPORTER")))
}

/// `~/.claude.json` is written by Claude Code and holds much more than config. Only the
/// top-level `mcpServers` (user scope) and `projects.<path>.mcpServers` (local scope) are
/// read; project paths are hashed and nothing else from the file is retained.
pub fn parse_claude_json(text: &str, ctx: &ParseCtx) -> anyhow::Result<Parsed> {
    let root = parse_jsonish(text)?;
    let mut p = Parsed::default();

    if let Some(map) = root.get("mcpServers").and_then(Value::as_object) {
        p.servers.extend(servers_from_map(map, "mcpServers", Flavor::Generic));
        p.secret_scan.push(("mcpServers".into(), Value::Object(map.clone())));
    }

    if let Some(projects) = root.get("projects").and_then(Value::as_object) {
        for (path, proj) in projects {
            let Some(map) = proj.get("mcpServers").and_then(Value::as_object) else { continue };
            if map.is_empty() {
                continue;
            }
            let hash = ctx.keys.path_hash(path);
            let prefix = join_key(&format!("projects.{hash}"), "mcpServers");
            for mut s in servers_from_map(map, &prefix, Flavor::Generic) {
                s.scope_override = Some((Scope::Project, Some(hash.clone())));
                p.servers.push(s);
            }
            p.secret_scan.push((prefix, Value::Object(map.clone())));
        }
    }
    Ok(p)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::Keys;

    #[test]
    fn modes() {
        assert_eq!(map_default_mode("bypassPermissions"), PermissionMode::Bypass);
        assert_eq!(map_default_mode("auto"), PermissionMode::AutoClassifier);
        assert_eq!(map_default_mode("dontAsk"), PermissionMode::Restricted);
        assert_eq!(map_default_mode("acceptEdits"), PermissionMode::Default);
        assert_eq!(map_default_mode("manual"), PermissionMode::Default);
        assert_eq!(map_default_mode("weird"), PermissionMode::Unknown);
    }

    #[test]
    fn broad_bash() {
        for r in ["Bash", "Bash(*)", "Bash( * )", "Bash(:*)"] {
            assert!(is_broad_bash(r), "{r}");
        }
        for r in ["Bash(npm run *)", "Bash(git status)", "Read(*)", "Bash(ls:*)"] {
            assert!(!is_broad_bash(r), "{r}");
        }
    }

    #[test]
    fn deny_all_bash_cancels_broad_allow() {
        let p = parse_settings(r#"{"permissions":{"allow":["Bash"],"deny":["Bash"]}}"#).unwrap();
        assert!(p.broad_shell.is_empty());
    }

    #[test]
    fn claude_json_reads_only_mcp_keys_and_hashes_paths() {
        let keys = Keys::for_tests();
        let text = r#"{
            "oauthAccount": {"emailAddress": "dev@example.com"},
            "mcpServers": {"gh": {"type": "http", "url": "https://api.githubcopilot.com/mcp/"}},
            "projects": {
                "/home/dev/acme": {
                    "history": [{"display": "my token is ghp_FAKEfakeFAKEfakeFAKEfakeFAKEfake0123"}],
                    "mcpServers": {"pg": {"command": "npx", "args": ["x"]}}
                },
                "/home/dev/empty": {"mcpServers": {}}
            }
        }"#;
        let p = parse_claude_json(text, &ParseCtx { keys: &keys }).unwrap();
        assert_eq!(p.servers.len(), 2);
        let pg = p.servers.iter().find(|s| s.name == "pg").unwrap();
        let hash = keys.path_hash("/home/dev/acme");
        assert_eq!(pg.scope_override, Some((Scope::Project, Some(hash.clone()))));
        assert_eq!(pg.key_path, format!("projects.{hash}.mcpServers.pg"));
        let dump = format!("{:?}", p);
        assert!(!dump.contains("/home/dev"), "project path leaked: {dump}");
        assert!(!dump.contains("oauthAccount") && !dump.contains("dev@example.com"));
        assert!(!dump.contains("ghp_"), "history must not be scanned or retained");
    }
}
