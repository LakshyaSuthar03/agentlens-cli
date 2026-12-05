//! Per-format config parsers. Each turns one config file into a [`Parsed`] summary.
//! Parsers never keep file contents beyond the specific keys they extract.

mod claude;
mod codex;
mod gemini;
mod vscode;

use serde_json::{Map, Value};

use crate::model::{PermissionMode, Scope, Transport};
use crate::registry::ParserKind;
use crate::state::Keys;

#[derive(Debug, Clone, PartialEq)]
pub struct RawServer {
    pub name: String,
    /// Key path of the server entry, e.g. `mcpServers.postgres`.
    pub key_path: String,
    pub transport: Transport,
    pub command: Option<String>,
    pub args: Vec<String>,
    pub url: Option<String>,
    pub env_names: Vec<String>,
    pub enabled: bool,
    /// For entries that carry their own scope (Claude Code local-scope servers in
    /// `~/.claude.json`): (scope, project path hash).
    pub scope_override: Option<(Scope, Option<String>)>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ModeSignal {
    pub mode: PermissionMode,
    /// None when the mode is the tool's implicit default (no explicit setting).
    pub key_path: Option<String>,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq)]
pub struct KeyedSignal {
    pub key_path: String,
    pub detail: String,
    /// MCP server the signal belongs to, if any.
    pub server: Option<String>,
}

#[derive(Debug, Default, Clone, PartialEq)]
pub struct Parsed {
    pub servers: Vec<RawServer>,
    pub modes: Vec<ModeSignal>,
    /// Allow rules granting unrestricted shell access (rule text + key path).
    pub broad_shell: Vec<KeyedSignal>,
    /// Per-server "skip all confirmations" settings (e.g. Gemini `trust: true`).
    pub server_auto_approve: Vec<KeyedSignal>,
    /// Setting that auto-approves every server in project `.mcp.json` files.
    pub project_mcp_auto: Option<KeyedSignal>,
    /// Subtrees to scan for secrets: (key path prefix, value).
    pub secret_scan: Vec<(String, Value)>,
    /// The file forbids bypass mode (Claude Code `disableBypassPermissionsMode: "disable"`).
    /// Only honoured when it comes from a managed file.
    pub disables_bypass: bool,
    /// Key paths of signals whose setting names could not be verified against official docs.
    /// Findings from them are `info` severity and they don't change the agent's permission mode.
    pub unverified_keys: Vec<String>,
    /// Claude Code OpenTelemetry export configured in this file's `env` block
    /// (`CLAUDE_CODE_ENABLE_TELEMETRY` truthy and an `otlp` metrics or logs exporter).
    /// None: the file has no telemetry settings.
    pub telemetry: Option<bool>,
}

pub struct ParseCtx<'a> {
    pub keys: &'a Keys,
}

/// Parse JSON, falling back to JSON5 (comments, trailing commas) used by VS Code and others.
pub fn parse_jsonish(text: &str) -> anyhow::Result<Value> {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    match serde_json::from_str(text) {
        Ok(v) => Ok(v),
        Err(e) => json5::from_str::<Value>(text).map_err(|_| anyhow::anyhow!("invalid JSON: {e}")),
    }
}

pub fn parse(kind: ParserKind, text: &str, ctx: &ParseCtx) -> anyhow::Result<Parsed> {
    match kind {
        ParserKind::McpJson => parse_mcp_json(text),
        ParserKind::ClaudeSettings => claude::parse_settings(text),
        ParserKind::ClaudeJson => claude::parse_claude_json(text, ctx),
        ParserKind::VscodeSettings => vscode::parse_settings(text),
        ParserKind::CodexToml => codex::parse(text),
        ParserKind::GeminiSettings => gemini::parse(text),
    }
}

/// Generic `{"mcpServers": {...}}` / VS Code `{"servers": {...}}` files.
fn parse_mcp_json(text: &str) -> anyhow::Result<Parsed> {
    let root = parse_jsonish(text)?;
    let mut p = Parsed::default();
    for key in ["mcpServers", "servers"] {
        if let Some(map) = root.get(key).and_then(Value::as_object) {
            p.servers.extend(servers_from_map(map, key, Flavor::Generic));
        }
    }
    p.secret_scan.push((String::new(), root));
    Ok(p)
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Flavor {
    Generic,
    /// Gemini CLI: `url` = SSE, `httpUrl` = streamable HTTP.
    Gemini,
}

pub(crate) fn join_key(prefix: &str, key: &str) -> String {
    if prefix.is_empty() { key.to_string() } else { format!("{prefix}.{key}") }
}

fn str_field<'a>(o: &'a Map<String, Value>, k: &str) -> Option<&'a str> {
    o.get(k).and_then(Value::as_str).filter(|s| !s.is_empty())
}

pub(crate) fn servers_from_map(map: &Map<String, Value>, prefix: &str, flavor: Flavor) -> Vec<RawServer> {
    let mut out = Vec::new();
    for (name, entry) in map {
        let Some(o) = entry.as_object() else { continue };
        let command = str_field(o, "command").map(str::to_string);
        let args: Vec<String> = o
            .get("args")
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .map(|v| match v {
                        Value::String(s) => s.clone(),
                        other => other.to_string(),
                    })
                    .collect()
            })
            .unwrap_or_default();
        let http_url = str_field(o, "httpUrl");
        let url = str_field(o, "url").or_else(|| str_field(o, "serverUrl"));

        let declared = str_field(o, "type").or_else(|| str_field(o, "transport"));
        if declared == Some("sdk") {
            continue; // registered in-process by an SDK host; not a configured server
        }
        let transport = match declared.map(str::to_lowercase).as_deref() {
            Some("stdio") => Transport::Stdio,
            Some("http" | "streamable-http" | "streamablehttp" | "streamable_http") => Transport::Http,
            Some("sse") => Transport::Sse,
            Some("ws" | "websocket") => Transport::Ws,
            _ => match flavor {
                Flavor::Gemini if http_url.is_some() => Transport::Http,
                Flavor::Gemini if url.is_some() => Transport::Sse,
                _ if command.is_some() => Transport::Stdio,
                _ => match url {
                    Some(u)
                        if u.split(['?', '#'])
                            .next()
                            .unwrap_or(u)
                            .trim_end_matches('/')
                            .ends_with("/sse") =>
                    {
                        Transport::Sse
                    }
                    Some(u) if u.starts_with("ws://") || u.starts_with("wss://") => Transport::Ws,
                    Some(_) => Transport::Http,
                    None => Transport::Stdio,
                },
            },
        };
        let url = http_url.or(url).map(str::to_string);
        let env_names: Vec<String> =
            o.get("env").and_then(Value::as_object).map(|e| e.keys().cloned().collect()).unwrap_or_default();
        let enabled = !(o.get("disabled").and_then(Value::as_bool) == Some(true)
            || o.get("enabled").and_then(Value::as_bool) == Some(false));
        out.push(RawServer {
            name: name.clone(),
            key_path: join_key(prefix, name),
            transport,
            command,
            args,
            url,
            env_names,
            enabled,
            scope_override: None,
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transports_are_inferred() {
        let v: Value = serde_json::json!({
            "a": {"command": "npx", "args": ["-y", "x", 3]},
            "b": {"type": "http", "url": "https://h/mcp"},
            "c": {"url": "https://h/sse"},
            "d": {"serverUrl": "https://h/mcp"},
            "e": {"type": "streamable-http", "url": "https://h"},
            "f": {"type": "ws", "url": "wss://h"},
            "g": {"type": "sdk"},
            "h": {"command": "x", "disabled": true},
        });
        let s = servers_from_map(v.as_object().unwrap(), "mcpServers", Flavor::Generic);
        let t: Vec<(&str, Transport, bool)> =
            s.iter().map(|s| (s.name.as_str(), s.transport, s.enabled)).collect();
        assert_eq!(
            t,
            vec![
                ("a", Transport::Stdio, true),
                ("b", Transport::Http, true),
                ("c", Transport::Sse, true),
                ("d", Transport::Http, true),
                ("e", Transport::Http, true),
                ("f", Transport::Ws, true),
                ("h", Transport::Stdio, false),
            ]
        );
        assert_eq!(s[0].args, vec!["-y", "x", "3"]);
        assert_eq!(s[0].key_path, "mcpServers.a");
    }

    #[test]
    fn gemini_flavor() {
        let v: Value = serde_json::json!({
            "a": {"url": "https://h/events"},
            "b": {"httpUrl": "https://h/mcp", "url": "https://ignored"},
        });
        let s = servers_from_map(v.as_object().unwrap(), "mcpServers", Flavor::Gemini);
        assert_eq!(s[0].transport, Transport::Sse);
        assert_eq!(s[1].transport, Transport::Http);
        assert_eq!(s[1].url.as_deref(), Some("https://h/mcp"));
    }

    #[test]
    fn jsonc_is_accepted() {
        let v = parse_jsonish("{ // comment\n \"servers\": { \"x\": { \"command\": \"a\", }, }, }").unwrap();
        assert!(v["servers"]["x"].is_object());
    }
}
