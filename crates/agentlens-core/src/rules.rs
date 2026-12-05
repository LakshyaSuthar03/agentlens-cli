//! Detection rules (spec §5.4 plus PROJECT_MCP_AUTO_ENABLED). All rules live in [`RULES`].

use serde_json::Value;

use crate::env::Env;
use crate::mcp;
use crate::model::{AccountType, Agent, Finding, PermissionMode, Severity, Transport};
use crate::redact;
use crate::scan::Doc;
use crate::secrets;
use crate::state::Keys;

pub const UNVERIFIED_NOTE: &str = "unverified setting name";

pub struct RuleCtx<'a> {
    pub keys: &'a Keys,
    pub known_hosts: &'a [String],
    pub hosting_providers: &'a [crate::registry::HostingProvider],
    pub env: &'a Env,
}

type DocCheck = fn(&RuleDef, &Doc, &RuleCtx) -> Vec<Finding>;
type AgentCheck = fn(&RuleDef, &Agent) -> Vec<Finding>;

pub enum Check {
    Doc(DocCheck),
    Agent(AgentCheck),
}

pub struct RuleDef {
    pub id: &'static str,
    pub severity: Severity,
    pub title: &'static str,
    /// Remediation text (also used by the dashboard's "how to fix").
    pub fix: &'static str,
    pub check: Check,
}

pub static RULES: &[RuleDef] = &[
    RuleDef {
        id: "SECRET_IN_AGENT_CONFIG",
        severity: Severity::Critical,
        title: "Secret in agent config",
        fix: "Move the value into an environment variable or secret manager and reference it (e.g. ${VAR}); rotate the exposed secret.",
        check: Check::Doc(secret_in_agent_config),
    },
    RuleDef {
        id: "AUTO_APPROVE_MODE",
        severity: Severity::High,
        title: "Auto-approve mode enabled",
        fix: "Switch the agent back to a prompting permission mode and pre-approve only specific, safe commands.",
        check: Check::Doc(auto_approve_mode),
    },
    RuleDef {
        id: "BROAD_SHELL_PERMISSION",
        severity: Severity::High,
        title: "Unrestricted shell permission",
        fix: "Replace the allow-all shell rule with specific command patterns (e.g. Bash(npm run test *)).",
        check: Check::Doc(broad_shell_permission),
    },
    RuleDef {
        id: "PROJECT_MCP_AUTO_ENABLED",
        severity: Severity::High,
        title: "Project MCP servers auto-approved",
        fix: "Remove enableAllProjectMcpServers and approve individual servers with enabledMcpjsonServers.",
        check: Check::Doc(project_mcp_auto_enabled),
    },
    RuleDef {
        id: "UNPINNED_MCP_PACKAGE",
        severity: Severity::Medium,
        title: "Unpinned MCP package",
        fix: "Pin an exact version (e.g. npx -y pkg@1.2.3 or uvx pkg==1.2.3) so updates are reviewed before they run.",
        check: Check::Doc(unpinned_mcp_package),
    },
    RuleDef {
        id: "REMOTE_MCP_UNKNOWN_HOST",
        severity: Severity::Medium,
        title: "Remote MCP on unknown host",
        fix: "Confirm who operates this host; approve it in AgentLens or remove the server.",
        check: Check::Doc(remote_mcp_unknown_host),
    },
    RuleDef {
        id: "PERSONAL_ACCOUNT",
        severity: Severity::Medium,
        title: "Personal account in use",
        fix: "Sign the tool in with the company account.",
        check: Check::Agent(personal_account),
    },
    RuleDef {
        id: "MCP_FROM_LOCAL_PATH",
        severity: Severity::Low,
        title: "MCP server from local path",
        fix: "Informational: make sure the local script is reviewed and version-controlled.",
        check: Check::Doc(mcp_from_local_path),
    },
];

pub fn rule(id: &str) -> &'static RuleDef {
    RULES.iter().find(|r| r.id == id).expect("known rule id")
}

pub fn evaluate_doc(doc: &Doc, ctx: &RuleCtx) -> Vec<Finding> {
    RULES
        .iter()
        .filter_map(|r| match r.check {
            Check::Doc(f) => Some(f(r, doc, ctx)),
            Check::Agent(_) => None,
        })
        .flatten()
        .collect()
}

pub fn evaluate_agent(agent: &Agent) -> Vec<Finding> {
    RULES
        .iter()
        .filter_map(|r| match r.check {
            Check::Agent(f) => Some(f(r, agent)),
            Check::Doc(_) => None,
        })
        .flatten()
        .collect()
}

fn base(def: &RuleDef, doc: &Doc, key_path: Option<String>, detail: String) -> Finding {
    Finding {
        rule_id: def.id.to_string(),
        severity: def.severity,
        tool: doc.tool.clone(),
        file: doc.display.clone(),
        key_path,
        secret_type: None,
        fingerprint: None,
        project_path_hash: doc.project_hash.clone(),
        mcp_server: None,
        note: None,
        detail,
        local_file: doc.real.clone(),
    }
}

fn server_for<'a>(doc: &'a Doc, key_path: &str) -> Option<&'a crate::parsers::RawServer> {
    doc.parsed.servers.iter().find(|s| {
        key_path == s.key_path
            || key_path.starts_with(&format!("{}.", s.key_path))
            || key_path.starts_with(&format!("{}[", s.key_path))
    })
}

/// Walk a JSON tree collecting (key_path, nearest object key, string value).
fn walk<'v>(
    v: &'v Value,
    path: String,
    key: Option<&'v str>,
    out: &mut Vec<(String, Option<&'v str>, &'v str)>,
) {
    match v {
        Value::String(s) => out.push((path, key, s)),
        Value::Array(a) => {
            for (i, x) in a.iter().enumerate() {
                walk(x, format!("{path}[{i}]"), key, out);
            }
        }
        Value::Object(o) => {
            for (k, x) in o {
                let p = if path.is_empty() { k.clone() } else { format!("{path}.{k}") };
                walk(x, p, Some(k.as_str()), out);
            }
        }
        _ => {}
    }
}

fn secret_in_agent_config(def: &RuleDef, doc: &Doc, ctx: &RuleCtx) -> Vec<Finding> {
    let mut out = Vec::new();
    for (prefix, value) in &doc.parsed.secret_scan {
        let mut strings = Vec::new();
        walk(value, prefix.clone(), None, &mut strings);
        for (path, key, s) in strings {
            for m in secrets::detect(key, s) {
                let mut f = base(
                    def,
                    doc,
                    Some(path.clone()),
                    format!("{} ({})", path, m.secret_type.replace('_', " ")),
                );
                f.secret_type = Some(m.secret_type.clone());
                f.fingerprint = Some(ctx.keys.fingerprint(&m.secret));
                f.mcp_server = server_for(doc, &path).map(|s| s.name.clone());
                out.push(f);
            }
        }
    }
    out
}

fn auto_approve_mode(def: &RuleDef, doc: &Doc, _ctx: &RuleCtx) -> Vec<Finding> {
    let mut out = Vec::new();
    for m in &doc.parsed.modes {
        let Some(kp) = &m.key_path else { continue };
        // bypass = prompts skipped with no sandbox (high); auto_approve = prompts skipped inside
        // a sandbox, auto_classifier = a model approves actions (medium).
        let severity = match m.mode {
            PermissionMode::Bypass => Severity::High,
            PermissionMode::AutoApprove | PermissionMode::AutoClassifier => Severity::Medium,
            _ => continue,
        };
        let mut f = base(def, doc, Some(kp.clone()), m.detail.clone());
        f.severity = severity;
        if doc.parsed.unverified_keys.contains(kp) {
            f.severity = Severity::Info;
            f.note = Some(UNVERIFIED_NOTE.into());
        }
        out.push(f);
    }
    for s in &doc.parsed.server_auto_approve {
        let mut f = base(def, doc, Some(s.key_path.clone()), s.detail.clone());
        f.mcp_server = s.server.clone();
        out.push(f);
    }
    out
}

fn broad_shell_permission(def: &RuleDef, doc: &Doc, _ctx: &RuleCtx) -> Vec<Finding> {
    doc.parsed
        .broad_shell
        .iter()
        .map(|s| base(def, doc, Some(s.key_path.clone()), format!("allow rule \"{}\"", s.detail)))
        .collect()
}

fn project_mcp_auto_enabled(def: &RuleDef, doc: &Doc, _ctx: &RuleCtx) -> Vec<Finding> {
    doc.parsed
        .project_mcp_auto
        .iter()
        .map(|s| base(def, doc, Some(s.key_path.clone()), s.detail.clone()))
        .collect()
}

fn describe_command(cmd: &str, args: &[String], env: &Env) -> String {
    let mut parts = vec![redact::redact_arg(cmd, env)];
    parts.extend(redact::redact_args(args, env));
    parts.join(" ")
}

fn unpinned_mcp_package(def: &RuleDef, doc: &Doc, ctx: &RuleCtx) -> Vec<Finding> {
    let mut out = Vec::new();
    for s in &doc.parsed.servers {
        let Some(cmd) = &s.command else { continue };
        let Some(pkg) = mcp::analyze_package(cmd, &s.args) else { continue };
        if pkg.pinned {
            continue;
        }
        let detail = format!("\"{}\" → {}", s.name, describe_command(cmd, &s.args, ctx.env));
        let mut f = base(def, doc, Some(format!("{}.args", s.key_path)), detail);
        f.mcp_server = Some(s.name.clone());
        out.push(f);
    }
    out
}

fn remote_mcp_unknown_host(def: &RuleDef, doc: &Doc, ctx: &RuleCtx) -> Vec<Finding> {
    let mut out = Vec::new();
    for s in &doc.parsed.servers {
        if s.transport == Transport::Stdio {
            continue;
        }
        let Some(url) = &s.url else { continue };
        let Some(host) = redact::url_host(url) else { continue };
        if mcp::is_loopback(&host) || mcp::is_known_host(&host, ctx.known_hosts) {
            continue;
        }
        let detail = format!("\"{}\" → {}", s.name, redact::redact_url(url));
        let mut f = base(def, doc, Some(format!("{}.url", s.key_path)), detail);
        f.mcp_server = Some(s.name.clone());
        f.note = mcp::hosting_provider(&host, ctx.hosting_providers)
            .map(|p| format!("Hosted on {p} (self-hosted or third-party)"));
        out.push(f);
    }
    out
}

fn mcp_from_local_path(def: &RuleDef, doc: &Doc, ctx: &RuleCtx) -> Vec<Finding> {
    let mut out = Vec::new();
    for s in &doc.parsed.servers {
        let Some(cmd) = &s.command else { continue };
        let Some(path) = mcp::local_path(cmd, &s.args) else { continue };
        let detail = format!("\"{}\" → {}", s.name, redact::redact_arg(&path, ctx.env));
        let mut f = base(def, doc, Some(format!("{}.command", s.key_path)), detail);
        f.mcp_server = Some(s.name.clone());
        out.push(f);
    }
    out
}

/// Fires only when an agent's account type was reliably detected as personal. In M1 no tool
/// documents a local signal, so collectors always report `unknown` and this never fires.
fn personal_account(def: &RuleDef, agent: &Agent) -> Vec<Finding> {
    if agent.account_type != AccountType::Personal {
        return vec![];
    }
    vec![Finding {
        rule_id: def.id.to_string(),
        severity: def.severity,
        tool: agent.tool.clone(),
        file: agent.config_files.first().cloned().unwrap_or_default(),
        key_path: None,
        secret_type: None,
        fingerprint: None,
        project_path_hash: None,
        mcp_server: None,
        note: None,
        detail: "signed in with a personal account".into(),
        local_file: Default::default(),
    }]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rule_ids_are_unique_and_documented() {
        let mut ids: Vec<&str> = RULES.iter().map(|r| r.id).collect();
        ids.sort();
        let n = ids.len();
        ids.dedup();
        assert_eq!(ids.len(), n);
        assert_eq!(n, 8);
        assert!(RULES.iter().all(|r| !r.fix.is_empty() && !r.title.is_empty()));
    }

    fn agent(account: AccountType) -> Agent {
        Agent {
            tool: "claude_code".into(),
            category: crate::model::ToolCategory::AiTool,
            ai_extensions: vec![],
            installed: true,
            version: None,
            config_files: vec!["~/.claude/settings.json".into()],
            permission_mode: PermissionMode::Default,
            broad_permissions: vec![],
            account_type: account,
            managed_policy_present: false,
            telemetry_configured: None,
        }
    }

    #[test]
    fn personal_account_positive_and_negative() {
        let pos = evaluate_agent(&agent(AccountType::Personal));
        assert_eq!(pos.len(), 1);
        assert_eq!(pos[0].rule_id, "PERSONAL_ACCOUNT");
        assert!(evaluate_agent(&agent(AccountType::Unknown)).is_empty());
        assert!(evaluate_agent(&agent(AccountType::Company)).is_empty());
    }
}
