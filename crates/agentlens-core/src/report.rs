//! Human-readable terminal report. Colours are stripped automatically when stdout is not a
//! terminal (the CLI prints through `anstream`).

use std::collections::BTreeMap;
use std::fmt::Write as _;

use serde::Serialize;

use owo_colors::OwoColorize;

use crate::env::Env;
use crate::model::{Agent, Finding, PermissionMode, Severity, Snapshot, ToolCategory, Transport};
use crate::redact;
use crate::registry::Registry;
use crate::rules;
use crate::scan::ScanOutput;

fn sev(s: Severity) -> String {
    let label = format!("{:<9}", s.label());
    match s {
        Severity::Critical => label.red().bold().to_string(),
        Severity::High => label.red().to_string(),
        Severity::Medium => label.yellow().to_string(),
        Severity::Low => label.blue().to_string(),
        Severity::Info => label.dimmed().to_string(),
    }
}

/// Padded to `width` before colouring so ANSI codes don't break alignment.
/// "mode: <mode>", or "-" for tools without a permission model. Padded before colouring.
fn mode_label(m: PermissionMode, width: usize) -> String {
    let s = if m == PermissionMode::NotApplicable {
        "-".to_string()
    } else {
        let v = serde_json::to_value(m).ok().and_then(|v| v.as_str().map(str::to_string)).unwrap_or_default();
        format!("mode: {v}")
    };
    let s = format!("{s:<width$}");
    match m {
        PermissionMode::Bypass | PermissionMode::AutoApprove => s.red().to_string(),
        PermissionMode::AutoClassifier => s.yellow().to_string(),
        _ => s,
    }
}

fn transport(t: Transport) -> &'static str {
    match t {
        Transport::Stdio => "stdio",
        Transport::Http => "http",
        Transport::Sse => "sse",
        Transport::Ws => "ws",
    }
}

fn plural(n: usize, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

pub fn render(out: &ScanOutput, reg: &Registry, env: &Env) -> String {
    let snap = &out.snapshot;
    let mut s = String::new();
    let _ = writeln!(s, "{}\n", headline(snap));

    let groups = group_findings(&snap.findings);
    if groups.is_empty() {
        let _ = writeln!(s, "{}\n", "No findings.".green());
    }
    for g in &groups {
        let f = g.first;
        let title = rules::rule(&f.rule_id).title;
        let file = if f.local_file.as_os_str().is_empty() {
            f.file.clone()
        } else {
            redact::home_relative(&f.local_file.to_string_lossy(), env)
        };
        let mut detail = f.detail.clone();
        if let Some(note) = &f.note {
            detail.push_str(&format!(" [{note}]"));
        }
        let _ = writeln!(
            s,
            "{} {:<34} {:<15} {}  {}",
            sev(g.severity),
            title,
            g.tools.join(", "),
            file,
            detail.dimmed()
        );
    }

    for (title, category) in [("AI tools", ToolCategory::AiTool), ("Editors", ToolCategory::Editor)] {
        let rows: Vec<&Agent> = snap.agents.iter().filter(|a| a.category == category).collect();
        if rows.is_empty() {
            continue;
        }
        let _ = writeln!(s, "\n{}", title.bold());
        for a in rows {
            let name = reg.tool(&a.tool).map(|t| t.name.as_str()).unwrap_or(&a.tool);
            let installed = if a.installed {
                format!("{:<12}", "installed").green().to_string()
            } else {
                format!("{:<12}", "config only").dimmed().to_string()
            };
            let mut line = format!(
                "  {:<20} {} {:<10} {} {}",
                name,
                installed,
                a.version.as_deref().unwrap_or("-"),
                mode_label(a.permission_mode, 22),
                plural(a.config_files.len(), "config file", "config files"),
            );
            if !a.ai_extensions.is_empty() {
                line.push_str(&format!("  AI extensions: {}", a.ai_extensions.join(", ")));
            } else if category == ToolCategory::Editor {
                line.push_str(&format!("  {}", "no AI extension detected".dimmed()));
            }
            if a.managed_policy_present {
                line.push_str(&format!("  {}", "managed policy present".cyan()));
            }
            let _ = writeln!(s, "{line}");
        }
    }

    if !snap.mcp_servers.is_empty() {
        let _ = writeln!(s, "\n{}", "MCP servers".bold());
        for m in &snap.mcp_servers {
            let target = match (&m.url_redacted, &m.command) {
                (Some(u), _) => u.clone(),
                (None, Some(c)) => std::iter::once(c.clone())
                    .chain(m.args_redacted.iter().cloned())
                    .collect::<Vec<_>>()
                    .join(" "),
                _ => "-".into(),
            };
            let mut flags = Vec::new();
            if m.package_version_pinned == Some(false) {
                flags.push("unpinned".yellow().to_string());
            }
            if !m.enabled {
                flags.push("disabled".dimmed().to_string());
            }
            let _ = writeln!(
                s,
                "  {:<15} {:<8} {:<24} {:<5} {}  {}",
                m.tool,
                format!("{:?}", m.scope).to_lowercase(),
                m.name,
                transport(m.transport),
                target,
                flags.join(" ")
            );
        }
    }

    if out.projects_scanned > 0 {
        let _ = writeln!(
            s,
            "\nScanned {} for project configs.",
            plural(out.projects_scanned, "directory", "directories")
        );
    }
    if !out.warnings.is_empty() {
        let _ = writeln!(s, "\n{}", "Warnings".bold());
        for w in &out.warnings {
            let _ = writeln!(s, "  {}", redact::home_relative(w, env).yellow());
        }
    }
    let _ = writeln!(
        s,
        "\nNothing was uploaded. Run `agentlens scan --dry-run` to see what an upload would contain."
    );
    s
}

/// e.g. "1 AI tool installed · 3 more with config files · 3 MCP servers · 2 findings".
pub fn headline(snap: &Snapshot) -> String {
    let ai: Vec<&Agent> = snap.agents.iter().filter(|a| a.category == ToolCategory::AiTool).collect();
    let installed = ai.iter().filter(|a| a.installed).count();
    let config_only = ai.len() - installed;
    let mut parts = vec![plural(installed, "AI tool installed", "AI tools installed")];
    if config_only > 0 {
        let more = if installed > 0 { "more " } else { "" };
        parts.push(format!("{config_only} {more}with config files"));
    }
    parts.push(plural(unique_server_count(snap), "MCP server", "MCP servers"));
    parts.push(plural(group_findings(&snap.findings).len(), "finding", "findings"));
    format!("{} {}", "AgentLens scan ·".bold(), parts.join(" · "))
}

/// MCP servers counted once even when a shared file is attributed to several tools.
pub fn unique_server_count(snap: &Snapshot) -> usize {
    snap.mcp_servers
        .iter()
        .map(|m| (&m.config_file, &m.project_path_hash, &m.name, m.scope))
        .collect::<std::collections::HashSet<_>>()
        .len()
}

/// Findings that are identical apart from the tool (same rule, file, project and key path),
/// e.g. a shared `.mcp.json` read by several tools. The JSON snapshot keeps one entry per tool;
/// human-facing output shows one line listing the tools.
pub struct FindingGroup<'a> {
    pub first: &'a Finding,
    pub tools: Vec<&'a str>,
    pub severity: Severity,
}

/// (rule_id, file, project_path_hash, key_path)
type GroupKey<'a> = (&'a str, &'a str, Option<&'a str>, Option<&'a str>);

pub fn group_findings(findings: &[Finding]) -> Vec<FindingGroup<'_>> {
    let mut groups: Vec<FindingGroup> = Vec::new();
    let mut index: std::collections::HashMap<GroupKey, usize> = std::collections::HashMap::new();
    for f in findings {
        let key =
            (f.rule_id.as_str(), f.file.as_str(), f.project_path_hash.as_deref(), f.key_path.as_deref());
        match index.get(&key) {
            Some(&i) => {
                let g = &mut groups[i];
                if !g.tools.contains(&f.tool.as_str()) {
                    g.tools.push(&f.tool);
                }
                g.severity = g.severity.min(f.severity);
            }
            None => {
                index.insert(key, groups.len());
                groups.push(FindingGroup { first: f, tools: vec![&f.tool], severity: f.severity });
            }
        }
    }
    groups
}

/// Counts-only view of a scan, designed to be safely shared: no paths, server names,
/// hostnames, emails or fingerprints. Findings and MCP servers that appear once per tool in the
/// snapshot (shared project files) are counted once.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Summary {
    pub collector_version: String,
    pub schema_version: u32,
    pub tools_detected: usize,
    pub tools_installed: usize,
    /// Editors with no AI extension detected (not counted as AI tools).
    pub editors_detected: usize,
    pub mcp_servers: usize,
    pub findings_total: usize,
    pub findings_by_severity: BTreeMap<String, usize>,
    pub findings_by_rule: BTreeMap<String, usize>,
}

impl Summary {
    pub fn from_snapshot(snap: &Snapshot) -> Summary {
        let groups = group_findings(&snap.findings);
        let mut by_sev: BTreeMap<String, usize> = BTreeMap::new();
        for sv in [Severity::Critical, Severity::High, Severity::Medium, Severity::Low, Severity::Info] {
            by_sev.insert(sv.label().to_lowercase(), 0);
        }
        let mut by_rule: BTreeMap<String, usize> =
            rules::RULES.iter().map(|r| (r.id.to_string(), 0)).collect();
        for g in &groups {
            *by_sev.entry(g.severity.label().to_lowercase()).or_default() += 1;
            *by_rule.entry(g.first.rule_id.clone()).or_default() += 1;
        }
        Summary {
            collector_version: snap.collector_version.clone(),
            schema_version: snap.schema_version,
            tools_detected: snap.agents.iter().filter(|a| a.category == ToolCategory::AiTool).count(),
            tools_installed: snap
                .agents
                .iter()
                .filter(|a| a.category == ToolCategory::AiTool && a.installed)
                .count(),
            editors_detected: snap.agents.iter().filter(|a| a.category == ToolCategory::Editor).count(),
            mcp_servers: unique_server_count(snap),
            findings_total: groups.len(),
            findings_by_severity: by_sev,
            findings_by_rule: by_rule,
        }
    }

    pub fn render(&self) -> String {
        let mut s = String::new();
        let _ = writeln!(s, "AgentLens summary (counts only, safe to share)");
        let _ = writeln!(s, "collector {} · schema v{}\n", self.collector_version, self.schema_version);
        let _ =
            writeln!(s, "AI tools detected   {} ({} installed)", self.tools_detected, self.tools_installed);
        let _ = writeln!(s, "Editors (no AI)     {}", self.editors_detected);
        let _ = writeln!(s, "MCP servers         {}", self.mcp_servers);
        let _ = writeln!(s, "Findings            {}", self.findings_total);
        let sev: Vec<String> = ["critical", "high", "medium", "low", "info"]
            .iter()
            .map(|k| format!("{k} {}", self.findings_by_severity.get(*k).copied().unwrap_or(0)))
            .collect();
        let _ = writeln!(s, "  {}\n", sev.join(" · "));
        let _ = writeln!(s, "Findings by rule");
        for r in rules::RULES {
            let _ = writeln!(s, "  {:<26} {}", r.id, self.findings_by_rule.get(r.id).copied().unwrap_or(0));
        }
        s
    }
}
