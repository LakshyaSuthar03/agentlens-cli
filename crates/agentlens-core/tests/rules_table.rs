//! Table-driven rule tests: every rule has positive and negative fixtures in
//! `tests/fixtures/rules/cases.toml`.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use agentlens_core::env::{Env, Os};
use agentlens_core::model::{AccountType, Agent, PermissionMode, Scope, Severity};
use agentlens_core::registry::{ParserKind, Registry};
use agentlens_core::rules::{self, RULES, RuleCtx};
use agentlens_core::scan::Doc;
use agentlens_core::state::Keys;
use agentlens_core::template::Resolved;
use serde::Deserialize;

#[derive(Deserialize)]
struct Cases {
    case: Vec<Case>,
}

#[derive(Deserialize)]
struct Case {
    rule: String,
    tool: String,
    parser: Option<ParserKind>,
    file: Option<String>,
    account_type: Option<AccountType>,
    expect: bool,
    key_path: Option<String>,
    secret_type: Option<String>,
    severity: Option<Severity>,
    note: Option<String>,
}

fn dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/rules")
}

fn findings_for(case: &Case) -> Vec<agentlens_core::model::Finding> {
    let keys = Keys::for_tests();
    let env = Env::fixture(Os::Linux, Path::new("/nonexistent"));
    if let Some(account) = case.account_type {
        let agent = Agent {
            tool: case.tool.clone(),
            category: agentlens_core::model::ToolCategory::AiTool,
            ai_extensions: vec![],
            installed: true,
            version: None,
            config_files: vec![],
            permission_mode: PermissionMode::Default,
            broad_permissions: vec![],
            account_type: account,
            managed_policy_present: false,
            telemetry_configured: None,
        };
        return rules::evaluate_agent(&agent);
    }
    let file = case.file.as_ref().expect("file or account_type");
    let path = dir().join(file);
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{file}: {e}"));
    let loc = Resolved { real: path, display: file.clone() };
    let doc =
        Doc::from_text(&case.tool, Scope::User, case.parser.expect("parser"), &loc, None, true, &text, &keys)
            .unwrap_or_else(|e| panic!("{file}: {e}"));
    let reg = Registry::bundled();
    let ctx = RuleCtx {
        keys: &keys,
        known_hosts: &reg.known_mcp_hosts,
        hosting_providers: &reg.hosting_providers,
        env: &env,
    };
    rules::evaluate_doc(&doc, &ctx)
}

#[test]
fn rule_cases() {
    let text = std::fs::read_to_string(dir().join("cases.toml")).unwrap();
    let cases: Cases = toml::from_str(&text).unwrap();
    let mut coverage: HashMap<&str, (bool, bool)> = HashMap::new();
    let mut failures = Vec::new();

    for c in &cases.case {
        let label = format!("{} / {}", c.rule, c.file.as_deref().unwrap_or("agent"));
        let hits: Vec<_> = findings_for(c).into_iter().filter(|f| f.rule_id == c.rule).collect();
        if c.expect {
            if hits.is_empty() {
                failures.push(format!("{label}: expected a finding, got none"));
                continue;
            }
            if let Some(kp) = &c.key_path
                && !hits.iter().any(|f| f.key_path.as_ref() == Some(kp))
            {
                failures.push(format!(
                    "{label}: no finding at {kp}; got {:?}",
                    hits.iter().map(|f| &f.key_path).collect::<Vec<_>>()
                ));
            }
            if let Some(st) = &c.secret_type
                && !hits.iter().any(|f| f.secret_type.as_ref() == Some(st))
            {
                failures.push(format!(
                    "{label}: no secret_type {st}; got {:?}",
                    hits.iter().map(|f| &f.secret_type).collect::<Vec<_>>()
                ));
            }
            if let Some(sev) = c.severity
                && !hits.iter().all(|f| f.severity == sev)
            {
                failures.push(format!("{label}: expected severity {sev:?}"));
            }
            if let Some(note) = &c.note {
                if !hits.iter().all(|f| f.note.as_ref() == Some(note)) {
                    failures.push(format!("{label}: expected note {note:?}"));
                }
            } else if hits.iter().any(|f| f.note.is_some()) {
                failures.push(format!("{label}: unexpected note"));
            }
            if c.rule == "SECRET_IN_AGENT_CONFIG"
                && !hits.iter().all(|f| f.fingerprint.as_ref().is_some_and(|x| x.len() == 12))
            {
                failures.push(format!("{label}: secret findings need a 12-char fingerprint"));
            }
        } else if !hits.is_empty() {
            failures.push(format!(
                "{label}: expected no finding, got {:?}",
                hits.iter().map(|f| (&f.key_path, &f.detail)).collect::<Vec<_>>()
            ));
        }
        let entry =
            coverage.entry(RULES.iter().find(|r| r.id == c.rule).expect("known rule").id).or_default();
        if c.expect { entry.0 = true } else { entry.1 = true }
    }

    for r in RULES {
        let (pos, neg) = coverage.get(r.id).copied().unwrap_or_default();
        if !pos || !neg {
            failures.push(format!("{} lacks a {} fixture", r.id, if pos { "negative" } else { "positive" }));
        }
    }
    assert!(failures.is_empty(), "\n{}", failures.join("\n"));
}
