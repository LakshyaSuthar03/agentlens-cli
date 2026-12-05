//! Black-box tests of the `agentlens` binary against the Linux fixture tree.
//! Unix-only: on Windows the home directory comes from the OS (not $HOME), so the binary
//! cannot be pointed at a fixture. Library-level tests cover Windows (tests/os_fixtures.rs).
#![cfg(unix)]

mod common;

use std::process::{Command, Output, Stdio};

fn run(args: &[&str], state: &std::path::Path) -> Output {
    let root = common::fixture_root("linux");
    Command::new(env!("CARGO_BIN_EXE_agentlens"))
        .args(args)
        .env("HOME", root.join("home"))
        .env("PATH", root.join("bin"))
        .env("AGENTLENS_STATE_DIR", state)
        .env_remove("XDG_CONFIG_HOME")
        .env_remove("CLAUDE_CONFIG_DIR")
        .env_remove("CODEX_HOME")
        .env_remove("COPILOT_HOME")
        .env("NO_COLOR", "1")
        .current_dir(root.join("home/work"))
        .stdin(Stdio::null())
        .output()
        .unwrap()
}

fn json(out: &Output) -> serde_json::Value {
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    serde_json::from_slice(&out.stdout).unwrap()
}

#[test]
fn json_output_validates_against_schema() {
    let state = tempfile::tempdir().unwrap();
    let v = json(&run(&["scan", "--json"], state.path()));
    let validator = common::schema_validator();
    let errors: Vec<String> = validator.iter_errors(&v).map(|e| e.to_string()).collect();
    assert!(errors.is_empty(), "{errors:#?}");
    // Default roots = current directory (home/work), so the acme project is found.
    assert!(v["mcp_servers"].as_array().unwrap().iter().any(|m| m["name"] == "sentry"));
}

#[test]
fn dry_run_prints_exactly_the_json_snapshot() {
    let state = tempfile::tempdir().unwrap();
    let mut a = json(&run(&["scan", "--json"], state.path()));
    let dry = run(&["scan", "--dry-run"], state.path());
    assert!(String::from_utf8_lossy(&dry.stderr).contains("Nothing was uploaded"));
    let mut b = json(&dry);
    a["scanned_at"] = serde_json::Value::Null;
    b["scanned_at"] = serde_json::Value::Null;
    assert_eq!(a, b);
}

#[test]
fn device_id_is_stable_across_runs() {
    let state = tempfile::tempdir().unwrap();
    let a = json(&run(&["scan", "--json", "--no-projects"], state.path()));
    let b = json(&run(&["scan", "--json", "--no-projects"], state.path()));
    assert_eq!(a["device"], b["device"]);
    assert!(
        !b["mcp_servers"]
            .as_array()
            .unwrap()
            .iter()
            .any(|m| m["scope"] == "project" && m["config_file"].as_str().unwrap().starts_with("{project}"))
    );
}

#[test]
fn upload_is_refused_and_sends_nothing() {
    let state = tempfile::tempdir().unwrap();
    let out = run(&["scan", "--upload"], state.path());
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());
    assert!(String::from_utf8_lossy(&out.stderr).contains("Nothing was sent"));
    assert_eq!(run(&["login", "--token", "x"], state.path()).status.code(), Some(2));
    assert_eq!(run(&["schedule", "install"], state.path()).status.code(), Some(2));
}

#[test]
fn terminal_report() {
    let state = tempfile::tempdir().unwrap();
    let out = run(&["scan"], state.path());
    assert!(out.status.success());
    let text = String::from_utf8(out.stdout).unwrap();
    assert!(text.starts_with("AgentLens scan · "), "{text}");
    if cfg!(target_os = "linux") {
        // 15, not 16: the binary reads the real /etc, so the fixture's managed-mcp.json is not seen.
        assert!(text.starts_with("AgentLens scan · 7 AI tools · 15 MCP servers · "), "{text}");
    }
    assert!(text.contains("CRITICAL  Secret in agent config"));
    assert!(text.contains("Nothing was uploaded."));
    assert!(!text.contains("\u{1b}["), "NO_COLOR / non-tty output must be plain");
    assert!(!text.contains("FakeProdPassw0rd"));
}

#[test]
fn version() {
    let state = tempfile::tempdir().unwrap();
    let out = run(&["version"], state.path());
    assert!(
        String::from_utf8_lossy(&out.stdout).starts_with(&format!("agentlens {}", env!("CARGO_PKG_VERSION")))
    );
}

#[test]
fn summary_contains_only_counts() {
    let state = tempfile::tempdir().unwrap();
    let full = json(&run(&["scan", "--json"], state.path()));
    let out = run(&["scan", "--summary"], state.path());
    assert!(out.status.success());
    let text = String::from_utf8(out.stdout).unwrap();
    assert!(text.contains("AI tools detected"), "{text}");
    assert!(text.contains("SECRET_IN_AGENT_CONFIG"));

    let sum = json(&run(&["scan", "--summary", "--json"], state.path()));
    assert_eq!(sum["tools_detected"], full["agents"].as_array().unwrap().len());
    let keys: Vec<&String> = sum.as_object().unwrap().keys().collect();
    assert_eq!(
        keys,
        [
            "collector_version",
            "findings_by_rule",
            "findings_by_severity",
            "findings_total",
            "mcp_servers",
            "schema_version",
            "tools_detected",
            "tools_installed"
        ]
    );

    // Nothing identifying: no paths, server names, file names, hashes, emails, hostnames.
    let mut forbidden: Vec<String> =
        vec!["/".into(), "\\".into(), "~".into(), "@".into(), ".json".into(), ".toml".into()];
    forbidden.push(full["device"]["device_id"].as_str().unwrap().into());
    forbidden.push(full["device"]["hostname_hash"].as_str().unwrap().into());
    for m in full["mcp_servers"].as_array().unwrap() {
        forbidden.push(m["name"].as_str().unwrap().to_string());
    }
    for f in full["findings"].as_array().unwrap() {
        if let Some(fp) = f["fingerprint"].as_str() {
            forbidden.push(fp.into());
        }
    }
    let sum_text = sum.to_string();
    for needle in &forbidden {
        assert!(!text.contains(needle.as_str()), "summary text contains {needle:?}:\n{text}");
        assert!(!sum_text.contains(needle.as_str()), "summary JSON contains {needle:?}");
    }
}
