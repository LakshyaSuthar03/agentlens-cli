//! Runtime proof that a plain `agentlens scan` performs no network I/O, even though the binary
//! contains upload code. (The dependency-graph guarantee for the scanning code itself is in
//! `crates/agentlens-core/tests/no_network_deps.rs`.)
//!
//! 1. `agentlens scan` succeeds inside a network namespace with no interfaces (`unshare -rn`).
//!    Skipped where user namespaces are unavailable.
//! 2. Under `strace`, `scan`, `scan --json`, `--dry-run` and `--summary` open no AF_INET/AF_INET6
//!    sockets. Skipped where strace/ptrace is unavailable.

#[path = "../../../tests/common/mod.rs"]
mod common;

use std::path::Path;
use std::process::{Command, Stdio};

/// Resolve a program on the test runner's PATH (the child gets a fixture-only PATH).
fn which(name: &str) -> std::path::PathBuf {
    std::env::var_os("PATH")
        .and_then(|p| std::env::split_paths(&p).map(|d| d.join(name)).find(|c| c.is_file()))
        .unwrap_or_else(|| name.into())
}

fn scan_command(prefix: &[&str], state: &Path, args: &[&str]) -> Command {
    let root = common::fixture_root("linux");
    let mut cmd = Command::new(which(prefix[0]));
    cmd.args(&prefix[1..])
        .arg(env!("CARGO_BIN_EXE_agentlens"))
        .args(args)
        .arg("--roots")
        .arg(root.join("home/work"))
        .env("HOME", root.join("home"))
        .env("PATH", root.join("bin"))
        .env("AGENTLENS_STATE_DIR", state)
        .env_remove("XDG_CONFIG_HOME")
        .env_remove("CLAUDE_CONFIG_DIR")
        .env_remove("CODEX_HOME")
        .env_remove("COPILOT_HOME")
        .stdin(Stdio::null());
    cmd
}

fn tool_works(args: &[&str]) -> bool {
    Command::new(args[0])
        .args(&args[1..])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

#[test]
fn scan_runs_without_any_network() {
    if !cfg!(target_os = "linux") || !tool_works(&["unshare", "-rn", "true"]) {
        eprintln!("SKIPPED: user namespaces (unshare -rn) unavailable on this host");
        return;
    }
    let state = tempfile::tempdir().unwrap();
    let out = scan_command(&["unshare", "-rn"], state.path(), &["scan", "--json"]).output().unwrap();
    assert!(out.status.success(), "scan failed without network: {}", String::from_utf8_lossy(&out.stderr));
    let snapshot: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert!(common::schema_validator().is_valid(&snapshot));
    assert!(!snapshot["agents"].as_array().unwrap().is_empty());
}

#[test]
fn scan_opens_no_inet_sockets() {
    if !cfg!(target_os = "linux") || !tool_works(&["strace", "-f", "-o", "/dev/null", "true"]) {
        eprintln!("SKIPPED: strace unavailable or ptrace not permitted on this host");
        return;
    }
    // Both for a fresh install and for an enrolled device (credentials present): without
    // --upload nothing touches the network.
    for enrolled in [false, true] {
        for args in [&["scan"][..], &["scan", "--json"], &["scan", "--dry-run"], &["scan", "--summary"]] {
            let dir = tempfile::tempdir().unwrap();
            if enrolled {
                std::fs::write(
                    dir.path().join("enrollment.json"),
                    r#"{"token":"al_enroll_test","server":"http://127.0.0.1:9","org_name":"Acme"}"#,
                )
                .unwrap();
            }
            let trace = dir.path().join("trace.txt");
            let trace_s = trace.to_str().unwrap().to_string();
            let prefix = ["strace", "-f", "-e", "trace=socket,connect,sendto", "-o", trace_s.as_str()];
            let out = scan_command(&prefix, dir.path(), args).output().unwrap();
            assert!(out.status.success(), "{args:?}: {}", String::from_utf8_lossy(&out.stderr));
            let log = std::fs::read_to_string(&trace).unwrap();
            let inet: Vec<&str> =
                log.lines().filter(|l| l.contains("AF_INET") || l.contains("AF_NETLINK")).collect();
            assert!(inet.is_empty(), "{args:?} (enrolled={enrolled}) network syscalls:\n{}", inet.join("\n"));
        }
    }
}
