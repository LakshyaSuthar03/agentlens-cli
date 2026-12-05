//! Proof that the collector performs no network I/O (M1 acceptance criterion).
//!
//! 1. Primary guarantee: no networking crate is in the binary's dependency graph
//!    (mirrored by the `[bans]` list in `deny.toml`, enforced by `cargo deny` in CI).
//! 2. Runtime check: `agentlens scan` succeeds inside a network namespace with no
//!    interfaces (`unshare -rn`). Skipped where user namespaces are unavailable.
//! 3. Runtime check: under `strace`, the scan opens no AF_INET/AF_INET6 sockets.
//!    Skipped where strace/ptrace is unavailable.

mod common;

use std::collections::{HashMap, HashSet, VecDeque};
use std::path::Path;
use std::process::{Command, Stdio};

/// Crates that implement network clients, servers, sockets or TLS.
const BANNED: &[&str] = &[
    "reqwest",
    "hyper",
    "hyper-util",
    "h2",
    "h3",
    "ureq",
    "curl",
    "curl-sys",
    "isahc",
    "surf",
    "attohttpc",
    "minreq",
    "ehttp",
    "tokio",
    "async-std",
    "mio",
    "socket2",
    "native-tls",
    "openssl",
    "openssl-sys",
    "rustls",
    "tokio-rustls",
    "quinn",
    "tungstenite",
    "websocket",
    "trust-dns-resolver",
    "hickory-resolver",
    "awc",
    "actix-web",
    "axum",
    "tonic",
];

#[test]
fn no_network_crates_in_dependency_graph() {
    let manifest = Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml");
    let out = Command::new(env!("CARGO"))
        .args(["metadata", "--format-version", "1", "--offline", "--manifest-path"])
        .arg(&manifest)
        .output()
        .expect("cargo metadata runs");
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let meta: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();

    let names: HashMap<String, String> = meta["packages"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| (p["id"].as_str().unwrap().to_string(), p["name"].as_str().unwrap().to_string()))
        .collect();
    let nodes: HashMap<String, &serde_json::Value> = meta["resolve"]["nodes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|n| (n["id"].as_str().unwrap().to_string(), n))
        .collect();
    let root = meta["resolve"]["root"].as_str().expect("root package").to_string();

    // Walk normal (non-dev, non-build) dependencies only: what ships in the binary.
    let mut seen = HashSet::new();
    let mut queue = VecDeque::from([root]);
    while let Some(id) = queue.pop_front() {
        if !seen.insert(id.clone()) {
            continue;
        }
        for dep in nodes[&id]["deps"].as_array().unwrap() {
            let normal = dep["dep_kinds"].as_array().unwrap().iter().any(|k| k["kind"].is_null());
            if normal {
                queue.push_back(dep["pkg"].as_str().unwrap().to_string());
            }
        }
    }
    let shipped: Vec<&String> = seen.iter().map(|id| &names[id]).collect();
    let offenders: Vec<&&String> = shipped.iter().filter(|n| BANNED.contains(&n.as_str())).collect();
    assert!(offenders.is_empty(), "networking crates in the dependency graph: {offenders:?}");
    assert!(shipped.len() > 10, "sanity: dependency walk found {} crates", shipped.len());
}

/// Resolve a program on the test runner's PATH (the child gets a fixture-only PATH).
fn which(name: &str) -> std::path::PathBuf {
    std::env::var_os("PATH")
        .and_then(|p| std::env::split_paths(&p).map(|d| d.join(name)).find(|c| c.is_file()))
        .unwrap_or_else(|| name.into())
}

fn scan_command(prefix: &[&str], state: &Path) -> Command {
    let root = common::fixture_root("linux");
    let mut cmd = Command::new(which(prefix[0]));
    cmd.args(&prefix[1..])
        .arg(env!("CARGO_BIN_EXE_agentlens"))
        .args(["scan", "--json", "--roots"])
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
    let out = scan_command(&["unshare", "-rn"], state.path()).output().unwrap();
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
    let dir = tempfile::tempdir().unwrap();
    let trace = dir.path().join("trace.txt");
    let trace_s = trace.to_str().unwrap().to_string();
    let prefix = ["strace", "-f", "-e", "trace=socket,connect,sendto", "-o", trace_s.as_str()];
    let out = scan_command(&prefix, dir.path()).output().unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let log = std::fs::read_to_string(&trace).unwrap();
    let inet: Vec<&str> = log.lines().filter(|l| l.contains("AF_INET") || l.contains("AF_NETLINK")).collect();
    assert!(inet.is_empty(), "network syscalls observed:\n{}", inet.join("\n"));
}
