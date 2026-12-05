//! Primary no-network guarantee: no networking crate is in `agentlens-core`'s dependency graph.
//! Scanning, rules, redaction and snapshot code live in this crate; the `agentlens` binary adds
//! upload on top, so only it may depend on an HTTP client. Mirrored by `crates/agentlens-core/
//! deny.toml` (`cargo deny` in CI).

use std::collections::{HashMap, HashSet, VecDeque};
use std::path::Path;
use std::process::Command;

/// Crates that implement network clients, servers, sockets or TLS.
const BANNED: &[&str] = &[
    "reqwest",
    "hyper",
    "hyper-util",
    "h2",
    "h3",
    "ureq",
    "ureq-proto",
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
    "webpki-roots",
    "ring",
    "aws-lc-rs",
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

fn shipped_dependencies(package: &str) -> Vec<String> {
    let manifest = Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml");
    let out = Command::new(env!("CARGO"))
        .args(["metadata", "--format-version", "1", "--locked", "--manifest-path"])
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
    let root = names.iter().find(|(_, n)| n.as_str() == package).map(|(id, _)| id.clone()).expect("package");

    // Walk normal (non-dev, non-build) dependencies only: what ships in the library.
    let mut seen = HashSet::new();
    let mut queue = VecDeque::from([root]);
    while let Some(id) = queue.pop_front() {
        if !seen.insert(id.clone()) {
            continue;
        }
        for dep in nodes[&id]["deps"].as_array().unwrap() {
            if dep["dep_kinds"].as_array().unwrap().iter().any(|k| k["kind"].is_null()) {
                queue.push_back(dep["pkg"].as_str().unwrap().to_string());
            }
        }
    }
    seen.iter().map(|id| names[id].clone()).collect()
}

#[test]
fn core_has_no_network_crates() {
    let shipped = shipped_dependencies("agentlens-core");
    let offenders: Vec<&String> = shipped.iter().filter(|n| BANNED.contains(&n.as_str())).collect();
    assert!(offenders.is_empty(), "networking crates in agentlens-core: {offenders:?}");
    assert!(shipped.len() > 10, "sanity: dependency walk found {} crates", shipped.len());
}

#[test]
fn the_check_detects_network_crates_in_the_binary() {
    // Sanity check of the walk itself: the binary does depend on an HTTP client.
    let shipped = shipped_dependencies("agentlens");
    assert!(shipped.iter().any(|n| n == "ureq"), "expected ureq in the binary's graph");
}
