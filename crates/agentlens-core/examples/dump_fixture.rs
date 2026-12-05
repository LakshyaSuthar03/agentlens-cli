//! Prints the Linux fixture machine's snapshot as JSON (handy as a test fixture for consumers
//! of the snapshot format): cargo run -p agentlens-core --example dump_fixture > snapshot.json
use agentlens_core::env::{Env, Os};
use agentlens_core::registry::Registry;
use agentlens_core::scan::{ScanOptions, scan};
use agentlens_core::state::Keys;

fn main() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/os/linux");
    let env = Env::fixture(Os::Linux, &root);
    let opts = ScanOptions {
        roots: vec![root.join("home/work")],
        scanned_at: Some("2026-12-05T10:00:00Z".into()),
        include_user_hint: true,
        ..Default::default()
    };
    let out = scan(&env, &Keys::for_tests(), Registry::bundled(), &opts);
    println!("{}", serde_json::to_string_pretty(&out.snapshot).unwrap());
}
