#![allow(dead_code)]
use std::path::{Path, PathBuf};

use agentlens_core::env::{Env, Os};
use agentlens_core::registry::Registry;
use agentlens_core::scan::{self, ScanOptions, ScanOutput};
use agentlens_core::state::Keys;

pub fn fixture_root(os: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/os").join(os)
}

pub fn scan_fixture(os: Os, name: &str) -> ScanOutput {
    let root = fixture_root(name);
    let env = Env::fixture(os, &root);
    let opts = ScanOptions {
        roots: vec![root.join("home/work")],
        max_depth: 4,
        scanned_at: Some("2026-12-05T10:00:00Z".into()),
        include_user_hint: false,
    };
    scan::scan(&env, &Keys::for_tests(), Registry::bundled(), &opts)
}

pub fn schema_validator() -> jsonschema::Validator {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../packages/schema/snapshot.v1.schema.json");
    let schema: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    jsonschema::validator_for(&schema).expect("schema compiles")
}
