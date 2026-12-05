//! AgentLens collector: scans a machine for AI coding agent configs and MCP servers and
//! produces a redacted snapshot. Nothing in this crate performs network I/O.

pub mod env;
pub mod git_remote;
pub mod mcp;
pub mod model;
pub mod parsers;
pub mod redact;
pub mod registry;
pub mod report;
pub mod rules;
pub mod scan;
pub mod secrets;
pub mod state;
pub mod template;

pub const COLLECTOR_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const SCHEMA_VERSION: u32 = 1;
