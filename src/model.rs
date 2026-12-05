//! Snapshot schema v1 (see `packages/schema/snapshot.v1.schema.json`).

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::env::Os;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, PartialOrd, Ord)]
#[serde(rename_all = "lowercase")]
pub enum Scope {
    User,
    Project,
    Managed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, PartialOrd, Ord)]
#[serde(rename_all = "lowercase")]
pub enum Transport {
    Stdio,
    Http,
    Sse,
    Ws,
}

/// How an agent decides whether a tool call may run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PermissionMode {
    /// Prompts for risky actions (the tool's normal behaviour).
    Default,
    /// Auto-denies anything not pre-approved (e.g. Claude Code `dontAsk`).
    Restricted,
    /// A model/classifier approves actions instead of the user (e.g. Claude Code `auto`).
    AutoClassifier,
    /// Skips prompts without a sandbox-escape (e.g. Codex `never` inside a sandbox).
    AutoApprove,
    /// Skips prompts entirely (e.g. Claude Code `bypassPermissions`).
    Bypass,
    Unknown,
}

impl PermissionMode {
    /// Higher = more permissive. Used to pick the agent-level mode across config files.
    pub fn rank(self) -> i32 {
        match self {
            PermissionMode::Unknown => -1,
            PermissionMode::Restricted => 0,
            PermissionMode::Default => 1,
            PermissionMode::AutoClassifier => 2,
            PermissionMode::AutoApprove => 3,
            PermissionMode::Bypass => 4,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AccountType {
    Company,
    Personal,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, PartialOrd, Ord)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Critical,
    High,
    Medium,
    Low,
    /// Informational; used e.g. for signals based on unverified setting names.
    Info,
}

impl Severity {
    pub fn label(self) -> &'static str {
        match self {
            Severity::Critical => "CRITICAL",
            Severity::High => "HIGH",
            Severity::Medium => "MEDIUM",
            Severity::Low => "LOW",
            Severity::Info => "INFO",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Snapshot {
    pub schema_version: u32,
    pub collector_version: String,
    pub scanned_at: String,
    pub device: Device,
    pub agents: Vec<Agent>,
    pub mcp_servers: Vec<McpServer>,
    pub findings: Vec<Finding>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Device {
    pub device_id: String,
    pub os: Os,
    pub hostname_hash: String,
    pub user_hint: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Agent {
    pub tool: String,
    pub installed: bool,
    pub version: Option<String>,
    pub config_files: Vec<String>,
    pub permission_mode: PermissionMode,
    pub broad_permissions: Vec<String>,
    pub account_type: AccountType,
    /// A managed/system policy file for this tool exists on the machine.
    pub managed_policy_present: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct McpServer {
    pub tool: String,
    pub scope: Scope,
    pub project_path_hash: Option<String>,
    pub name: String,
    pub transport: Transport,
    pub command: Option<String>,
    pub args_redacted: Vec<String>,
    pub package: Option<String>,
    pub package_version_pinned: Option<bool>,
    pub url_redacted: Option<String>,
    pub env_var_names: Vec<String>,
    pub config_file: String,
    pub enabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Finding {
    pub rule_id: String,
    pub severity: Severity,
    pub tool: String,
    pub file: String,
    pub key_path: Option<String>,
    pub secret_type: Option<String>,
    pub fingerprint: Option<String>,
    pub project_path_hash: Option<String>,
    pub mcp_server: Option<String>,
    /// Caveat attached to the finding, e.g. "unverified setting name".
    pub note: Option<String>,
    /// Human description for the local terminal report. Never uploaded.
    #[serde(skip)]
    pub detail: String,
    /// Real path of the file, for the local terminal report. Never uploaded.
    #[serde(skip)]
    pub local_file: PathBuf,
}
