//! The bundled tool registry (`registry.toml`).

use std::sync::OnceLock;

use serde::Deserialize;

use crate::env::Os;
use crate::model::{Scope, ToolCategory};

const REGISTRY_TOML: &str = include_str!("../registry.toml");

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ParserKind {
    ClaudeSettings,
    ClaudeJson,
    McpJson,
    VscodeSettings,
    CodexToml,
    GeminiSettings,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Registry {
    pub known_mcp_hosts: Vec<String>,
    #[serde(default)]
    pub hosting_providers: Vec<HostingProvider>,
    pub tool: Vec<ToolDef>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct HostingProvider {
    pub suffix: String,
    pub name: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ToolDef {
    pub id: String,
    pub name: String,
    /// `editor` tools only count as AI tools when an AI extension is detected.
    #[serde(default)]
    pub category: ToolCategory,
    /// Whether the collector understands this tool's permission/approval settings. Tools
    /// without one report `permission_mode: "not_applicable"` (shown as "-").
    #[serde(default)]
    pub permission_model: bool,
    /// Editor extension folders to look in for `ai_extensions`.
    #[serde(default)]
    pub extension_dirs: Vec<String>,
    /// Marketplace ids of AI extensions (folder names are `<id>-<version>[-<platform>]`).
    #[serde(default)]
    pub ai_extensions: Vec<String>,
    #[serde(default)]
    pub binaries: Vec<String>,
    #[serde(default)]
    pub app_paths: Vec<OsPath>,
    #[serde(default)]
    pub docs: Vec<String>,
    /// Binaries whose resolved path contains one of these substrings are ignored (e.g. shims
    /// that an editor installs whether or not the tool is used).
    #[serde(default)]
    pub binary_ignore: Vec<String>,
    /// npm package names of the tool, used to read its version from `package.json`.
    #[serde(default)]
    pub packages: Vec<String>,
    #[serde(default)]
    pub config: Vec<ConfigLoc>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct OsPath {
    pub path: String,
    #[serde(default = "all_os")]
    pub os: Vec<Os>,
    /// Take the installed version from the matched file/dir name (e.g. extension folders
    /// named `publisher.name-1.2.3-platform`).
    #[serde(default)]
    pub version_from_name: bool,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ConfigLoc {
    pub path: String,
    pub parser: ParserKind,
    pub scope: Scope,
    #[serde(default = "all_os")]
    pub os: Vec<Os>,
    #[serde(default = "yes")]
    pub verified: bool,
    #[serde(default)]
    pub verified_at: Option<String>,
}

fn all_os() -> Vec<Os> {
    vec![Os::Macos, Os::Linux, Os::Windows]
}

fn yes() -> bool {
    true
}

impl Registry {
    pub fn parse(text: &str) -> Result<Registry, toml::de::Error> {
        toml::from_str(text)
    }

    /// The registry compiled into this binary.
    pub fn bundled() -> &'static Registry {
        static REG: OnceLock<Registry> = OnceLock::new();
        REG.get_or_init(|| Registry::parse(REGISTRY_TOML).expect("bundled registry.toml is valid"))
    }

    pub fn tool(&self, id: &str) -> Option<&ToolDef> {
        self.tool.iter().find(|t| t.id == id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bundled_registry_parses_and_has_all_tools() {
        let r = Registry::bundled();
        for id in [
            "claude_code",
            "claude_desktop",
            "cursor",
            "vscode",
            "github_copilot",
            "windsurf",
            "codex_cli",
            "gemini_cli",
        ] {
            assert!(r.tool(id).is_some(), "missing tool {id}");
        }
    }

    #[test]
    fn verified_entries_carry_a_date_and_unverified_do_not_claim_one() {
        for t in &Registry::bundled().tool {
            for c in &t.config {
                if c.verified {
                    assert!(c.verified_at.is_some(), "{}: {} lacks verified_at", t.id, c.path);
                } else {
                    assert!(c.verified_at.is_none(), "{}: {}", t.id, c.path);
                }
            }
        }
    }

    #[test]
    fn permission_models_and_categories() {
        let r = Registry::bundled();
        let with_model: Vec<&str> =
            r.tool.iter().filter(|t| t.permission_model).map(|t| t.id.as_str()).collect();
        assert_eq!(with_model, ["claude_code", "codex_cli", "gemini_cli"]);
        let editors: Vec<&str> =
            r.tool.iter().filter(|t| t.category == ToolCategory::Editor).map(|t| t.id.as_str()).collect();
        assert_eq!(editors, ["vscode"]);
        assert!(r.tool("vscode").unwrap().ai_extensions.iter().any(|e| e == "github.copilot-chat"));
    }

    #[test]
    fn hosting_providers_match_the_shared_json() {
        // The API reads packages/schema/hosting-providers.json; both lists must stay identical.
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../../packages/schema/hosting-providers.json");
        let shared: Vec<serde_json::Value> =
            serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
        let ours: Vec<serde_json::Value> = Registry::bundled()
            .hosting_providers
            .iter()
            .map(|p| serde_json::json!({"suffix": p.suffix, "name": p.name}))
            .collect();
        assert_eq!(ours, shared, "update packages/schema/hosting-providers.json to match registry.toml");
    }

    #[test]
    fn project_paths_are_relative() {
        for t in &Registry::bundled().tool {
            for c in t.config.iter().filter(|c| c.scope == Scope::Project) {
                assert!(!c.path.contains('{') && !c.path.starts_with('/'), "{}", c.path);
            }
        }
    }
}
