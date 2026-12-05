//! End-to-end scans of the macOS, Linux and Windows fixture trees.

mod common;

use agentlens::env::{Env, Os};
use agentlens::model::{PermissionMode, Scope, Severity, Snapshot, Transport};
use agentlens::registry::Registry;
use agentlens::scan::{self, ScanOptions};
use agentlens::state::Keys;

fn agent<'a>(s: &'a Snapshot, tool: &str) -> &'a agentlens::model::Agent {
    s.agents.iter().find(|a| a.tool == tool).unwrap_or_else(|| panic!("agent {tool} missing"))
}

fn has_finding(s: &Snapshot, rule: &str, tool: &str, key_path: &str) -> bool {
    s.findings.iter().any(|f| f.rule_id == rule && f.tool == tool && f.key_path.as_deref() == Some(key_path))
}

fn assert_valid(s: &Snapshot) {
    let v = serde_json::to_value(s).unwrap();
    let validator = common::schema_validator();
    let errors: Vec<String> =
        validator.iter_errors(&v).map(|e| format!("{e} at {}", e.instance_path())).collect();
    assert!(errors.is_empty(), "schema errors: {errors:#?}");
}

#[test]
fn linux_fixture() {
    let out = common::scan_fixture(Os::Linux, "linux");
    let s = &out.snapshot;
    assert!(out.warnings.is_empty(), "{:?}", out.warnings);
    assert_valid(s);
    assert_eq!(s.device.os, Os::Linux);
    assert_eq!(s.device.user_hint.as_deref(), Some("dev@acme.test"));

    let tools: Vec<&str> = s.agents.iter().map(|a| a.tool.as_str()).collect();
    assert_eq!(
        tools,
        ["claude_code", "claude_desktop", "cursor", "vscode_copilot", "windsurf", "codex_cli", "gemini_cli"]
    );
    let cc = agent(s, "claude_code");
    assert!(cc.installed);
    assert_eq!(cc.permission_mode, PermissionMode::Bypass);
    assert_eq!(cc.broad_permissions, vec!["Bash(*)"]);
    assert!(cc.managed_policy_present, "managed-mcp.json / managed-settings.d present");
    assert!(!agent(s, "claude_desktop").installed);
    assert_eq!(agent(s, "claude_desktop").permission_mode, PermissionMode::Unknown);
    assert_eq!(agent(s, "codex_cli").permission_mode, PermissionMode::Bypass);
    assert_eq!(agent(s, "gemini_cli").broad_permissions, vec!["run_shell_command"]);
    let gemini = agent(s, "gemini_cli");
    assert!(gemini.installed);
    assert_eq!(gemini.version.as_deref(), Some("0.9.0"), "from the npm package.json, without executing");
    assert!(s.agents.iter().all(|a| a.account_type == agentlens::model::AccountType::Unknown));

    // 16 servers: node_modules and too-deep projects are skipped.
    assert_eq!(s.mcp_servers.len(), 16, "{:#?}", s.mcp_servers.iter().map(|m| &m.name).collect::<Vec<_>>());
    assert!(!s.mcp_servers.iter().any(|m| m.name == "SHOULD-BE-SKIPPED" || m.name == "TOO-DEEP"));

    // Claude Code local-scope server from ~/.claude.json: project scope with hashed path.
    let pg = s.mcp_servers.iter().find(|m| m.name == "pg").unwrap();
    assert_eq!(pg.scope, Scope::Project);
    assert_eq!(
        pg.project_path_hash.as_deref(),
        Some(Keys::for_tests().path_hash("/home/dev/work/acme").as_str())
    );
    assert_eq!(pg.args_redacted[2], "postgresql://***@db.internal:5432/app");

    // Managed MCP config.
    let managed = s.mcp_servers.iter().find(|m| m.name == "company-docs").unwrap();
    assert_eq!(managed.scope, Scope::Managed);
    assert_eq!(managed.config_file, "/etc/claude-code/managed-mcp.json");

    // Shared .mcp.json: only Claude Code is installed, so only it gets the entry.
    let sentry: Vec<_> = s.mcp_servers.iter().filter(|m| m.name == "sentry").collect();
    assert_eq!(sentry.len(), 1);
    assert_eq!(sentry[0].tool, "claude_code");
    assert_eq!(sentry[0].config_file, "{project}/.mcp.json");

    // Transports and env redaction.
    let cursor_pg = s.mcp_servers.iter().find(|m| m.tool == "cursor" && m.name == "postgres").unwrap();
    assert_eq!(cursor_pg.env_var_names, vec!["DATABASE_URL"]);
    assert_eq!(cursor_pg.package_version_pinned, Some(false));
    let fs = s.mcp_servers.iter().find(|m| m.tool == "cursor" && m.name == "filesystem").unwrap();
    assert_eq!(fs.package_version_pinned, Some(true));
    assert_eq!(s.mcp_servers.iter().find(|m| m.name == "linear").unwrap().transport, Transport::Sse);
    assert_eq!(s.mcp_servers.iter().find(|m| m.name == "proj-http").unwrap().transport, Transport::Http);
    assert_eq!(s.mcp_servers.iter().find(|m| m.name == "stripe").unwrap().transport, Transport::Http);
    assert_eq!(
        s.mcp_servers.iter().find(|m| m.name == "remote").unwrap().url_redacted.as_deref(),
        Some("https://mcp.unknown-vendor.test/mcp?api_key=***")
    );

    // Findings.
    for (rule, tool, kp) in [
        ("SECRET_IN_AGENT_CONFIG", "cursor", "mcpServers.postgres.env.DATABASE_URL"),
        ("SECRET_IN_AGENT_CONFIG", "claude_code", "env.ANTHROPIC_API_KEY"),
        ("SECRET_IN_AGENT_CONFIG", "claude_code", "mcpServers.github.headers.Authorization"),
        ("SECRET_IN_AGENT_CONFIG", "codex_cli", "mcp_servers.fetch.env.FETCH_API_TOKEN"),
        ("AUTO_APPROVE_MODE", "claude_code", "permissions.defaultMode"),
        ("AUTO_APPROVE_MODE", "codex_cli", "sandbox_mode"),
        ("AUTO_APPROVE_MODE", "gemini_cli", "mcpServers.localtool.trust"),
        ("BROAD_SHELL_PERMISSION", "claude_code", "permissions.allow[0]"),
        ("BROAD_SHELL_PERMISSION", "gemini_cli", "tools.allowed[0]"),
        ("PROJECT_MCP_AUTO_ENABLED", "claude_code", "enableAllProjectMcpServers"),
        ("UNPINNED_MCP_PACKAGE", "claude_desktop", "mcpServers.filesystem.args"),
        ("REMOTE_MCP_UNKNOWN_HOST", "codex_cli", "mcp_servers.remote.url"),
        ("MCP_FROM_LOCAL_PATH", "gemini_cli", "mcpServers.localtool.command"),
        ("MCP_FROM_LOCAL_PATH", "claude_code", "mcpServers.local-script.command"),
    ] {
        assert!(has_finding(s, rule, tool, kp), "missing {rule} {tool} {kp}");
    }
    // Known publishers and placeholders do not fire.
    assert!(!s.findings.iter().any(|f| f.mcp_server.as_deref() == Some("sentry")));
    assert!(!s.findings.iter().any(|f| f.mcp_server.as_deref() == Some("stripe")));
    assert!(!s.findings.iter().any(|f| f.tool == "vscode_copilot" && f.rule_id == "SECRET_IN_AGENT_CONFIG"));
    // Pinned packages do not fire.
    assert!(
        !s.findings
            .iter()
            .any(|f| f.rule_id == "UNPINNED_MCP_PACKAGE" && f.mcp_server.as_deref() == Some("playwright"))
    );
    // Findings are sorted most severe first.
    assert!(s.findings.windows(2).all(|w| w[0].severity <= w[1].severity));
    assert_eq!(s.findings[0].severity, Severity::Critical);
}

#[test]
fn macos_fixture() {
    let out = common::scan_fixture(Os::Macos, "macos");
    let s = &out.snapshot;
    assert_valid(s);
    let cc = agent(s, "claude_code");
    assert!(cc.installed, "detected via the VS Code extension folder");
    assert_eq!(cc.version.as_deref(), Some("2.1.10"), "newest extension version wins");
    assert_eq!(cc.permission_mode, PermissionMode::AutoClassifier);
    assert!(cc.managed_policy_present);
    assert!(
        cc.config_files
            .contains(&"/Library/Application Support/ClaudeCode/managed-settings.json".to_string())
    );
    assert!(agent(s, "claude_desktop").installed, "Claude.app");
    assert!(agent(s, "cursor").installed, "Cursor.app");
    assert_eq!(agent(s, "cursor").version.as_deref(), Some("1.7.2"), "from Info.plist");
    let codex = agent(s, "codex_cli");
    assert!(codex.installed, "Homebrew codex on PATH");
    assert_eq!(codex.version.as_deref(), Some("0.50.0"), "from the Cellar version folder");
    let copilot = agent(s, "vscode_copilot");
    assert!(copilot.installed, "github.copilot-chat extension folder");
    assert_eq!(copilot.version.as_deref(), Some("0.31.2"));
    // chat.tools.autoApprove is an unverified setting name: info severity, and it is not used
    // for the agent-level permission mode, which is therefore unknown.
    assert_eq!(copilot.permission_mode, PermissionMode::Unknown);
    let f =
        s.findings.iter().find(|f| f.rule_id == "AUTO_APPROVE_MODE" && f.tool == "vscode_copilot").unwrap();
    assert_eq!(f.severity, Severity::Info);
    assert_eq!(f.note.as_deref(), Some("unverified setting name"));

    // `auto` (classifier) is reported at medium severity.
    let f = s.findings.iter().find(|f| f.rule_id == "AUTO_APPROVE_MODE" && f.tool == "claude_code").unwrap();
    assert_eq!(f.severity, Severity::Medium);
    assert!(has_finding(
        s,
        "SECRET_IN_AGENT_CONFIG",
        "claude_desktop",
        "mcpServers.slack.env.SLACK_BOT_TOKEN"
    ));
    let remote = s.mcp_servers.iter().find(|m| m.name == "remote-tools").unwrap();
    assert_eq!(remote.url_redacted.as_deref(), Some("https://***@tools.unknown.test/sse?token=***"));
    assert_eq!(remote.transport, Transport::Sse);
    let time = s.mcp_servers.iter().find(|m| m.name == "time").unwrap();
    assert_eq!(time.config_file, "~/Library/Application Support/Code/User/settings.json");
    assert_eq!(time.package_version_pinned, Some(true));
}

#[test]
fn windows_fixture() {
    let out = common::scan_fixture(Os::Windows, "windows");
    let s = &out.snapshot;
    assert_valid(s);
    assert_eq!(s.device.os, Os::Windows);
    let cc = agent(s, "claude_code");
    assert!(cc.installed, "claude.exe on PATH");
    assert!(cc.managed_policy_present);
    assert_eq!(cc.config_files, vec![r"%ProgramFiles%\ClaudeCode\managed-settings.json"]);
    assert!(has_finding(s, "BROAD_SHELL_PERMISSION", "claude_code", "permissions.allow[0]"));
    assert!(agent(s, "gemini_cli").installed, "gemini.cmd on PATH");
    assert!(agent(s, "gemini_cli").managed_policy_present);
    assert!(agent(s, "cursor").installed, "Cursor.exe app path");
    assert_eq!(agent(s, "codex_cli").permission_mode, PermissionMode::Default);

    let git = s.mcp_servers.iter().find(|m| m.name == "git").unwrap();
    assert_eq!(git.config_file, r"%APPDATA%\Claude\claude_desktop_config.json");
    let ctx = s.mcp_servers.iter().find(|m| m.name == "ctx").unwrap();
    assert_eq!(ctx.package.as_deref(), Some("@upstash/context7-mcp"));
    assert!(has_finding(s, "UNPINNED_MCP_PACKAGE", "codex_cli", "mcp_servers.ctx.args"));
    let corp = s.mcp_servers.iter().find(|m| m.name == "corp").unwrap();
    assert_eq!(corp.scope, Scope::Managed);
    assert!(!s.findings.iter().any(|f| f.rule_id == "REMOTE_MCP_UNKNOWN_HOST"), "atlassian is a known host");
}

/// Privacy rules §4: no secret values, no file contents, no raw paths in the snapshot.
#[test]
fn snapshots_never_contain_secrets_or_private_data() {
    for (os, name) in [(Os::Linux, "linux"), (Os::Macos, "macos"), (Os::Windows, "windows")] {
        let out = common::scan_fixture(os, name);
        let json = serde_json::to_string(&out.snapshot).unwrap();
        for needle in [
            "sk-ant-api03",
            "FakeProdPassw0rd",
            "FakeLocalPw9",
            "ghp_",
            "xoxb-",
            "FAKEq8Z2vL0xR7mN4pK9sT1wY6bC3dF5g",
            "FAKEpass",
            "FAKEtoken0123456789abcdef",
            "FAKE123",
            "private-person@gmail.test",
            "Should Not Leak",
            "oauthAccount",
            "numStartups",
            "history",
            "/home/dev/work/acme",
            "fixtures",
        ] {
            assert!(!json.contains(needle), "{name}: snapshot contains {needle:?}");
        }
    }
}

#[test]
fn managed_disable_bypass_downgrades_user_bypass() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    std::fs::create_dir_all(root.join("home/.claude")).unwrap();
    std::fs::create_dir_all(root.join("sysroot/etc/claude-code")).unwrap();
    std::fs::write(
        root.join("home/.claude/settings.json"),
        r#"{"permissions":{"defaultMode":"bypassPermissions"}}"#,
    )
    .unwrap();
    std::fs::write(
        root.join("sysroot/etc/claude-code/managed-settings.json"),
        r#"{"permissions":{"disableBypassPermissionsMode":"disable"}}"#,
    )
    .unwrap();
    let env = Env::fixture(Os::Linux, root);
    let out = scan::scan(&env, &Keys::for_tests(), Registry::bundled(), &ScanOptions::default());
    let cc = out.snapshot.agents.iter().find(|a| a.tool == "claude_code").unwrap();
    assert_eq!(cc.permission_mode, PermissionMode::Default);
    assert!(!out.snapshot.findings.iter().any(|f| f.rule_id == "AUTO_APPROVE_MODE"));
}

#[test]
fn project_file_already_read_as_user_file_is_not_duplicated() {
    // Scanning from $HOME: ~/.cursor/mcp.json is both the user file and `{project}/.cursor/mcp.json`.
    let root = common::fixture_root("linux");
    let env = Env::fixture(Os::Linux, &root);
    let opts = ScanOptions { roots: vec![root.join("home")], max_depth: 1, scanned_at: None };
    let out = scan::scan(&env, &Keys::for_tests(), Registry::bundled(), &opts);
    let n = out.snapshot.mcp_servers.iter().filter(|m| m.tool == "cursor" && m.name == "postgres").count();
    assert_eq!(n, 1);
}

#[test]
fn unparsable_files_become_local_warnings() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(dir.path().join("home/.cursor")).unwrap();
    std::fs::write(dir.path().join("home/.cursor/mcp.json"), "{ not json").unwrap();
    let env = Env::fixture(Os::Linux, dir.path());
    let out = scan::scan(&env, &Keys::for_tests(), Registry::bundled(), &ScanOptions::default());
    assert_eq!(out.warnings.len(), 1);
    let cursor = out.snapshot.agents.iter().find(|a| a.tool == "cursor").unwrap();
    assert_eq!(cursor.config_files, vec!["~/.cursor/mcp.json"]);
    assert!(!serde_json::to_string(&out.snapshot).unwrap().contains("not json"));
}

#[test]
fn vscode_binary_alone_does_not_mean_copilot() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(dir.path().join("bin")).unwrap();
    std::fs::write(dir.path().join("bin/code"), "").unwrap();
    std::fs::create_dir_all(dir.path().join("vscode/bin/copilot-shim")).unwrap();
    std::fs::write(dir.path().join("vscode/bin/copilot-shim/copilot"), "").unwrap();
    std::fs::write(dir.path().join("path.txt"), "vscode/bin/copilot-shim\n").unwrap();
    let env = Env::fixture(Os::Linux, dir.path());
    let out = scan::scan(&env, &Keys::for_tests(), Registry::bundled(), &ScanOptions::default());
    assert!(out.snapshot.agents.iter().all(|a| a.tool != "vscode_copilot"));
}

#[cfg(unix)]
#[test]
fn native_installer_version_from_symlink_target() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    std::fs::create_dir_all(root.join("home/.local/share/claude/versions")).unwrap();
    std::fs::create_dir_all(root.join("bin")).unwrap();
    std::fs::write(root.join("home/.local/share/claude/versions/2.1.340"), "").unwrap();
    std::os::unix::fs::symlink(
        root.join("home/.local/share/claude/versions/2.1.340"),
        root.join("bin/claude"),
    )
    .unwrap();
    let env = Env::fixture(Os::Linux, root);
    let out = scan::scan(&env, &Keys::for_tests(), Registry::bundled(), &ScanOptions::default());
    let cc = out.snapshot.agents.iter().find(|a| a.tool == "claude_code").unwrap();
    assert_eq!(cc.version.as_deref(), Some("2.1.340"));
}

#[test]
fn shared_project_file_is_grouped_for_humans_but_not_in_json() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    std::fs::create_dir_all(root.join("bin")).unwrap();
    std::fs::write(root.join("bin/claude"), "").unwrap();
    std::fs::create_dir_all(root.join("home/.vscode/extensions/github.copilot-chat-0.31.2")).unwrap();
    std::fs::create_dir_all(root.join("home/work/app")).unwrap();
    std::fs::write(
        root.join("home/work/app/.mcp.json"),
        r#"{"mcpServers":{"fs":{"command":"npx","args":["-y","@modelcontextprotocol/server-filesystem"]}}}"#,
    )
    .unwrap();
    let env = Env::fixture(Os::Linux, root);
    let opts = ScanOptions { roots: vec![root.join("home/work")], ..Default::default() };
    let out = scan::scan(&env, &Keys::for_tests(), Registry::bundled(), &opts);

    let json_hits: Vec<_> = out
        .snapshot
        .findings
        .iter()
        .filter(|f| f.rule_id == "UNPINNED_MCP_PACKAGE")
        .map(|f| f.tool.as_str())
        .collect();
    assert_eq!(json_hits, vec!["claude_code", "vscode_copilot"]);

    let text = agentlens::report::render(&out, Registry::bundled(), &env);
    let lines: Vec<&str> = text.lines().filter(|l| l.contains("Unpinned MCP package")).collect();
    assert_eq!(lines.len(), 1, "{text}");
    assert!(lines[0].contains("claude_code, vscode_copilot"), "{}", lines[0]);
    assert!(text.contains(" · 1 finding"), "{text}");

    let summary = agentlens::report::Summary::from_snapshot(&out.snapshot);
    assert_eq!(summary.findings_total, 1);
    assert_eq!(summary.mcp_servers, 1);
    assert_eq!(summary.findings_by_rule["UNPINNED_MCP_PACKAGE"], 1);
}
