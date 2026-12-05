//! Black-box tests of the `agentlens` binary against the Linux fixture tree.
//! Unix-only: on Windows the home directory comes from the OS (not $HOME), so the binary
//! cannot be pointed at a fixture. Library-level tests cover Windows (tests/os_fixtures.rs).
#![cfg(unix)]

#[path = "../../../tests/common/mod.rs"]
mod common;

use std::process::{Command, Output, Stdio};

fn cmd(args: &[&str], state: &std::path::Path) -> Command {
    let root = common::fixture_root("linux");
    let mut c = Command::new(env!("CARGO_BIN_EXE_agentlens"));
    c.args(args)
        .env("HOME", root.join("home"))
        .env("PATH", root.join("bin"))
        .env("AGENTLENS_STATE_DIR", state)
        .env_remove("XDG_CONFIG_HOME")
        .env_remove("CLAUDE_CONFIG_DIR")
        .env_remove("CODEX_HOME")
        .env_remove("COPILOT_HOME")
        .env("NO_COLOR", "1")
        .current_dir(root.join("home/work"))
        .stdin(Stdio::null());
    c
}

fn run(args: &[&str], state: &std::path::Path) -> Output {
    cmd(args, state).output().unwrap()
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
fn upload_requires_login_and_sends_nothing() {
    let state = tempfile::tempdir().unwrap();
    let out = run(&["scan", "--upload"], state.path());
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());
    assert!(String::from_utf8_lossy(&out.stderr).contains("not logged in"));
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
        // claude, codex and cursor are on the fixture PATH. System install dirs (e.g. /snap/code
        // for VS Code) are real paths, so the host may add installed tools; the total is fixed.
        // 15 servers, not 16: the binary reads the real /etc, not the fixture's managed-mcp.json.
        let head = text.lines().next().unwrap();
        let nums: Vec<usize> = head
            .split(|c: char| !c.is_ascii_digit())
            .filter(|p| !p.is_empty())
            .map(|p| p.parse().unwrap())
            .collect();
        assert!(
            head.contains(" AI tools installed · ") && head.contains(" more with config files · "),
            "{head}"
        );
        assert!(nums[0] >= 3, "{head}");
        // 8 tools, minus VS Code, which has no AI extension in the fixture and is an editor.
        assert_eq!(nums[0] + nums[1], 7, "{head}");
        assert_eq!(nums[2], 15, "{head}");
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
    let agents = full["agents"].as_array().unwrap();
    let ai = agents.iter().filter(|a| a["category"] == "ai_tool").count();
    assert_eq!(sum["tools_detected"], ai);
    assert_eq!(sum["editors_detected"], agents.len() - ai);
    assert_eq!(sum["editors_detected"], 1, "VS Code without an AI extension is an editor");
    let mut keys: Vec<&String> = sum.as_object().unwrap().keys().collect();
    keys.sort();
    assert_eq!(
        keys,
        [
            "collector_version",
            "editors_detected",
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

/// Regression: results must not depend on the working directory; the default root is $HOME.
#[test]
fn default_root_is_home_not_cwd() {
    let state = tempfile::tempdir().unwrap();
    let elsewhere = tempfile::tempdir().unwrap();
    let mut from_project = json(&run(&["scan", "--json"], state.path()));
    let mut from_elsewhere =
        json(&cmd(&["scan", "--json"], state.path()).current_dir(elsewhere.path()).output().unwrap());
    from_project["scanned_at"] = serde_json::Value::Null;
    from_elsewhere["scanned_at"] = serde_json::Value::Null;
    assert_eq!(from_project, from_elsewhere);
    // The acme project lives under ~/work and is found from anywhere.
    assert!(from_elsewhere["mcp_servers"].as_array().unwrap().iter().any(|m| m["name"] == "sentry"));
    // --roots still overrides.
    let only =
        json(&cmd(&["scan", "--json", "--roots"], state.path()).arg(elsewhere.path()).output().unwrap());
    assert!(!only["mcp_servers"].as_array().unwrap().iter().any(|m| m["name"] == "sentry"));
}

/// A fake `git` that records each call and prints an email, so tests can tell whether the
/// collector looked up the git email at all.
fn fake_git(dir: &std::path::Path) -> std::path::PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let marker = dir.join("git-called");
    let script = dir.join("git");
    std::fs::write(
        &script,
        format!("#!/bin/sh\necho called >> '{}'\necho dev@acme.test\n", marker.display()),
    )
    .unwrap();
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
    marker
}

fn path_with(dir: &std::path::Path) -> std::ffi::OsString {
    std::env::join_paths([common::fixture_root("linux").join("bin"), dir.to_path_buf()]).unwrap()
}

/// Regression: the git email must not appear (or even be looked up) unless enrolled.
#[test]
fn git_email_never_included_without_enrollment() {
    let state = tempfile::tempdir().unwrap();
    let gitdir = tempfile::tempdir().unwrap();
    let marker = fake_git(gitdir.path());
    for args in [
        &["scan", "--json"][..],
        &["scan", "--dry-run"],
        &["scan", "--summary"],
        &["scan", "--summary", "--json"],
        &["scan"],
    ] {
        let out = cmd(args, state.path()).env("PATH", path_with(gitdir.path())).output().unwrap();
        assert!(out.status.success());
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(!stdout.contains("dev@acme.test"), "{args:?} leaked the git email");
        assert!(!stderr.contains("git email"), "{args:?}: {stderr}");
    }
    let dry = json(
        &cmd(&["scan", "--dry-run"], state.path()).env("PATH", path_with(gitdir.path())).output().unwrap(),
    );
    assert!(dry["device"]["user_hint"].is_null());
    assert!(!marker.exists(), "git must not be executed for unenrolled devices");
}

#[test]
fn git_email_included_once_enrolled() {
    let state = tempfile::tempdir().unwrap();
    std::fs::write(
        state.path().join("enrollment.json"),
        r#"{"token": "al_enroll_test", "server": "http://127.0.0.1:9"}"#,
    )
    .unwrap();
    let gitdir = tempfile::tempdir().unwrap();
    let marker = fake_git(gitdir.path());

    let out =
        cmd(&["scan", "--dry-run"], state.path()).env("PATH", path_with(gitdir.path())).output().unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr).to_string();
    assert!(stderr.contains("Includes your git email so your team can identify this device."), "{stderr}");
    let dry = json(&out);
    assert_eq!(dry["device"]["user_hint"], "dev@acme.test");
    assert!(marker.exists());

    let j =
        json(&cmd(&["scan", "--json"], state.path()).env("PATH", path_with(gitdir.path())).output().unwrap());
    assert_eq!(j["device"]["user_hint"], "dev@acme.test");

    // The summary never carries it, enrolled or not.
    let sum = cmd(&["scan", "--summary", "--json"], state.path())
        .env("PATH", path_with(gitdir.path()))
        .output()
        .unwrap();
    assert!(!String::from_utf8_lossy(&sum.stdout).contains("dev@acme.test"));
}

// ---------------------------------------------------------------------------------------------
// login / upload / logout against a minimal fake API server (std only).

#[derive(Debug, Clone)]
struct Recorded {
    method: String,
    path: String,
    authorization: Option<String>,
    body: String,
}

/// Serve canned responses on 127.0.0.1. `respond(method, path) -> (status, json body)`.
fn fake_api(
    respond: impl Fn(&str, &str) -> (u16, String) + Send + 'static,
) -> (String, std::sync::Arc<std::sync::Mutex<Vec<Recorded>>>) {
    use std::io::{BufRead, BufReader, Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    let log = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let log2 = log.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut request_line = String::new();
            if reader.read_line(&mut request_line).is_err() {
                continue;
            }
            let mut parts = request_line.split_whitespace();
            let method = parts.next().unwrap_or_default().to_string();
            let path = parts.next().unwrap_or_default().to_string();
            let (mut len, mut auth) = (0usize, None);
            loop {
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                let line = line.trim_end();
                if line.is_empty() {
                    break;
                }
                if let Some((k, v)) = line.split_once(':') {
                    match k.to_ascii_lowercase().as_str() {
                        "content-length" => len = v.trim().parse().unwrap_or(0),
                        "authorization" => auth = Some(v.trim().to_string()),
                        _ => {}
                    }
                }
            }
            let mut body = vec![0u8; len];
            reader.read_exact(&mut body).unwrap();
            let (status, resp) = respond(&method, &path);
            log2.lock().unwrap().push(Recorded {
                method,
                path,
                authorization: auth,
                body: String::from_utf8_lossy(&body).into_owned(),
            });
            let _ = write!(
                stream,
                "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp}",
                resp.len()
            );
        }
    });
    (url, log)
}

const WHOAMI: &str = r#"{"org_id":"11111111-1111-4111-8111-111111111111","org_name":"Acme Corp"}"#;

#[test]
fn login_stores_credentials_privately() {
    let state = tempfile::tempdir().unwrap();
    let (url, log) = fake_api(|_, _| (200, WHOAMI.into()));
    let out = run(&["login", "--token", "al_enroll_abc", "--server", &url], state.path());
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    assert!(String::from_utf8_lossy(&out.stdout).contains("Logged in to Acme Corp"));
    let req = log.lock().unwrap()[0].clone();
    assert_eq!((req.method.as_str(), req.path.as_str()), ("GET", "/api/v1/ingest/whoami"));
    assert_eq!(req.authorization.as_deref(), Some("Bearer al_enroll_abc"));
    let saved: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(state.path().join("enrollment.json")).unwrap())
            .unwrap();
    assert_eq!(saved["token"], "al_enroll_abc");
    assert_eq!(saved["server"], url.as_str());
    assert_eq!(saved["org_name"], "Acme Corp");
    use std::os::unix::fs::PermissionsExt;
    let mode = std::fs::metadata(state.path().join("enrollment.json")).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);

    let out = run(&["logout"], state.path());
    assert!(out.status.success());
    assert!(!state.path().join("enrollment.json").exists());
}

#[test]
fn login_errors_are_clear_and_store_nothing() {
    let state = tempfile::tempdir().unwrap();
    // Revoked / invalid token.
    let (url, _) = fake_api(|_, _| (401, r#"{"message":"invalid or revoked token"}"#.into()));
    let out = run(&["login", "--token", "bad", "--server", &url], state.path());
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stderr).contains("invalid or has been revoked"));
    // Server unreachable (nothing listens on port 9).
    let out = run(&["login", "--token", "t", "--server", "http://127.0.0.1:9"], state.path());
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stderr).contains("could not reach"));
    // Plain http to a non-local host is refused before any connection.
    let out = run(&["login", "--token", "t", "--server", "http://api.example.com"], state.path());
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("plain http"));
    assert!(!state.path().join("enrollment.json").exists());
}

fn enroll(state: &std::path::Path, server: &str) {
    std::fs::write(
        state.join("enrollment.json"),
        format!(r#"{{"token":"al_enroll_abc","server":"{server}","org_name":"Acme Corp"}}"#),
    )
    .unwrap();
}

#[test]
fn upload_sends_the_snapshot_and_reports_the_org() {
    let state = tempfile::tempdir().unwrap();
    let (url, log) =
        fake_api(|_, _| (201, r#"{"org_name":"Acme Corp","snapshot_id":"s1","duplicate":false}"#.into()));
    enroll(state.path(), &url);
    let gitdir = tempfile::tempdir().unwrap();
    fake_git(gitdir.path());
    let out =
        cmd(&["scan", "--upload"], state.path()).env("PATH", path_with(gitdir.path())).output().unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    assert!(stdout.contains("AgentLens summary"), "summary is shown first: {stdout}");
    assert!(stdout.contains("Uploaded to Acme Corp."), "{stdout}");
    let req = log.lock().unwrap()[0].clone();
    assert_eq!((req.method.as_str(), req.path.as_str()), ("POST", "/api/v1/ingest/snapshot"));
    assert_eq!(req.authorization.as_deref(), Some("Bearer al_enroll_abc"));
    let snap: serde_json::Value = serde_json::from_str(&req.body).unwrap();
    assert!(common::schema_validator().is_valid(&snap));
    assert_eq!(snap["device"]["user_hint"], "dev@acme.test", "enrolled uploads carry the git email");
    assert!(!req.body.contains("FakeProdPassw0rd"));
}

#[test]
fn upload_errors_are_clear() {
    let cases: &[(u16, &str, &str)] = &[
        (401, r#"{"message":"revoked"}"#, "invalid or has been revoked"),
        (
            422,
            r#"{"message":"unsupported schema_version 9; this server accepts 1"}"#,
            "rejected the snapshot: unsupported schema_version 9",
        ),
        (413, "{}", "larger than the server accepts"),
        (429, "{}", "too many uploads"),
        (500, r#"{"message":"boom"}"#, "server error (500): boom"),
    ];
    for (status, body, expected) in cases {
        let state = tempfile::tempdir().unwrap();
        let (status, body) = (*status, body.to_string());
        let (url, _) = fake_api(move |_, _| (status, body.clone()));
        enroll(state.path(), &url);
        let out = run(&["scan", "--upload"], state.path());
        assert_eq!(out.status.code(), Some(1), "{status}");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.contains(expected), "{status}: {stderr}");
    }
    // Unreachable server.
    let state = tempfile::tempdir().unwrap();
    enroll(state.path(), "http://127.0.0.1:9");
    let out = run(&["scan", "--upload"], state.path());
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stderr).contains("could not reach"));
}

// ---------------------------------------------------------------------------------------------
// schedule + quiet (scheduled) runs

#[test]
fn schedule_requires_login_and_reports_off() {
    let state = tempfile::tempdir().unwrap();
    let out = run(&["schedule", "install"], state.path());
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("not logged in"));
    assert!(!state.path().join("schedule.json").exists());
    let status = run(&["schedule", "status"], state.path());
    assert!(status.status.success());
    assert!(String::from_utf8_lossy(&status.stdout).contains("Scheduled scans: off"));
    let rm = run(&["schedule", "remove"], state.path());
    assert!(String::from_utf8_lossy(&rm.stdout).contains("were not installed"));
}

#[test]
fn quiet_upload_does_nothing_when_not_logged_in() {
    let state = tempfile::tempdir().unwrap();
    let out = run(&["scan", "--upload", "--quiet"], state.path());
    assert!(out.status.success());
    assert!(out.stdout.is_empty() && out.stderr.is_empty());
    let log = std::fs::read_to_string(state.path().join("agentlens.log")).unwrap();
    assert!(log.trim_end().ends_with("skipped: not logged in"), "{log}");
}

#[test]
fn quiet_upload_logs_and_sends_the_scheduled_flag() {
    let state = tempfile::tempdir().unwrap();
    let (url, log) =
        fake_api(|_, _| (201, r#"{"org_name":"Acme Corp","snapshot_id":"s1","duplicate":false}"#.into()));
    enroll(state.path(), &url);

    let out = run(&["scan", "--upload", "--quiet"], state.path());
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    assert!(out.stdout.is_empty(), "quiet prints nothing");
    let file = std::fs::read_to_string(state.path().join("agentlens.log")).unwrap();
    assert!(file.trim_end().ends_with("Uploaded to Acme Corp."), "{file}");
    let snaps = || {
        log.lock()
            .unwrap()
            .iter()
            .filter(|r| r.path == "/api/v1/ingest/snapshot")
            .cloned()
            .collect::<Vec<_>>()
    };
    let first: serde_json::Value = serde_json::from_str(&snaps()[0].body).unwrap();
    assert_eq!(first["device"]["scheduled"], false);
    assert!(common::schema_validator().is_valid(&first));

    // With a schedule marker present, snapshots report scheduled = true.
    std::fs::write(
        state.path().join("schedule.json"),
        r#"{"method":"cron","interval":"daily","installed_at":"2026-12-05T10:00:00Z","command":"agentlens scan --upload --quiet","files":[]}"#,
    )
    .unwrap();
    assert!(run(&["scan", "--upload", "--quiet"], state.path()).status.success());
    let second: serde_json::Value = serde_json::from_str(&snaps()[1].body).unwrap();
    assert_eq!(second["device"]["scheduled"], true);
    assert!(common::schema_validator().is_valid(&second));
}

#[test]
fn quiet_upload_failure_is_logged() {
    let state = tempfile::tempdir().unwrap();
    enroll(state.path(), "http://127.0.0.1:9");
    let out = run(&["scan", "--upload", "--quiet"], state.path());
    assert_eq!(out.status.code(), Some(1));
    let file = std::fs::read_to_string(state.path().join("agentlens.log")).unwrap();
    assert!(file.contains("failed: upload failed: could not reach"), "{file}");
}

// ---------------------------------------------------------------- M5: telemetry, attribution

fn json_api(
    routes: &'static [(&'static str, u16, &'static str)],
) -> (String, std::sync::Arc<std::sync::Mutex<Vec<Recorded>>>) {
    fake_api(move |_, path| {
        let p = path.split('?').next().unwrap_or(path);
        routes
            .iter()
            .find(|(r, _, _)| *r == p)
            .map(|(_, s, b)| (*s, b.to_string()))
            .unwrap_or((404, r#"{"message":"not found"}"#.into()))
    })
}

#[test]
fn telemetry_enable_requires_login_and_changes_nothing() {
    let state = tempfile::tempdir().unwrap();
    let claude = tempfile::tempdir().unwrap();
    let out =
        cmd(&["telemetry", "enable"], state.path()).env("CLAUDE_CONFIG_DIR", claude.path()).output().unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(!claude.path().join("settings.json").exists());
}

#[test]
fn telemetry_enable_and_disable_round_trip() {
    let state = tempfile::tempdir().unwrap();
    let claude = tempfile::tempdir().unwrap();
    let settings = claude.path().join("settings.json");
    std::fs::write(&settings, r#"{"model":"opus","env":{"MY_VAR":"1"}}"#).unwrap();
    let (url, log) = json_api(&[(
        "/api/v1/ingest/otlp-token",
        201,
        r#"{"token":"al_otlp_secretvalue","metrics_endpoint":"http://127.0.0.1:9/otlp/v1/metrics","logs_endpoint":"http://127.0.0.1:9/otlp/v1/logs"}"#,
    )]);
    enroll(state.path(), &url);
    let run_c =
        |args: &[&str]| cmd(args, state.path()).env("CLAUDE_CONFIG_DIR", claude.path()).output().unwrap();

    let out = run_c(&["telemetry", "enable"]);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("set env.CLAUDE_CODE_ENABLE_TELEMETRY = 1"), "{text}");
    assert!(text.contains("prompts, Claude's responses"), "prints what is not sent: {text}");
    let body = std::fs::read_to_string(&settings).unwrap();
    assert!(!body.contains("al_otlp_secretvalue"), "token stays out of the Claude settings: {body}");
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["model"], "opus");
    assert_eq!(v["env"]["MY_VAR"], "1");
    assert_eq!(v["env"]["OTEL_EXPORTER_OTLP_LOGS_ENDPOINT"], "http://127.0.0.1:9/otlp/v1/logs");
    assert_eq!(v["env"]["OTEL_LOG_USER_PROMPTS"], "0");
    assert_eq!(v["env"]["OTEL_LOG_TOOL_DETAILS"], "0");
    assert!(v["otelHeadersHelper"].as_str().unwrap().ends_with("telemetry headers"));
    let req = log.lock().unwrap().iter().find(|r| r.path == "/api/v1/ingest/otlp-token").cloned().unwrap();
    assert!(req.body.contains("\"device_id\""));

    let headers = run_c(&["telemetry", "headers"]);
    let h: serde_json::Value = serde_json::from_slice(&headers.stdout).unwrap();
    assert_eq!(h["Authorization"], "Bearer al_otlp_secretvalue");
    assert!(String::from_utf8_lossy(&run_c(&["telemetry", "status"]).stdout).contains("telemetry: on"));

    assert!(run_c(&["telemetry", "disable"]).status.success());
    let back: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&settings).unwrap()).unwrap();
    assert_eq!(back, serde_json::json!({"model":"opus","env":{"MY_VAR":"1"}}));
    assert_eq!(String::from_utf8_lossy(&run_c(&["telemetry", "headers"]).stdout).trim(), "{}");
}

#[test]
fn attribution_enable_is_refused_while_the_org_feature_is_off() {
    let state = tempfile::tempdir().unwrap();
    let claude = tempfile::tempdir().unwrap();
    let (url, _) =
        json_api(&[("/api/v1/ingest/config", 200, r#"{"attribution":{"enabled":false,"patterns":[]}}"#)]);
    enroll(state.path(), &url);
    let out = cmd(&["attribution", "enable"], state.path())
        .env("CLAUDE_CONFIG_DIR", claude.path())
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2), "{}", String::from_utf8_lossy(&out.stderr));
    assert!(!claude.path().join("settings.json").exists());
}

#[test]
fn attribution_enable_installs_the_hook() {
    let state = tempfile::tempdir().unwrap();
    let claude = tempfile::tempdir().unwrap();
    let (url, _) = json_api(&[(
        "/api/v1/ingest/config",
        200,
        r#"{"attribution":{"enabled":true,"patterns":["github.com/acme/*"]}}"#,
    )]);
    enroll(state.path(), &url);
    let run_c =
        |args: &[&str]| cmd(args, state.path()).env("CLAUDE_CONFIG_DIR", claude.path()).output().unwrap();
    let out = run_c(&["attribution", "enable"]);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    assert!(String::from_utf8_lossy(&out.stdout).contains("Never sent"));
    let v: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(claude.path().join("settings.json")).unwrap()).unwrap();
    let h = &v["hooks"]["SessionStart"][0]["hooks"][0];
    assert_eq!(h["type"], "command");
    assert_eq!(h["async"], true);
    assert!(h["command"].as_str().unwrap().contains("hook session-start"));
    assert!(run_c(&["attribution", "disable"]).status.success());
    let v: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(claude.path().join("settings.json")).unwrap()).unwrap();
    assert!(v.get("hooks").is_none());
}

fn run_hook(state: &std::path::Path, stdin: &str) -> (Output, std::time::Duration) {
    use std::io::Write;
    let start = std::time::Instant::now();
    let mut child = cmd(&["hook", "session-start"], state)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(stdin.as_bytes()).unwrap();
    let out = child.wait_with_output().unwrap();
    (out, start.elapsed())
}

#[test]
fn hook_is_silent_never_fails_and_queues_when_the_server_is_unreachable() {
    let state = tempfile::tempdir().unwrap();
    // Nothing listens on port 1: connection refused.
    enroll(state.path(), "http://127.0.0.1:1");
    std::fs::write(
        state.path().join("org-config.json"),
        r#"{"attribution":{"enabled":true,"patterns":["github.com/acme/*"]}}"#,
    )
    .unwrap();
    let repo = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(repo.path().join(".git")).unwrap();
    std::fs::write(
        repo.path().join(".git/config"),
        "[remote \"origin\"]\n url = git@github.com:me/private-thing.git\n",
    )
    .unwrap();
    let payload = serde_json::json!({"session_id":"sess-1","cwd":repo.path(),"hook_event_name":"SessionStart","source":"startup","transcript_path":"/home/me/.claude/x.jsonl"});
    let (out, took) = run_hook(state.path(), &payload.to_string());
    assert_eq!(out.status.code(), Some(0));
    assert!(out.stdout.is_empty(), "SessionStart stdout would be injected into Claude's context");
    assert!(out.stderr.is_empty());
    assert!(took < std::time::Duration::from_secs(3), "took {took:?}");
    let q = std::fs::read_to_string(state.path().join("attribution-queue.jsonl")).unwrap();
    assert!(q.contains("\"personal\"") && q.contains("sess-1"), "{q}");
    assert!(
        !q.contains("private-thing")
            && !q.contains(repo.path().to_str().unwrap())
            && !q.contains("transcript"),
        "{q}"
    );

    for garbage in ["", "not json", "{}", "{\"session_id\": 5}"] {
        let (out, _) = run_hook(state.path(), garbage);
        assert_eq!(out.status.code(), Some(0));
        assert!(out.stdout.is_empty() && out.stderr.is_empty());
    }
    // Not logged in / no cached config: still silent success, nothing queued.
    let fresh = tempfile::tempdir().unwrap();
    let (out, _) = run_hook(fresh.path(), &payload.to_string());
    assert_eq!(out.status.code(), Some(0));
    assert!(!fresh.path().join("attribution-queue.jsonl").exists());
}

#[test]
fn queued_events_flush_on_the_next_upload() {
    let state = tempfile::tempdir().unwrap();
    let (url, log) = json_api(&[
        ("/api/v1/ingest/snapshot", 201, r#"{"org_name":"Acme Corp","snapshot_id":"s1","duplicate":false}"#),
        (
            "/api/v1/ingest/config",
            200,
            r#"{"attribution":{"enabled":true,"patterns":["github.com/acme/*"]}}"#,
        ),
        ("/api/v1/ingest/attribution", 200, r#"{"accepted":1,"disabled":false}"#),
    ]);
    enroll(state.path(), &url);
    std::fs::write(
        state.path().join("attribution-queue.jsonl"),
        "{\"session_id\":\"s-q\",\"classification\":\"no_repo\",\"timestamp\":\"2026-12-05T10:00:00Z\"}\n",
    )
    .unwrap();
    let out = run(&["scan", "--upload"], state.path());
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    assert!(String::from_utf8_lossy(&out.stdout).contains("Sent 1 queued work-attribution event."));
    let sent = log.lock().unwrap().iter().find(|r| r.path == "/api/v1/ingest/attribution").cloned().unwrap();
    assert!(sent.body.contains("s-q") && sent.body.contains("device_id"));
    assert!(!state.path().join("attribution-queue.jsonl").exists());
}
