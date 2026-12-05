use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};

use agentlens_core::env::Env;
use agentlens_core::registry::Registry;
use agentlens_core::scan::{self, ScanOptions};
use agentlens_core::state::{Enrollment, Keys};
use agentlens_core::{COLLECTOR_VERSION, report};

#[derive(Parser)]
#[command(
    name = "agentlens",
    version,
    about = "Find AI coding agents, MCP servers and risky settings on this machine"
)]
struct Cli {
    #[command(subcommand)]
    command: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Scan this machine. Works fully offline; uploads nothing unless --upload is given.
    Scan {
        /// Print the redacted snapshot as JSON.
        #[arg(long)]
        json: bool,
        /// Print exactly what an upload would contain, without uploading.
        #[arg(long)]
        dry_run: bool,
        /// Upload the redacted snapshot to your organization (requires `agentlens login`).
        #[arg(long, conflicts_with_all = ["dry_run", "json"])]
        upload: bool,
        /// Directories to search for project configs (default: your home directory).
        #[arg(long, num_args = 1.., value_name = "PATH")]
        roots: Vec<PathBuf>,
        /// Maximum directory depth for project discovery.
        #[arg(long, default_value_t = 4)]
        depth: usize,
        /// Skip project discovery; scan only user and system config files.
        #[arg(long)]
        no_projects: bool,
        /// Also run `<tool> --version` for tools found on PATH (executes those binaries).
        /// Off by default; versions are otherwise read from install folders and metadata.
        #[arg(long)]
        version_check: bool,
        /// Print only counts (tools, MCP servers, findings per rule and severity): no paths,
        /// names, hostnames or fingerprints. Safe to share. Combine with --json for JSON.
        #[arg(long, conflicts_with = "dry_run")]
        summary: bool,
        /// No output; append one line to the local log instead (used by `agentlens schedule`).
        /// With --upload, does nothing if this device is not logged in.
        #[arg(long)]
        quiet: bool,
    },
    /// Enroll this device in your organization with a token from the dashboard.
    Login {
        /// Enrollment token (Settings → Enrollment tokens in the dashboard).
        #[arg(long)]
        token: String,
        /// AgentLens API URL. http:// is accepted only for localhost (development).
        #[arg(long, default_value = client::DEFAULT_SERVER)]
        server: String,
    },
    /// Remove this device's enrollment token. Scans stay fully local afterwards.
    Logout,
    /// Run `agentlens scan --upload` automatically (as you, no admin rights needed).
    Schedule {
        #[command(subcommand)]
        action: ScheduleAction,
    },
    /// Send Claude Code usage (tokens, cost, sessions) to your organization via OpenTelemetry.
    Telemetry {
        #[command(subcommand)]
        action: TelemetryAction,
    },
    /// Classify Claude Code sessions as company code, personal code or no repo (a Claude Code hook).
    Attribution {
        #[command(subcommand)]
        action: AttributionAction,
    },
    /// Show usage numbers.
    Usage {
        /// Your own numbers, as your organization sees them.
        #[arg(long)]
        me: bool,
        /// Print JSON.
        #[arg(long)]
        json: bool,
    },
    /// Entry points Claude Code calls (installed by `agentlens attribution enable`).
    #[command(hide = true)]
    Hook {
        #[command(subcommand)]
        event: HookEvent,
    },
    /// Print the collector version.
    Version,
}

#[derive(Subcommand)]
enum TelemetryAction {
    /// Point Claude Code's telemetry at your organization (user settings; requires login).
    Enable,
    /// Show whether Claude Code telemetry goes to your organization.
    Status,
    /// Restore the Claude Code settings from before `telemetry enable`.
    Disable,
    /// Print the OTLP auth header as JSON (called by Claude Code's `otelHeadersHelper`).
    #[command(hide = true)]
    Headers,
}

#[derive(Subcommand)]
enum AttributionAction {
    /// Install the Claude Code SessionStart hook (requires login and the feature on for your org).
    Enable,
    /// Show whether the hook is installed and how many events are queued.
    Status,
    /// Remove the hook. Other hooks are left alone.
    Disable,
}

#[derive(Subcommand)]
enum HookEvent {
    /// Claude Code SessionStart hook: classify the session's folder and queue one event.
    SessionStart,
}

#[derive(Subcommand)]
enum ScheduleAction {
    /// Install a scheduled `scan --upload` (requires `agentlens login`).
    Install {
        /// How often to scan.
        #[arg(long, default_value = "daily", value_parser = ["daily", "hourly"])]
        interval: String,
    },
    /// Show whether scheduled scans are installed and when they last ran.
    Status,
    /// Remove the scheduled scan.
    Remove,
}

mod attribution;
mod claude_settings;
mod client;
mod schedule;
mod telemetry;

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("agentlens: {e:#}");
            ExitCode::from(1)
        }
    }
}

fn run(cli: Cli) -> anyhow::Result<ExitCode> {
    match cli.command {
        Cmd::Version => {
            println!("agentlens {COLLECTOR_VERSION} (snapshot schema v{})", agentlens_core::SCHEMA_VERSION);
            Ok(ExitCode::SUCCESS)
        }
        Cmd::Login { token, server } => login(&token, &server),
        Cmd::Logout => {
            let env = Env::from_system()?;
            if Enrollment::remove(&env.state_dir)? {
                println!("Logged out. This device is no longer enrolled; scans stay local.");
            } else {
                println!("This device was not logged in.");
            }
            Ok(ExitCode::SUCCESS)
        }
        Cmd::Schedule { action } => schedule_cmd(action),
        Cmd::Telemetry { action } => telemetry_cmd(action),
        Cmd::Attribution { action } => attribution_cmd(action),
        Cmd::Usage { me, json } => usage_cmd(me, json),
        Cmd::Hook { event: HookEvent::SessionStart } => {
            // Fail-open: whatever happens, exit 0 and print nothing.
            if let Ok(env) = Env::from_system() {
                attribution::run_hook(&env.state_dir);
            }
            Ok(ExitCode::SUCCESS)
        }
        Cmd::Scan { json, dry_run, upload, roots, depth, no_projects, version_check, summary, quiet } => {
            let mut env = Env::from_system()?;
            let enrollment = Enrollment::load(&env.state_dir);
            if upload && quiet && enrollment.is_none() {
                // Scheduled run on a device that isn't logged in (anymore): do nothing.
                schedule::log_line(&env.state_dir, "skipped: not logged in");
                return Ok(ExitCode::SUCCESS);
            }
            if upload && enrollment.is_none() {
                eprintln!(
                    "agentlens: not logged in. Get an enrollment token from the dashboard and run:\n  \
                     agentlens login --token <token> --server <api url>\nNothing was scanned or sent."
                );
                return Ok(ExitCode::from(2));
            }
            env.exec_versions = version_check;
            let keys = Keys::load_or_create(&env.state_dir)?;
            // The git email is personal data: only looked up and included once the device is
            // enrolled in an organization (`agentlens login`).
            let enrolled = agentlens_core::state::is_enrolled(&env.state_dir);
            if enrolled {
                env.user_hint = agentlens_core::env::git_user_email();
            }
            // Default to the home directory so results don't depend on where the command runs.
            let roots = if no_projects {
                vec![]
            } else if roots.is_empty() {
                vec![env.home.clone()]
            } else {
                roots
            };
            let opts = ScanOptions { roots, max_depth: depth, scanned_at: None, include_user_hint: enrolled };
            let reg = Registry::bundled();
            let mut out = scan::scan(&env, &keys, reg, &opts);
            out.snapshot.device.scheduled = Some(schedule::is_installed(&env.state_dir));

            if upload {
                let enrollment = enrollment.expect("checked above");
                if !quiet {
                    print!("{}", report::Summary::from_snapshot(&out.snapshot).render());
                    println!();
                }
                return Ok(match upload_snapshot(&enrollment, &out.snapshot) {
                    Ok(msg) => {
                        let extra = after_upload(&enrollment, &env.state_dir, &keys.device_id);
                        if quiet {
                            schedule::log_line(&env.state_dir, &format!("{msg}{extra}"));
                        } else {
                            println!("{msg}{extra}");
                        }
                        ExitCode::SUCCESS
                    }
                    Err((code, msg)) => {
                        if quiet {
                            schedule::log_line(&env.state_dir, &format!("failed: {msg}"));
                        }
                        eprintln!("agentlens: {msg}");
                        ExitCode::from(code)
                    }
                });
            }
            if quiet {
                schedule::log_line(
                    &env.state_dir,
                    &format!("scanned: {} findings", out.snapshot.findings.len()),
                );
                return Ok(ExitCode::SUCCESS);
            }
            if summary {
                let sum = report::Summary::from_snapshot(&out.snapshot);
                if json {
                    println!("{}", serde_json::to_string_pretty(&sum)?);
                } else {
                    print!("{}", sum.render());
                }
            } else if dry_run {
                eprintln!(
                    "Dry run: this is exactly what `agentlens scan --upload` would send. Nothing was uploaded."
                );
                if out.snapshot.device.user_hint.is_some() {
                    eprintln!("Includes your git email so your team can identify this device.");
                }
                println!("{}", serde_json::to_string_pretty(&out.snapshot)?);
            } else if json {
                println!("{}", serde_json::to_string_pretty(&out.snapshot)?);
            } else {
                anstream::print!("{}", report::render(&out, reg, &env));
            }
            Ok(ExitCode::SUCCESS)
        }
    }
}

fn login(token: &str, server: &str) -> anyhow::Result<ExitCode> {
    let env = Env::from_system()?;
    let client = match client::Client::new(server, token.trim()) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("agentlens: {e}");
            return Ok(ExitCode::from(2));
        }
    };
    match client.whoami() {
        Ok(who) => {
            Enrollment {
                token: token.trim().to_string(),
                server: client.server().to_string(),
                org_name: Some(who.org_name.clone()),
                org_id: Some(who.org_id),
            }
            .save(&env.state_dir)?;
            if let Ok(cfg) = client.org_config() {
                let _ = attribution::save_org_config(&env.state_dir, &cfg);
            }
            println!("Logged in to {} ({}).", who.org_name, client.server());
            println!("Run `agentlens scan --upload` to send this device's first scan.");
            println!("Uploads include your git email (if set) so your team can identify this device.");
            Ok(ExitCode::SUCCESS)
        }
        Err(e) => {
            eprintln!("agentlens: login failed: {e}");
            eprintln!("Nothing was stored.");
            Ok(ExitCode::from(1))
        }
    }
}

/// Upload; Ok(message) on success, Err((exit code, message)) on failure.
fn upload_snapshot(
    enrollment: &Enrollment,
    snapshot: &agentlens_core::model::Snapshot,
) -> Result<String, (u8, String)> {
    let client =
        client::Client::new(&enrollment.server, &enrollment.token).map_err(|e| (2, e.to_string()))?;
    let body = serde_json::to_value(snapshot).map_err(|e| (1, e.to_string()))?;
    match client.upload(&body) {
        Ok(r) if r.duplicate => {
            Ok(format!("Already uploaded to {} (same scan as before); nothing new was stored.", r.org_name))
        }
        Ok(r) => Ok(format!("Uploaded to {}.", r.org_name)),
        Err(e) => Err((1, format!("upload failed: {e}"))),
    }
}

fn schedule_cmd(action: ScheduleAction) -> anyhow::Result<ExitCode> {
    let env = Env::from_system()?;
    match action {
        ScheduleAction::Install { interval } => {
            let Some(enrollment) = Enrollment::load(&env.state_dir) else {
                eprintln!(
                    "agentlens: not logged in. Scheduled scans upload to your organization, so log in first:\n  \
                     agentlens login --token <token> --server <api url>\nNothing was installed."
                );
                return Ok(ExitCode::from(2));
            };
            let job = schedule::Job {
                exe: std::env::current_exe()?.canonicalize()?,
                interval: schedule::Interval::parse(&interval).expect("validated by clap"),
                state_dir_override: std::env::var_os("AGENTLENS_STATE_DIR").map(std::path::PathBuf::from),
            };
            match schedule::install(&job, &env.home, &env.state_dir) {
                Ok(m) => {
                    println!(
                        "Scheduled scans installed: {} ({}), uploading to {}.",
                        m.interval.as_str(),
                        m.method.describe(),
                        enrollment.org_name.as_deref().unwrap_or("your organization")
                    );
                    println!("  Runs:  {}", m.command);
                    for f in &m.files {
                        println!("  Wrote: {f}");
                    }
                    println!("  Log:   {}", env.state_dir.join(schedule::LOG_FILE).display());
                    println!(
                        "Check with `agentlens schedule status`; remove with `agentlens schedule remove`."
                    );
                    Ok(ExitCode::SUCCESS)
                }
                Err(e) => {
                    eprintln!("agentlens: could not install the schedule: {e}");
                    Ok(ExitCode::from(1))
                }
            }
        }
        ScheduleAction::Status => {
            let Some(m) = schedule::load_marker(&env.state_dir) else {
                println!("Scheduled scans: off. Turn them on with `agentlens schedule install`.");
                return Ok(ExitCode::SUCCESS);
            };
            let active = schedule::os_active(&m).unwrap_or(false);
            println!(
                "Scheduled scans: {} ({}, {}, installed {})",
                if active { "on" } else { "installed but NOT active in the OS scheduler" },
                m.interval.as_str(),
                m.method.describe(),
                m.installed_at
            );
            println!("  Runs:     {}", m.command);
            if let Some(next) = schedule::next_run(&m) {
                println!("  Next run: {next}");
            }
            match schedule::last_log_line(&env.state_dir) {
                Some(l) => println!("  Last run: {l}"),
                None => println!("  Last run: not yet"),
            }
            if Enrollment::load(&env.state_dir).is_none() {
                println!("  Note: this device is not logged in, so scheduled runs do nothing.");
            }
            Ok(if active { ExitCode::SUCCESS } else { ExitCode::from(1) })
        }
        ScheduleAction::Remove => match schedule::remove(&env.home, &env.state_dir) {
            Ok(Some(m)) => {
                println!(
                    "Scheduled scans removed ({}). Files removed: {}",
                    m.method.describe(),
                    m.files.join(", ")
                );
                Ok(ExitCode::SUCCESS)
            }
            Ok(None) => {
                println!("Scheduled scans were not installed.");
                Ok(ExitCode::SUCCESS)
            }
            Err(e) => {
                eprintln!("agentlens: could not remove the schedule: {e}");
                Ok(ExitCode::from(1))
            }
        },
    }
}

/// After a successful upload: refresh the cached org settings and send queued attribution
/// events. Returns a short note for the output (empty when nothing happened).
fn after_upload(enrollment: &Enrollment, state_dir: &std::path::Path, device_id: &str) -> String {
    let _ = attribution::refresh_org_config(enrollment, state_dir);
    let Ok(client) = client::Client::new(&enrollment.server, &enrollment.token) else { return String::new() };
    match attribution::flush(state_dir, &client, device_id) {
        Ok(attribution::Flush::Sent(n)) => {
            format!(" Sent {n} queued work-attribution event{}.", if n == 1 { "" } else { "s" })
        }
        Ok(attribution::Flush::Discarded(n)) => {
            format!(" Discarded {n} queued work-attribution events (turned off for your organization).")
        }
        Ok(_) => String::new(),
        Err(e) => format!(" Work-attribution events stay queued ({e})."),
    }
}

fn require_login(state_dir: &std::path::Path, what: &str) -> Option<Enrollment> {
    let e = Enrollment::load(state_dir);
    if e.is_none() {
        eprintln!(
            "agentlens: not logged in. {what} sends data to your organization, so log in first:\n  \
             agentlens login --token <token> --server <api url>\nNothing was changed."
        );
    }
    e
}

fn telemetry_cmd(action: TelemetryAction) -> anyhow::Result<ExitCode> {
    let env = Env::from_system()?;
    let path = claude_settings::user_settings_path(&env.home);
    match action {
        TelemetryAction::Headers => {
            println!("{}", telemetry::headers_json(&env.state_dir));
            Ok(ExitCode::SUCCESS)
        }
        TelemetryAction::Enable => {
            let Some(enrollment) = require_login(&env.state_dir, "Telemetry") else {
                return Ok(ExitCode::from(2));
            };
            // Load first: an invalid settings file is refused before a token is created.
            let mut settings = claude_settings::SettingsFile::load(&path)?;
            let keys = Keys::load_or_create(&env.state_dir)?;
            let token = match client::Client::new(&enrollment.server, &enrollment.token)?
                .otlp_token(&keys.device_id)
            {
                Ok(t) => t,
                Err(e) => {
                    eprintln!("agentlens: could not get a telemetry token: {e}\nNothing was changed.");
                    return Ok(ExitCode::from(1));
                }
            };
            let out = telemetry::apply(&mut settings, &env.state_dir, token)?;
            println!(
                "Claude Code telemetry {} for {} in {}.",
                if out.was_enabled { "re-enabled" } else { "enabled" },
                enrollment.org_name.as_deref().unwrap_or("your organization"),
                path.display()
            );
            if out.changed.is_empty() {
                println!("  Settings were already up to date.");
            }
            for c in &out.changed {
                println!("  set {c}");
            }
            if let Some(b) = out.backup {
                println!("  Backup of the previous file: {}", b.display());
            }
            println!(
                "  The token is kept in {} (not in the Claude Code settings).",
                env.state_dir.join(telemetry::STATE_FILE).display()
            );
            println!("\n{}", telemetry::DATA_NOTICE);
            println!(
                "\nApplies to Claude Code sessions started from now on. Undo with `agentlens telemetry disable`."
            );
            warn_managed_telemetry();
            Ok(ExitCode::SUCCESS)
        }
        TelemetryAction::Disable => {
            let mut settings = claude_settings::SettingsFile::load(&path)?;
            match telemetry::restore(&mut settings, &env.state_dir)? {
                None => {
                    println!("Telemetry was not enabled by AgentLens; nothing changed.");
                    Ok(ExitCode::SUCCESS)
                }
                Some(restored) => {
                    println!("Claude Code telemetry to your organization is off. In {}:", path.display());
                    for r in restored {
                        println!("  {r}");
                    }
                    println!("An owner can revoke this device's telemetry token in Settings → Integrations.");
                    Ok(ExitCode::SUCCESS)
                }
            }
        }
        TelemetryAction::Status => {
            let settings = claude_settings::SettingsFile::load(&path)?;
            match telemetry::TelemetryState::load(&env.state_dir) {
                Some(st) if telemetry::settings_match(&settings, &st) => {
                    println!(
                        "Claude Code telemetry: on, sending to {} (enabled {}).",
                        st.metrics_endpoint.trim_end_matches("/otlp/v1/metrics"),
                        st.enabled_at
                    );
                    println!("  Prompt, response and tool-content logging: off.");
                }
                Some(_) => println!(
                    "Claude Code telemetry: enabled by AgentLens, but {} no longer has the settings. Run `agentlens telemetry enable` again.",
                    path.display()
                ),
                None => println!(
                    "Claude Code telemetry: not sent to your organization. Turn on with `agentlens telemetry enable`."
                ),
            }
            for k in telemetry::CONTENT_SWITCHES {
                if settings.env_value(k).as_deref() == Some("1") {
                    println!(
                        "  Warning: {k}=1 in {} (the AgentLens server drops that content anyway).",
                        path.display()
                    );
                }
            }
            warn_managed_telemetry();
            Ok(ExitCode::SUCCESS)
        }
    }
}

/// Managed settings win over user settings: say so when they configure telemetry themselves.
fn warn_managed_telemetry() {
    let p = claude_settings::managed_settings_path();
    if let Ok(m) = claude_settings::SettingsFile::load(&p)
        && m.env()
            .is_some_and(|e| e.keys().any(|k| k.starts_with("OTEL_") || k == "CLAUDE_CODE_ENABLE_TELEMETRY"))
    {
        println!("  Note: {} also sets telemetry; managed settings take precedence over yours.", p.display());
    }
}

fn attribution_cmd(action: AttributionAction) -> anyhow::Result<ExitCode> {
    let env = Env::from_system()?;
    let path = claude_settings::user_settings_path(&env.home);
    match action {
        AttributionAction::Enable => {
            let Some(enrollment) = require_login(&env.state_dir, "Work attribution") else {
                return Ok(ExitCode::from(2));
            };
            let mut settings = claude_settings::SettingsFile::load(&path)?;
            let cfg = match attribution::refresh_org_config(&enrollment, &env.state_dir) {
                Ok(c) => c,
                Err(e) => {
                    eprintln!(
                        "agentlens: could not read your organization's settings: {e:#}\nNothing was changed."
                    );
                    return Ok(ExitCode::from(1));
                }
            };
            if !cfg.attribution.enabled {
                eprintln!(
                    "agentlens: work attribution is turned off for {}. An owner turns it on in Settings → Work attribution.\nNothing was changed.",
                    enrollment.org_name.as_deref().unwrap_or("your organization")
                );
                return Ok(ExitCode::from(2));
            }
            let changed = attribution::install_hook(&mut settings)?;
            let backup = if changed { settings.save()? } else { None };
            if changed {
                println!("Work attribution enabled: added a SessionStart hook to {}.", path.display());
                println!("  Runs: {}", claude_settings::self_command("hook session-start")?);
            } else {
                println!("Work attribution: the hook was already installed in {}.", path.display());
            }
            if let Some(b) = backup {
                println!("  Backup of the previous file: {}", b.display());
            }
            println!("  Company code locations: {}", cfg.attribution.patterns.join(", "));
            println!("\n{}", attribution::NOTICE);
            println!(
                "\nUndo with `agentlens attribution disable`. See your own numbers with `agentlens usage --me`."
            );
            Ok(ExitCode::SUCCESS)
        }
        AttributionAction::Disable => {
            let mut settings = claude_settings::SettingsFile::load(&path)?;
            if attribution::remove_hook(&mut settings) {
                settings.save()?;
                println!(
                    "Work attribution disabled: removed the AgentLens hook from {}. Other hooks were left alone.",
                    path.display()
                );
            } else {
                println!("The AgentLens hook was not installed; nothing changed.");
            }
            Ok(ExitCode::SUCCESS)
        }
        AttributionAction::Status => {
            let settings = claude_settings::SettingsFile::load(&path)?;
            let installed = attribution::hook_installed(&settings);
            let cfg = attribution::load_org_config(&env.state_dir).unwrap_or_default();
            println!(
                "Work attribution: hook {} in {}; organization setting {}.",
                if installed { "installed" } else { "not installed" },
                path.display(),
                if cfg.attribution.enabled { "on" } else { "off (or not fetched yet)" }
            );
            let n = attribution::queued(&env.state_dir).len();
            println!("  Queued events waiting to be sent: {n}");
            Ok(ExitCode::SUCCESS)
        }
    }
}

fn usage_cmd(me: bool, json: bool) -> anyhow::Result<ExitCode> {
    if !me {
        eprintln!("agentlens: use `agentlens usage --me` to see your own numbers.");
        return Ok(ExitCode::from(2));
    }
    let env = Env::from_system()?;
    let Some(enrollment) = require_login(&env.state_dir, "`usage --me`") else {
        return Ok(ExitCode::from(2));
    };
    let keys = Keys::load_or_create(&env.state_dir)?;
    let v = match client::Client::new(&enrollment.server, &enrollment.token)?.usage_me(&keys.device_id) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("agentlens: {e}");
            return Ok(ExitCode::from(1));
        }
    };
    if json {
        println!("{}", serde_json::to_string_pretty(&v)?);
        return Ok(ExitCode::SUCCESS);
    }
    print!("{}", render_usage_me(&v));
    Ok(ExitCode::SUCCESS)
}

fn render_usage_me(v: &serde_json::Value) -> String {
    use std::fmt::Write;
    let mut s = String::new();
    let f = |k: &str| v.get(k).and_then(serde_json::Value::as_f64).unwrap_or(0.0);
    let _ = writeln!(
        s,
        "Your Claude Code usage ({}), as {} sees it:",
        v["period"].as_str().unwrap_or("this month"),
        v["org_name"].as_str().unwrap_or("your organization")
    );
    if let Some(p) = v["person"].as_str() {
        let _ = writeln!(s, "  Person:    {p}");
    }
    let _ = writeln!(s, "  Spend:     ${:.2}", f("cost_usd"));
    let _ = writeln!(s, "  Sessions:  {}", f("sessions") as u64);
    let _ = writeln!(s, "  Tokens:    {} in / {} out", f("input_tokens") as u64, f("output_tokens") as u64);
    if let Some(a) = v.get("attribution").and_then(serde_json::Value::as_object) {
        let _ = writeln!(s, "  Work attribution (share of spend):");
        for k in ["company", "personal", "no_repo", "unattributed"] {
            let pct = a.get(k).and_then(serde_json::Value::as_f64).unwrap_or(0.0);
            let _ = writeln!(s, "    {k:<13} {pct:>5.1}%");
        }
    } else {
        let _ = writeln!(s, "  Work attribution: not enabled for your organization.");
    }
    if let Some(n) = v["note"].as_str() {
        let _ = writeln!(s, "  {n}");
    }
    s
}
