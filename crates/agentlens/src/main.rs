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
    /// Print the collector version.
    Version,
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

mod client;
mod schedule;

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
                        if quiet {
                            schedule::log_line(&env.state_dir, &msg);
                        } else {
                            println!("{msg}");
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
