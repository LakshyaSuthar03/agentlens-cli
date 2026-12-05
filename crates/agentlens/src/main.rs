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
    /// Install or remove a daily background scan.
    Schedule {
        #[command(subcommand)]
        action: ScheduleAction,
    },
    /// Print the collector version.
    Version,
}

#[derive(Subcommand)]
enum ScheduleAction {
    Install,
    Remove,
}

mod client;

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
        Cmd::Schedule { .. } => {
            eprintln!("agentlens schedule is not available in this build yet. Nothing was installed.");
            Ok(ExitCode::from(2))
        }
        Cmd::Scan { json, dry_run, upload, roots, depth, no_projects, version_check, summary } => {
            let mut env = Env::from_system()?;
            let enrollment = Enrollment::load(&env.state_dir);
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
            let out = scan::scan(&env, &keys, reg, &opts);

            if upload {
                let enrollment = enrollment.expect("checked above");
                print!("{}", report::Summary::from_snapshot(&out.snapshot).render());
                println!();
                return upload_snapshot(&enrollment, &out.snapshot);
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

fn upload_snapshot(
    enrollment: &Enrollment,
    snapshot: &agentlens_core::model::Snapshot,
) -> anyhow::Result<ExitCode> {
    let client = match client::Client::new(&enrollment.server, &enrollment.token) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("agentlens: {e}");
            return Ok(ExitCode::from(2));
        }
    };
    let body = serde_json::to_value(snapshot)?;
    match client.upload(&body) {
        Ok(r) if r.duplicate => {
            println!("Already uploaded to {} (same scan as before); nothing new was stored.", r.org_name);
            Ok(ExitCode::SUCCESS)
        }
        Ok(r) => {
            println!("Uploaded to {}.", r.org_name);
            Ok(ExitCode::SUCCESS)
        }
        Err(e) => {
            eprintln!("agentlens: upload failed: {e}");
            Ok(ExitCode::from(1))
        }
    }
}
