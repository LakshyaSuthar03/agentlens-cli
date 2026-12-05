use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};

use agentlens::env::Env;
use agentlens::registry::Registry;
use agentlens::scan::{self, ScanOptions};
use agentlens::state::Keys;
use agentlens::{COLLECTOR_VERSION, report};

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
        /// Upload the redacted snapshot to your organization.
        #[arg(long)]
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
    /// Store an organization enrollment token (from the dashboard).
    Login {
        #[arg(long)]
        token: String,
    },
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
            println!("agentlens {COLLECTOR_VERSION} (snapshot schema v{})", agentlens::SCHEMA_VERSION);
            Ok(ExitCode::SUCCESS)
        }
        Cmd::Login { .. } => {
            eprintln!(
                "agentlens login is not available in this build yet (planned for the next release). Nothing was stored or sent."
            );
            Ok(ExitCode::from(2))
        }
        Cmd::Schedule { .. } => {
            eprintln!("agentlens schedule is not available in this build yet. Nothing was installed.");
            Ok(ExitCode::from(2))
        }
        Cmd::Scan { json, dry_run, upload, roots, depth, no_projects, version_check, summary } => {
            if upload {
                eprintln!("Upload is not available in this build (local-only collector). Nothing was sent.");
                return Ok(ExitCode::from(2));
            }
            let mut env = Env::from_system()?;
            env.exec_versions = version_check;
            let keys = Keys::load_or_create(&env.state_dir)?;
            // The git email is personal data: only looked up and included once the device is
            // enrolled in an organization (`agentlens login`).
            let enrolled = agentlens::state::is_enrolled(&env.state_dir);
            if enrolled {
                env.user_hint = agentlens::env::git_user_email();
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
