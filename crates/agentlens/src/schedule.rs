//! `agentlens schedule install|status|remove`: run `agentlens scan --upload --quiet` periodically
//! as the current user (no root/admin):
//! - Linux: systemd --user service + timer, falling back to a crontab entry
//! - macOS: launchd LaunchAgent in ~/Library/LaunchAgents
//! - Windows: Task Scheduler task for the current user
//!
//! The generators below are pure functions (unit-tested); `install`/`remove` write the files and
//! call the OS tools. A marker file (`schedule.json` in the state dir) records what was installed;
//! scans report `device.scheduled = true` while it exists.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use serde::{Deserialize, Serialize};

pub const MARKER_FILE: &str = "schedule.json";
pub const LOG_FILE: &str = "agentlens.log";
const LOG_MAX_BYTES: u64 = 256 * 1024;

pub const SYSTEMD_SERVICE: &str = "agentlens-scan.service";
pub const SYSTEMD_TIMER: &str = "agentlens-scan.timer";
pub const LAUNCHD_LABEL: &str = "agentlens.scan";
pub const WINDOWS_TASK: &str = "AgentLens Scan";
const CRON_BEGIN: &str = "# BEGIN agentlens scheduled scan (managed by `agentlens schedule`)";
const CRON_END: &str = "# END agentlens scheduled scan";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Interval {
    Daily,
    Hourly,
}

impl Interval {
    pub fn parse(s: &str) -> Option<Interval> {
        match s {
            "daily" => Some(Interval::Daily),
            "hourly" => Some(Interval::Hourly),
            _ => None,
        }
    }
    pub fn as_str(self) -> &'static str {
        match self {
            Interval::Daily => "daily",
            Interval::Hourly => "hourly",
        }
    }
    fn seconds(self) -> u64 {
        match self {
            Interval::Daily => 86_400,
            Interval::Hourly => 3_600,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Method {
    Systemd,
    Cron,
    Launchd,
    TaskScheduler,
}

impl Method {
    pub fn describe(self) -> &'static str {
        match self {
            Method::Systemd => "systemd user timer",
            Method::Cron => "crontab entry",
            Method::Launchd => "launchd LaunchAgent",
            Method::TaskScheduler => "Windows Task Scheduler task",
        }
    }
}

/// What `install` set up. Written to `<state_dir>/schedule.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Marker {
    pub method: Method,
    pub interval: Interval,
    pub installed_at: String,
    pub command: String,
    pub files: Vec<String>,
}

/// The job: what the scheduler runs.
#[derive(Debug, Clone)]
pub struct Job {
    pub exe: PathBuf,
    pub interval: Interval,
    /// Set when AGENTLENS_STATE_DIR was set at install time, so scheduled runs use the same state.
    pub state_dir_override: Option<PathBuf>,
}

impl Job {
    pub fn args() -> [&'static str; 3] {
        ["scan", "--upload", "--quiet"]
    }
    pub fn command_line(&self) -> String {
        format!("{} {}", self.exe.display(), Self::args().join(" "))
    }
}

// ---------------------------------------------------------------- generators (pure, tested)

fn systemd_quote(s: &str) -> String {
    // systemd: quote with double quotes; escape backslash, quote, and % specifiers.
    format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\"").replace('%', "%%"))
}

pub fn systemd_service(job: &Job) -> String {
    let mut s = String::from(
        "# Managed by `agentlens schedule`. Remove with: agentlens schedule remove\n[Unit]\nDescription=AgentLens scheduled scan (scan --upload)\n\n[Service]\nType=oneshot\n",
    );
    s.push_str(&format!(
        "ExecStart={} {}\n",
        systemd_quote(&job.exe.to_string_lossy()),
        Job::args().join(" ")
    ));
    if let Some(dir) = &job.state_dir_override {
        s.push_str(&format!(
            "Environment={}\n",
            systemd_quote(&format!("AGENTLENS_STATE_DIR={}", dir.display()))
        ));
    }
    s.push_str("Nice=10\n");
    s
}

pub fn systemd_timer(interval: Interval) -> String {
    let (cal, delay) = match interval {
        Interval::Daily => ("daily", "30min"),
        Interval::Hourly => ("hourly", "5min"),
    };
    format!(
        "# Managed by `agentlens schedule`. Remove with: agentlens schedule remove\n[Unit]\nDescription=Run AgentLens scan ({})\n\n[Timer]\nOnCalendar={cal}\nRandomizedDelaySec={delay}\nPersistent=true\n\n[Install]\nWantedBy=timers.target\n",
        interval.as_str()
    )
}

fn sh_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

/// A crontab block (begin/end markers so it can be removed again).
pub fn cron_block(job: &Job) -> String {
    let when = match job.interval {
        Interval::Daily => "17 9 * * *",
        Interval::Hourly => "17 * * * *",
    };
    let env = job
        .state_dir_override
        .as_ref()
        .map(|d| format!("AGENTLENS_STATE_DIR={} ", sh_quote(&d.to_string_lossy())))
        .unwrap_or_default();
    format!(
        "{CRON_BEGIN}\n{when} {env}{} {} >/dev/null 2>&1\n{CRON_END}\n",
        sh_quote(&job.exe.to_string_lossy()),
        Job::args().join(" ")
    )
}

/// Remove an existing agentlens block from crontab text.
pub fn cron_without_block(crontab: &str) -> String {
    let mut out = String::new();
    let mut skipping = false;
    for line in crontab.lines() {
        if line.trim() == CRON_BEGIN {
            skipping = true;
            continue;
        }
        if skipping {
            if line.trim() == CRON_END {
                skipping = false;
            }
            continue;
        }
        out.push_str(line);
        out.push('\n');
    }
    out
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

pub fn launchd_plist(job: &Job) -> String {
    let mut args = format!("    <string>{}</string>\n", xml_escape(&job.exe.to_string_lossy()));
    for a in Job::args() {
        args.push_str(&format!("    <string>{a}</string>\n"));
    }
    let env = job
        .state_dir_override
        .as_ref()
        .map(|d| {
            format!(
                "  <key>EnvironmentVariables</key>\n  <dict>\n    <key>AGENTLENS_STATE_DIR</key>\n    <string>{}</string>\n  </dict>\n",
                xml_escape(&d.to_string_lossy())
            )
        })
        .unwrap_or_default();
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<!-- Managed by `agentlens schedule`. Remove with: agentlens schedule remove -->
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>{LAUNCHD_LABEL}</string>
  <key>ProgramArguments</key>
  <array>
{args}  </array>
  <key>StartInterval</key>
  <integer>{}</integer>
  <key>RunAtLoad</key>
  <false/>
  <key>ProcessType</key>
  <string>Background</string>
{env}</dict>
</plist>
"#,
        job.interval.seconds()
    )
}

/// Task Scheduler XML for the current user (no admin: LeastPrivilege, InteractiveToken).
/// `start` is a local ISO timestamp like 2026-12-05T09:17:00.
pub fn windows_task_xml(job: &Job, start: &str) -> String {
    let trigger = match job.interval {
        Interval::Daily => format!(
            "    <CalendarTrigger>\n      <StartBoundary>{start}</StartBoundary>\n      <Enabled>true</Enabled>\n      <ScheduleByDay>\n        <DaysInterval>1</DaysInterval>\n      </ScheduleByDay>\n    </CalendarTrigger>\n"
        ),
        Interval::Hourly => format!(
            "    <TimeTrigger>\n      <StartBoundary>{start}</StartBoundary>\n      <Enabled>true</Enabled>\n      <Repetition>\n        <Interval>PT1H</Interval>\n        <StopAtDurationEnd>false</StopAtDurationEnd>\n      </Repetition>\n    </TimeTrigger>\n"
        ),
    };
    let env_note = job
        .state_dir_override
        .as_ref()
        .map(|d| format!(" (AGENTLENS_STATE_DIR={})", xml_escape(&d.to_string_lossy())))
        .unwrap_or_default();
    format!(
        r#"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Description>AgentLens scheduled scan (scan --upload). Managed by `agentlens schedule`; remove with: agentlens schedule remove{env_note}</Description>
  </RegistrationInfo>
  <Triggers>
{trigger}  </Triggers>
  <Principals>
    <Principal id="Author">
      <LogonType>InteractiveToken</LogonType>
      <RunLevel>LeastPrivilege</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <StartWhenAvailable>true</StartWhenAvailable>
    <ExecutionTimeLimit>PT30M</ExecutionTimeLimit>
    <Enabled>true</Enabled>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>{}</Command>
      <Arguments>{}</Arguments>
    </Exec>
  </Actions>
</Task>
"#,
        xml_escape(&job.exe.to_string_lossy()),
        Job::args().join(" ")
    )
}

// ---------------------------------------------------------------- marker + log

pub fn load_marker(state_dir: &Path) -> Option<Marker> {
    serde_json::from_str(&std::fs::read_to_string(state_dir.join(MARKER_FILE)).ok()?).ok()
}

pub fn is_installed(state_dir: &Path) -> bool {
    load_marker(state_dir).is_some()
}

/// Append one line to the small rotating log used by quiet (scheduled) runs.
pub fn log_line(state_dir: &Path, msg: &str) {
    let path = state_dir.join(LOG_FILE);
    if std::fs::metadata(&path).map(|m| m.len() > LOG_MAX_BYTES).unwrap_or(false) {
        let _ = std::fs::rename(&path, state_dir.join(format!("{LOG_FILE}.1")));
    }
    let _ = std::fs::create_dir_all(state_dir);
    if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(&path) {
        use std::io::Write;
        let _ = writeln!(f, "{} {}", now(), msg.replace('\n', " "));
    }
}

pub fn last_log_line(state_dir: &Path) -> Option<String> {
    std::fs::read_to_string(state_dir.join(LOG_FILE))
        .ok()?
        .lines()
        .rev()
        .find(|l| !l.trim().is_empty())
        .map(str::to_string)
}

fn now() -> String {
    let t = time::OffsetDateTime::now_utc();
    t.replace_nanosecond(0)
        .unwrap_or(t)
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_default()
}

// ---------------------------------------------------------------- OS integration

fn run(cmd: &str, args: &[&str]) -> Result<String, String> {
    let out = Command::new(cmd)
        .args(args)
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("cannot run {cmd}: {e}"))?;
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    } else {
        Err(format!("{cmd} {} failed: {}", args.join(" "), String::from_utf8_lossy(&out.stderr).trim()))
    }
}

fn run_with_stdin(cmd: &str, args: &[&str], input: &str) -> Result<(), String> {
    use std::io::Write;
    let mut child = Command::new(cmd)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("cannot run {cmd}: {e}"))?;
    child.stdin.take().unwrap().write_all(input.as_bytes()).map_err(|e| e.to_string())?;
    let out = child.wait_with_output().map_err(|e| e.to_string())?;
    if out.status.success() {
        Ok(())
    } else {
        Err(format!("{cmd} failed: {}", String::from_utf8_lossy(&out.stderr).trim()))
    }
}

fn systemd_user_available() -> bool {
    run("systemctl", &["--user", "show-environment"]).is_ok()
}

fn user_config_dir(home: &Path) -> PathBuf {
    std::env::var_os("XDG_CONFIG_HOME").map(PathBuf::from).unwrap_or_else(|| home.join(".config"))
}

fn uid() -> Result<String, String> {
    Ok(run("id", &["-u"])?.trim().to_string())
}

/// Install (or replace) the schedule. Returns the marker describing what was installed.
pub fn install(job: &Job, home: &Path, state_dir: &Path) -> Result<Marker, String> {
    // Replace any previous installation cleanly.
    if load_marker(state_dir).is_some() {
        remove(home, state_dir)?;
    }
    let (method, files) = if cfg!(target_os = "macos") {
        let dir = home.join("Library/LaunchAgents");
        std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
        let plist = dir.join(format!("{LAUNCHD_LABEL}.plist"));
        std::fs::write(&plist, launchd_plist(job)).map_err(|e| e.to_string())?;
        let domain = format!("gui/{}", uid()?);
        let _ = run("launchctl", &["bootout", &format!("{domain}/{LAUNCHD_LABEL}")]);
        run("launchctl", &["bootstrap", &domain, &plist.to_string_lossy()])?;
        (Method::Launchd, vec![plist.display().to_string()])
    } else if cfg!(windows) {
        let xml_path = state_dir.join("agentlens-task.xml");
        std::fs::create_dir_all(state_dir).map_err(|e| e.to_string())?;
        let start = {
            // Local wall-clock start time; Task Scheduler interprets it in the user's time zone.
            let t = time::OffsetDateTime::now_utc();
            format!("{:04}-{:02}-{:02}T09:17:00", t.year(), u8::from(t.month()), t.day())
        };
        // schtasks expects UTF-16 for XML declared as UTF-16.
        let mut bytes = vec![0xFF, 0xFE];
        for u in windows_task_xml(job, &start).encode_utf16() {
            bytes.extend_from_slice(&u.to_le_bytes());
        }
        std::fs::write(&xml_path, bytes).map_err(|e| e.to_string())?;
        run("schtasks", &["/Create", "/TN", WINDOWS_TASK, "/XML", &xml_path.to_string_lossy(), "/F"])?;
        (
            Method::TaskScheduler,
            vec![format!("Task Scheduler: {WINDOWS_TASK}"), xml_path.display().to_string()],
        )
    } else if systemd_user_available() {
        let dir = user_config_dir(home).join("systemd/user");
        std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
        let service = dir.join(SYSTEMD_SERVICE);
        let timer = dir.join(SYSTEMD_TIMER);
        std::fs::write(&service, systemd_service(job)).map_err(|e| e.to_string())?;
        std::fs::write(&timer, systemd_timer(job.interval)).map_err(|e| e.to_string())?;
        run("systemctl", &["--user", "daemon-reload"])?;
        run("systemctl", &["--user", "enable", "--now", SYSTEMD_TIMER])?;
        (Method::Systemd, vec![service.display().to_string(), timer.display().to_string()])
    } else {
        let current = run("crontab", &["-l"]).unwrap_or_default();
        let new = format!("{}{}", cron_without_block(&current), cron_block(job));
        run_with_stdin("crontab", &["-"], &new)?;
        (Method::Cron, vec!["crontab (user)".to_string()])
    };
    let marker =
        Marker { method, interval: job.interval, installed_at: now(), command: job.command_line(), files };
    std::fs::create_dir_all(state_dir).map_err(|e| e.to_string())?;
    std::fs::write(state_dir.join(MARKER_FILE), serde_json::to_string_pretty(&marker).unwrap())
        .map_err(|e| e.to_string())?;
    Ok(marker)
}

/// Remove whatever `install` set up. Returns the removed marker, or None if nothing was installed.
pub fn remove(home: &Path, state_dir: &Path) -> Result<Option<Marker>, String> {
    let Some(marker) = load_marker(state_dir) else { return Ok(None) };
    match marker.method {
        Method::Systemd => {
            let _ = run("systemctl", &["--user", "disable", "--now", SYSTEMD_TIMER]);
            let dir = user_config_dir(home).join("systemd/user");
            let _ = std::fs::remove_file(dir.join(SYSTEMD_TIMER));
            let _ = std::fs::remove_file(dir.join(SYSTEMD_SERVICE));
            let _ = run("systemctl", &["--user", "daemon-reload"]);
        }
        Method::Cron => {
            let current = run("crontab", &["-l"]).unwrap_or_default();
            run_with_stdin("crontab", &["-"], &cron_without_block(&current))?;
        }
        Method::Launchd => {
            if let Ok(uid) = uid() {
                let _ = run("launchctl", &["bootout", &format!("gui/{uid}/{LAUNCHD_LABEL}")]);
            }
            let _ = std::fs::remove_file(home.join(format!("Library/LaunchAgents/{LAUNCHD_LABEL}.plist")));
        }
        Method::TaskScheduler => {
            let _ = run("schtasks", &["/Delete", "/TN", WINDOWS_TASK, "/F"]);
            let _ = std::fs::remove_file(state_dir.join("agentlens-task.xml"));
        }
    }
    std::fs::remove_file(state_dir.join(MARKER_FILE)).map_err(|e| e.to_string())?;
    Ok(Some(marker))
}

/// Whether the OS scheduler still has the job (best effort).
pub fn os_active(marker: &Marker) -> Result<bool, String> {
    Ok(match marker.method {
        Method::Systemd => run("systemctl", &["--user", "is-active", SYSTEMD_TIMER]).is_ok(),
        Method::Cron => run("crontab", &["-l"]).map(|c| c.contains(CRON_BEGIN)).unwrap_or(false),
        Method::Launchd => run("launchctl", &["print", &format!("gui/{}/{LAUNCHD_LABEL}", uid()?)]).is_ok(),
        Method::TaskScheduler => run("schtasks", &["/Query", "/TN", WINDOWS_TASK]).is_ok(),
    })
}

/// Next run time, where the OS tool reports one.
pub fn next_run(marker: &Marker) -> Option<String> {
    if marker.method != Method::Systemd {
        return None;
    }
    let out = run("systemctl", &["--user", "show", SYSTEMD_TIMER, "-p", "NextElapseUSecRealtime", "--value"])
        .ok()?;
    let v = out.trim();
    (!v.is_empty() && v != "n/a").then(|| v.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn job(interval: Interval, state: Option<&str>) -> Job {
        Job {
            exe: PathBuf::from("/home/dev/.local/bin/agentlens"),
            interval,
            state_dir_override: state.map(PathBuf::from),
        }
    }

    #[test]
    fn systemd_units() {
        let svc = systemd_service(&job(Interval::Daily, None));
        assert!(svc.contains("Type=oneshot\n"));
        assert!(svc.contains("ExecStart=\"/home/dev/.local/bin/agentlens\" scan --upload --quiet\n"));
        assert!(!svc.contains("Environment="));
        let with_state = systemd_service(&job(Interval::Daily, Some("/tmp/st 100%")));
        assert!(with_state.contains("Environment=\"AGENTLENS_STATE_DIR=/tmp/st 100%%\"\n"), "{with_state}");
        let t = systemd_timer(Interval::Daily);
        assert!(
            t.contains("OnCalendar=daily\n")
                && t.contains("Persistent=true\n")
                && t.contains("WantedBy=timers.target\n")
        );
        assert!(systemd_timer(Interval::Hourly).contains("OnCalendar=hourly\n"));
    }

    #[test]
    fn cron_block_roundtrip() {
        let b = cron_block(&job(Interval::Hourly, Some("/tmp/it's")));
        assert!(b.contains("17 * * * * AGENTLENS_STATE_DIR='/tmp/it'\\''s' '/home/dev/.local/bin/agentlens' scan --upload --quiet"), "{b}");
        assert!(
            cron_block(&job(Interval::Daily, None))
                .contains("\n17 9 * * * '/home/dev/.local/bin/agentlens' scan --upload --quiet")
        );
        let existing = "MAILTO=x\n0 1 * * * backup\n";
        let installed = format!("{existing}{b}");
        assert_eq!(cron_without_block(&installed), existing);
        // Re-installing replaces rather than duplicates.
        let twice = format!("{}{}", cron_without_block(&installed), b);
        assert_eq!(twice.matches(CRON_BEGIN).count(), 1);
    }

    #[test]
    fn launchd_plist_is_valid_and_escaped() {
        let mut j = job(Interval::Daily, Some("/Users/a&b/state"));
        j.exe = PathBuf::from("/Users/a&b/bin/agentlens");
        let p = launchd_plist(&j);
        assert!(p.contains("<string>agentlens.scan</string>"));
        assert!(p.contains("<string>/Users/a&amp;b/bin/agentlens</string>\n    <string>scan</string>\n    <string>--upload</string>\n    <string>--quiet</string>"));
        assert!(p.contains("<integer>86400</integer>"));
        assert!(p.contains("<key>AGENTLENS_STATE_DIR</key>\n    <string>/Users/a&amp;b/state</string>"));
        assert!(launchd_plist(&job(Interval::Hourly, None)).contains("<integer>3600</integer>"));
        assert!(!p.contains("a&b"), "unescaped ampersand");
    }

    #[test]
    fn windows_task_xml_for_current_user_without_admin() {
        let mut j = job(Interval::Daily, None);
        j.exe = PathBuf::from(r"C:\Users\Dev & Co\AppData\Local\Programs\agentlens\agentlens.exe");
        let x = windows_task_xml(&j, "2026-12-05T09:17:00");
        assert!(x.contains("<LogonType>InteractiveToken</LogonType>"));
        assert!(x.contains("<RunLevel>LeastPrivilege</RunLevel>"));
        assert!(!x.contains("<UserId>"), "no fixed user: the creating user");
        assert!(x.contains("<DaysInterval>1</DaysInterval>"));
        assert!(x.contains(
            r"<Command>C:\Users\Dev &amp; Co\AppData\Local\Programs\agentlens\agentlens.exe</Command>"
        ));
        assert!(x.contains("<Arguments>scan --upload --quiet</Arguments>"));
        let h = windows_task_xml(&job(Interval::Hourly, None), "2026-12-05T09:17:00");
        assert!(h.contains("<Interval>PT1H</Interval>") && !h.contains("CalendarTrigger"));
    }

    #[test]
    fn marker_and_log() {
        let dir = tempfile::tempdir().unwrap();
        assert!(!is_installed(dir.path()));
        let m = Marker {
            method: Method::Cron,
            interval: Interval::Daily,
            installed_at: "2026-12-05T10:00:00Z".into(),
            command: "agentlens scan --upload --quiet".into(),
            files: vec![],
        };
        std::fs::write(dir.path().join(MARKER_FILE), serde_json::to_string(&m).unwrap()).unwrap();
        assert_eq!(load_marker(dir.path()), Some(m));
        log_line(dir.path(), "uploaded to Acme");
        log_line(dir.path(), "skipped: not logged in");
        assert!(last_log_line(dir.path()).unwrap().ends_with("skipped: not logged in"));
        // Rotation keeps the log small.
        std::fs::write(dir.path().join(LOG_FILE), vec![b'x'; (LOG_MAX_BYTES + 1) as usize]).unwrap();
        log_line(dir.path(), "after rotation");
        assert!(dir.path().join(format!("{LOG_FILE}.1")).exists());
        assert!(std::fs::metadata(dir.path().join(LOG_FILE)).unwrap().len() < 100);
    }
}
