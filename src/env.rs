//! The machine the scan runs against. Abstracted so macOS and Windows fixture trees can be
//! scanned from any host in tests.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Os {
    Macos,
    Linux,
    Windows,
}

impl Os {
    pub fn current() -> Os {
        if cfg!(target_os = "macos") {
            Os::Macos
        } else if cfg!(windows) {
            Os::Windows
        } else {
            Os::Linux
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Os::Macos => "macos",
            Os::Linux => "linux",
            Os::Windows => "windows",
        }
    }
}

#[derive(Debug, Clone)]
pub struct Env {
    pub os: Os,
    pub home: PathBuf,
    /// Environment variables relevant to path resolution (keys upper-cased on Windows).
    pub vars: HashMap<String, String>,
    /// Named directories used by registry templates (`home`, `appdata`, `sysroot`, ...).
    pub dirs: HashMap<String, PathBuf>,
    /// Directories searched for tool binaries.
    pub path_dirs: Vec<PathBuf>,
    /// Where the collector keeps its device id and install key.
    pub state_dir: PathBuf,
    pub hostname: String,
    /// `git config --global user.email`. Only looked up (and only uploaded) for enrolled
    /// devices; `from_system` leaves it empty.
    pub user_hint: Option<String>,
    /// Whether `<tool> --version` may be executed to detect versions. Off unless the user
    /// passes `--version-check`: the collector does not run third-party binaries by default.
    pub exec_versions: bool,
}

/// Environment variables the registry may reference.
pub const TRACKED_VARS: &[&str] = &[
    "CLAUDE_CONFIG_DIR",
    "CODEX_HOME",
    "COPILOT_HOME",
    "GEMINI_CLI_SYSTEM_SETTINGS_PATH",
    "GEMINI_CLI_SYSTEM_DEFAULTS_PATH",
    "XDG_CONFIG_HOME",
];

impl Env {
    /// The real machine this process runs on.
    pub fn from_system() -> anyhow::Result<Env> {
        let os = Os::current();
        let home = dirs::home_dir().ok_or_else(|| anyhow::anyhow!("cannot determine the home directory"))?;
        let mut vars = HashMap::new();
        for name in TRACKED_VARS {
            if let Ok(v) = std::env::var(name)
                && !v.is_empty()
            {
                vars.insert((*name).to_string(), v);
            }
        }
        let getv = |k: &str| std::env::var(k).ok().filter(|v| !v.is_empty()).map(PathBuf::from);

        let mut d = HashMap::new();
        d.insert("home".to_string(), home.clone());
        match os {
            Os::Windows => {
                d.insert(
                    "appdata".into(),
                    getv("APPDATA").unwrap_or_else(|| home.join("AppData").join("Roaming")),
                );
                d.insert(
                    "localappdata".into(),
                    getv("LOCALAPPDATA").unwrap_or_else(|| home.join("AppData").join("Local")),
                );
                d.insert(
                    "programfiles".into(),
                    getv("ProgramFiles").unwrap_or_else(|| PathBuf::from(r"C:\Program Files")),
                );
                d.insert(
                    "programdata".into(),
                    getv("ProgramData").unwrap_or_else(|| PathBuf::from(r"C:\ProgramData")),
                );
            }
            Os::Macos | Os::Linux => {
                d.insert("sysroot".into(), PathBuf::new());
                d.insert(
                    "xdg_config".into(),
                    getv("XDG_CONFIG_HOME").unwrap_or_else(|| home.join(".config")),
                );
            }
        }

        let path_dirs =
            std::env::var_os("PATH").map(|p| std::env::split_paths(&p).collect()).unwrap_or_default();

        let state_dir = getv("AGENTLENS_STATE_DIR")
            .unwrap_or_else(|| dirs::config_dir().unwrap_or_else(|| home.join(".config")).join("agentlens"));

        Ok(Env {
            os,
            home,
            vars,
            dirs: d,
            path_dirs,
            state_dir,
            hostname: gethostname::gethostname().to_string_lossy().into_owned(),
            user_hint: None,
            exec_versions: false,
        })
    }

    /// A fixture tree laid out as:
    /// `root/home`, `root/sysroot` (macOS/Linux), `root/ProgramFiles`, `root/ProgramData`
    /// (Windows), `root/bin` (binaries on PATH), optional `root/path.txt` (extra PATH dirs,
    /// relative to `root`, one per line), optional `root/git_email.txt`.
    pub fn fixture(os: Os, root: &Path) -> Env {
        let home = root.join("home");
        let mut d = HashMap::new();
        d.insert("home".to_string(), home.clone());
        match os {
            Os::Windows => {
                d.insert("appdata".into(), home.join("AppData/Roaming"));
                d.insert("localappdata".into(), home.join("AppData/Local"));
                d.insert("programfiles".into(), root.join("ProgramFiles"));
                d.insert("programdata".into(), root.join("ProgramData"));
            }
            Os::Macos | Os::Linux => {
                d.insert("sysroot".into(), root.join("sysroot"));
                d.insert("xdg_config".into(), home.join(".config"));
            }
        }
        let user_hint = std::fs::read_to_string(root.join("git_email.txt"))
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        Env {
            os,
            home,
            vars: HashMap::new(),
            dirs: d,
            path_dirs: std::iter::once(root.join("bin"))
                .chain(
                    std::fs::read_to_string(root.join("path.txt"))
                        .unwrap_or_default()
                        .lines()
                        .map(str::trim)
                        .filter(|l| !l.is_empty())
                        .map(|l| root.join(l)),
                )
                .collect(),
            state_dir: root.join("state"),
            hostname: "fixture-host".into(),
            user_hint,
            exec_versions: false,
        }
    }

    pub fn var(&self, name: &str) -> Option<&str> {
        self.vars.get(name).map(String::as_str).filter(|v| !v.is_empty())
    }

    pub fn dir(&self, name: &str) -> Option<&Path> {
        self.dirs.get(name).map(PathBuf::as_path)
    }

    /// Locate a binary by name in `path_dirs`.
    pub fn find_binary(&self, name: &str) -> Option<PathBuf> {
        self.find_binaries(name).into_iter().next()
    }

    /// Every match for a binary name in `path_dirs`, in PATH order.
    pub fn find_binaries(&self, name: &str) -> Vec<PathBuf> {
        let mut out = Vec::new();
        let candidates: Vec<String> = if self.os == Os::Windows {
            ["exe", "cmd", "bat", "ps1"]
                .iter()
                .map(|ext| format!("{name}.{ext}"))
                .chain(std::iter::once(name.to_string()))
                .collect()
        } else {
            vec![name.to_string()]
        };
        for dir in &self.path_dirs {
            for c in &candidates {
                let p = dir.join(c);
                if p.is_file() {
                    out.push(p);
                }
            }
        }
        out
    }
}

/// `git config --global user.email`. Called only for enrolled devices.
pub fn git_user_email() -> Option<String> {
    let out = Command::new("git")
        .args(["config", "--global", "--get", "user.email"])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
    (!s.is_empty()).then_some(s)
}
