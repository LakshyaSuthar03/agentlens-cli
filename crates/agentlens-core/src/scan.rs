//! Orchestrates a scan: discover config files, parse, normalize, run rules.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::LazyLock;
use std::time::{Duration, Instant};

use regex::Regex;
use walkdir::WalkDir;

use crate::env::Env;
use crate::mcp;
use crate::model::{
    AccountType, Agent, Device, Finding, McpServer, PermissionMode, Scope, Snapshot, ToolCategory,
};
use crate::parsers::{self, ParseCtx, Parsed};
use crate::redact;
use crate::registry::{ConfigLoc, ParserKind, Registry, ToolDef};
use crate::rules::{self, RuleCtx};
use crate::state::Keys;
use crate::template::{self, Resolved};

/// Directories never descended into during project discovery.
pub const SKIP_DIRS: &[&str] =
    &["node_modules", ".git", "target", "dist", "build", "vendor", "Library", "AppData"];

/// Files larger than this are skipped (and reported as a warning).
const MAX_FILE_BYTES: u64 = 64 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct ScanOptions {
    /// Roots for project-level discovery. Empty = no project scan.
    pub roots: Vec<PathBuf>,
    pub max_depth: usize,
    /// Fixed timestamp (tests). None = now.
    pub scanned_at: Option<String>,
    /// Put `env.user_hint` (git email) in the snapshot. Only for enrolled devices.
    pub include_user_hint: bool,
}

impl Default for ScanOptions {
    fn default() -> Self {
        ScanOptions { roots: vec![], max_depth: 4, scanned_at: None, include_user_hint: false }
    }
}

/// One parsed config file.
#[derive(Debug, Clone)]
pub struct Doc {
    pub tool: String,
    pub scope: Scope,
    pub parser: ParserKind,
    pub display: String,
    pub real: PathBuf,
    pub project_hash: Option<String>,
    pub verified: bool,
    pub parsed: Parsed,
}

impl Doc {
    #[allow(clippy::too_many_arguments)]
    pub fn from_text(
        tool: &str,
        scope: Scope,
        parser: ParserKind,
        location: &Resolved,
        project_hash: Option<String>,
        verified: bool,
        text: &str,
        keys: &Keys,
    ) -> anyhow::Result<Doc> {
        let parsed = parsers::parse(parser, text, &ParseCtx { keys })?;
        Ok(Doc {
            tool: tool.to_string(),
            scope,
            parser,
            display: location.display.clone(),
            real: location.real.clone(),
            project_hash,
            verified,
            parsed,
        })
    }
}

#[derive(Debug, Clone)]
pub struct ScanOutput {
    pub snapshot: Snapshot,
    /// Local-only diagnostics (unreadable / unparsable files). Never uploaded.
    pub warnings: Vec<String>,
    /// Number of project directories examined.
    pub projects_scanned: usize,
}

pub fn scan(env: &Env, keys: &Keys, reg: &Registry, opts: &ScanOptions) -> ScanOutput {
    let mut warnings = Vec::new();
    let mut docs: Vec<Doc> = Vec::new();
    let mut unreadable: Vec<(String, String)> = Vec::new(); // (tool, display)
    let mut seen: HashSet<(String, PathBuf)> = HashSet::new();

    // 1. Installation detection.
    let installs: HashMap<String, Install> =
        reg.tool.iter().map(|t| (t.id.clone(), detect_install(t, env))).collect();
    let is_installed = |id: &str| installs.get(id).is_some_and(|i| i.installed);

    // 2. User and managed config files.
    for tool in &reg.tool {
        for loc in tool.config.iter().filter(|l| l.scope != Scope::Project && l.os.contains(&env.os)) {
            let Some(r) = template::resolve(&loc.path, env, None) else { continue };
            for file in template::expand_glob(&r) {
                let canon = canonical(&file.real);
                if !seen.insert((tool.id.clone(), canon)) {
                    continue;
                }
                load(tool, loc, &file, None, keys, &mut docs, &mut unreadable, &mut warnings);
            }
        }
    }

    // 3. Project config files. A file read by several tools (e.g. `.mcp.json`) is attributed
    //    to every installed tool that reads it, or to the first reader if none is installed.
    let mut project_locs: Vec<(String, Vec<(&ToolDef, &ConfigLoc)>)> = Vec::new();
    for tool in &reg.tool {
        for loc in tool.config.iter().filter(|l| l.scope == Scope::Project && l.os.contains(&env.os)) {
            match project_locs.iter_mut().find(|(p, _)| *p == loc.path) {
                Some((_, readers)) => readers.push((tool, loc)),
                None => project_locs.push((loc.path.clone(), vec![(tool, loc)])),
            }
        }
    }
    let mut projects_scanned = 0;
    for dir in project_dirs(&opts.roots, opts.max_depth) {
        projects_scanned += 1;
        let dir_canon = canonical(&dir);
        let project_hash = keys.path_hash(&dir_canon.to_string_lossy());
        for (rel, readers) in &project_locs {
            let Some(r) = template::resolve(rel, env, Some(&dir)) else { continue };
            if !r.real.is_file() {
                continue;
            }
            let installed: Vec<_> = readers.iter().filter(|(t, _)| is_installed(&t.id)).collect();
            let chosen: Vec<_> = if installed.is_empty() { vec![&readers[0]] } else { installed };
            let canon = canonical(&r.real);
            for (tool, loc) in chosen {
                if !seen.insert((tool.id.clone(), canon.clone())) {
                    continue; // already read as a user-scope file (e.g. scanning from $HOME)
                }
                load(
                    tool,
                    loc,
                    &r,
                    Some(project_hash.clone()),
                    keys,
                    &mut docs,
                    &mut unreadable,
                    &mut warnings,
                );
            }
        }
    }

    // A managed policy that disables bypass mode makes bypass settings in the tool's other
    // files ineffective; report them as the default prompting mode instead.
    let bypass_disabled: HashSet<String> = docs
        .iter()
        .filter(|d| d.scope == Scope::Managed && d.parsed.disables_bypass)
        .map(|d| d.tool.clone())
        .collect();
    for d in docs.iter_mut().filter(|d| bypass_disabled.contains(&d.tool)) {
        for m in d.parsed.modes.iter_mut().filter(|m| m.mode == PermissionMode::Bypass) {
            m.mode = PermissionMode::Default;
            m.detail.push_str(" (disabled by managed policy)");
        }
    }

    // 4. Agents.
    let mut agents = Vec::new();
    for tool in &reg.tool {
        let tdocs: Vec<&Doc> = docs.iter().filter(|d| d.tool == tool.id).collect();
        let Install { installed, binary, version: name_version } =
            installs.get(&tool.id).cloned().unwrap_or_default();
        let bad: Vec<&String> = unreadable.iter().filter(|(t, _)| *t == tool.id).map(|(_, d)| d).collect();
        if !installed && tdocs.is_empty() && bad.is_empty() {
            continue;
        }
        let config_files: BTreeSet<String> =
            tdocs.iter().map(|d| d.display.clone()).chain(bad.into_iter().cloned()).collect();
        let broad: BTreeSet<String> =
            tdocs.iter().flat_map(|d| d.parsed.broad_shell.iter().map(|s| s.detail.clone())).collect();
        let version = match (&binary, env.exec_versions) {
            (Some(b), true) => detect_version(b),
            _ => None,
        }
        .or(name_version);
        let ai_extensions = detect_ai_extensions(tool, env);
        let category = if tool.category == ToolCategory::Editor && ai_extensions.is_empty() {
            ToolCategory::Editor
        } else {
            ToolCategory::AiTool
        };
        let permission_mode =
            if tool.permission_model { aggregate_mode(&tdocs) } else { PermissionMode::NotApplicable };
        agents.push(Agent {
            tool: tool.id.clone(),
            category,
            ai_extensions,
            installed,
            version,
            config_files: config_files.into_iter().collect(),
            permission_mode,
            broad_permissions: broad.into_iter().collect(),
            account_type: AccountType::Unknown,
            managed_policy_present: tdocs.iter().any(|d| d.scope == Scope::Managed),
            telemetry_configured: telemetry_configured(&tool.id, &tdocs),
        });
    }

    // 5. MCP servers.
    let mut servers = Vec::new();
    for d in &docs {
        for s in &d.parsed.servers {
            let (scope, project_path_hash) =
                s.scope_override.clone().unwrap_or((d.scope, d.project_hash.clone()));
            let pkg = s.command.as_deref().and_then(|c| mcp::analyze_package(c, &s.args));
            let mut env_var_names = s.env_names.clone();
            env_var_names.sort();
            servers.push(McpServer {
                tool: d.tool.clone(),
                scope,
                project_path_hash,
                name: s.name.clone(),
                transport: s.transport,
                command: s.command.as_deref().map(|c| redact::redact_arg(c, env)),
                args_redacted: redact::redact_args(&s.args, env),
                package: pkg.as_ref().map(|p| p.package.clone()),
                package_version_pinned: pkg.as_ref().map(|p| p.pinned),
                url_redacted: s.url.as_deref().map(redact::redact_url),
                env_var_names,
                config_file: d.display.clone(),
                enabled: s.enabled,
            });
        }
    }
    servers.sort_by(|a, b| {
        (&a.tool, a.scope, &a.config_file, &a.project_path_hash, &a.name).cmp(&(
            &b.tool,
            b.scope,
            &b.config_file,
            &b.project_path_hash,
            &b.name,
        ))
    });

    // 6. Findings.
    let ctx =
        RuleCtx { keys, known_hosts: &reg.known_mcp_hosts, hosting_providers: &reg.hosting_providers, env };
    let mut findings: Vec<Finding> = docs.iter().flat_map(|d| rules::evaluate_doc(d, &ctx)).collect();
    findings.extend(agents.iter().flat_map(rules::evaluate_agent));
    let mut dedup = HashSet::new();
    findings.retain(|f| {
        dedup.insert((
            f.rule_id.clone(),
            f.tool.clone(),
            f.file.clone(),
            f.project_path_hash.clone(),
            f.key_path.clone(),
            f.fingerprint.clone(),
        ))
    });
    findings.sort_by(|a, b| {
        (a.severity, &a.rule_id, &a.tool, &a.file, &a.key_path).cmp(&(
            b.severity,
            &b.rule_id,
            &b.tool,
            &b.file,
            &b.key_path,
        ))
    });

    let snapshot = Snapshot {
        schema_version: crate::SCHEMA_VERSION,
        collector_version: crate::COLLECTOR_VERSION.to_string(),
        scanned_at: opts.scanned_at.clone().unwrap_or_else(now_rfc3339),
        device: Device {
            device_id: keys.device_id.clone(),
            os: env.os,
            hostname_hash: keys.hostname_hash(&env.hostname),
            user_hint: if opts.include_user_hint { env.user_hint.clone() } else { None },
            scheduled: None,
        },
        agents,
        mcp_servers: servers,
        findings,
    };
    ScanOutput { snapshot, warnings, projects_scanned }
}

#[allow(clippy::too_many_arguments)]
fn load(
    tool: &ToolDef,
    loc: &ConfigLoc,
    file: &Resolved,
    project_hash: Option<String>,
    keys: &Keys,
    docs: &mut Vec<Doc>,
    unreadable: &mut Vec<(String, String)>,
    warnings: &mut Vec<String>,
) {
    let size = std::fs::metadata(&file.real).map(|m| m.len()).unwrap_or(0);
    if size > MAX_FILE_BYTES {
        warnings.push(format!(
            "{}: skipped (file larger than {} MB)",
            file.real.display(),
            MAX_FILE_BYTES / 1024 / 1024
        ));
        unreadable.push((tool.id.clone(), file.display.clone()));
        return;
    }
    let text = match std::fs::read_to_string(&file.real) {
        Ok(t) => t,
        Err(e) => {
            warnings.push(format!("{}: cannot read ({e})", file.real.display()));
            unreadable.push((tool.id.clone(), file.display.clone()));
            return;
        }
    };
    match Doc::from_text(&tool.id, loc.scope, loc.parser, file, project_hash, loc.verified, &text, keys) {
        Ok(d) => docs.push(d),
        Err(e) => {
            warnings.push(format!("{}: cannot parse ({e})", file.real.display()));
            unreadable.push((tool.id.clone(), file.display.clone()));
        }
    }
}

/// The agent-level mode: the most permissive explicit setting across its config files,
/// else `default` if any config file exists, else `unknown`.
fn aggregate_mode(docs: &[&Doc]) -> PermissionMode {
    let explicit = docs
        .iter()
        .flat_map(|d| d.parsed.modes.iter().map(move |m| (d, m)))
        .filter(|(d, m)| {
            m.mode != PermissionMode::Unknown
                && m.key_path.as_ref().is_some_and(|k| !d.parsed.unverified_keys.contains(k))
        })
        .map(|(_, m)| m)
        .map(|m| m.mode)
        .max_by_key(|m| m.rank());
    if let Some(m) = explicit {
        return m;
    }
    let all: Vec<PermissionMode> = docs.iter().flat_map(|d| d.parsed.modes.iter().map(|m| m.mode)).collect();
    if all.contains(&PermissionMode::Default) { PermissionMode::Default } else { PermissionMode::Unknown }
}

/// AI extensions installed in an editor: folders named `<id>-<version>…` in its extension dirs.
fn detect_ai_extensions(tool: &ToolDef, env: &Env) -> Vec<String> {
    let mut found = BTreeSet::new();
    for tpl in &tool.extension_dirs {
        let Some(dir) = template::resolve(tpl, env, None) else { continue };
        let Ok(entries) = std::fs::read_dir(&dir.real) else { continue };
        for e in entries.filter_map(Result::ok).filter(|e| e.path().is_dir()) {
            let name = e.file_name().to_string_lossy().to_lowercase();
            for id in &tool.ai_extensions {
                let rest = name.strip_prefix(&format!("{}-", id.to_lowercase()));
                if rest.is_some_and(|r| r.starts_with(|c: char| c.is_ascii_digit())) {
                    found.insert(id.clone());
                }
            }
        }
    }
    found.into_iter().collect()
}

#[derive(Debug, Clone, Default)]
struct Install {
    installed: bool,
    /// Executable usable for `--version`, if found.
    binary: Option<PathBuf>,
    /// Version taken from an install folder name.
    version: Option<String>,
}

fn detect_install(tool: &ToolDef, env: &Env) -> Install {
    for b in &tool.binaries {
        let found = env.find_binaries(b).into_iter().find(|p| {
            let resolved = canonical(p).to_string_lossy().replace('\\', "/");
            !tool.binary_ignore.iter().any(|pat| resolved.contains(pat.as_str()))
        });
        if let Some(p) = found {
            let version = version_from_install_path(&p, &tool.packages);
            return Install { installed: true, binary: Some(p), version };
        }
    }
    for ap in tool.app_paths.iter().filter(|a| a.os.contains(&env.os)) {
        let Some(r) = template::resolve(&ap.path, env, None) else { continue };
        let mut matches = template::expand_glob_any(&r);
        if ap.version_from_name {
            // `publisher.name-*` must be followed by a version: `github.copilot-*` must not match
            // `github.copilot-theme-pack`, nor `anthropic.claude-code-*` `anthropic.claude-codex-1.0`.
            let pattern = r.real.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
            if let Some(prefix) = pattern.strip_suffix('*') {
                matches.retain(|m| {
                    let name =
                        m.real.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
                    name.strip_prefix(prefix)
                        .is_some_and(|rest| rest.starts_with(|c: char| c.is_ascii_digit()))
                });
            }
        }
        let version = |m: &Resolved| {
            let name = m.real.file_name()?.to_string_lossy().into_owned();
            VERSION_RE.find(&name).map(|v| v.as_str().to_string())
        };
        // Several extension versions may be installed side by side: report the newest.
        let best = matches.iter().max_by_key(|m| version(m).map(|v| version_key(&v)).unwrap_or_default());
        if let Some(m) = best {
            let binary = m.real.is_file().then(|| m.real.clone());
            let version = if ap.version_from_name {
                version(m)
            } else if m.real.extension().is_some_and(|e| e == "app") {
                version_from_info_plist(&m.real)
            } else {
                binary.as_deref().and_then(|b| version_from_install_path(b, &tool.packages))
            };
            return Install { installed: true, binary, version };
        }
    }
    Install::default()
}

fn version_key(v: &str) -> Vec<u64> {
    v.split(|c: char| !c.is_ascii_digit()).take(3).map(|p| p.parse().unwrap_or(0)).collect()
}

static EXACT_VERSION_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^v?(\d+\.\d+\.\d+(?:-[0-9A-Za-z.]+)?)$").unwrap());

/// Derive a version from where a binary is installed, without executing it:
/// 1. a version-named directory in its resolved path (Claude Code native installer
///    `…/versions/2.1.3`, Homebrew `Cellar/<tool>/0.50.0/bin/<tool>`), or
/// 2. the `package.json` of an npm global install whose `name` is one of the tool's packages.
pub fn version_from_install_path(binary: &Path, packages: &[String]) -> Option<String> {
    let resolved = canonical(binary);
    for comp in resolved.iter().rev().take(4) {
        if let Some(c) = EXACT_VERSION_RE.captures(&comp.to_string_lossy()) {
            return Some(c[1].to_string());
        }
    }
    if packages.is_empty() {
        return None;
    }
    for dir in resolved.ancestors().skip(1).take(5) {
        let Ok(text) = std::fs::read_to_string(dir.join("package.json")) else { continue };
        let Ok(v) = serde_json::from_str::<serde_json::Value>(&text) else { continue };
        let name = v.get("name").and_then(|n| n.as_str()).unwrap_or_default();
        if packages.iter().any(|p| p == name) {
            return v.get("version").and_then(|x| x.as_str()).map(str::to_string);
        }
    }
    None
}

/// `CFBundleShortVersionString` from a macOS app bundle's XML `Info.plist`.
pub fn version_from_info_plist(app: &Path) -> Option<String> {
    static RE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"<key>CFBundleShortVersionString</key>\s*<string>([^<]+)</string>").unwrap()
    });
    let text = std::fs::read_to_string(app.join("Contents/Info.plist")).ok()?;
    RE.captures(&text).map(|c| c[1].trim().to_string())
}

static VERSION_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\d+\.\d+\.\d+(?:-(?:alpha|beta|rc|pre)[0-9A-Za-z.]*)?").unwrap());

/// Run `<binary> --version` with a short timeout and extract the first version number.
fn detect_version(binary: &Path) -> Option<String> {
    let mut child = Command::new(binary)
        .arg("--version")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let start = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) if start.elapsed() > Duration::from_secs(3) => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(25)),
            Err(_) => return None,
        }
    }
    let out = child.wait_with_output().ok()?;
    let text = String::from_utf8_lossy(&out.stdout);
    VERSION_RE.find(&text).map(|m| m.as_str().to_string())
}

fn canonical(p: &Path) -> PathBuf {
    std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf())
}

/// Directories to treat as potential projects: each root and its non-hidden, non-skipped
/// subdirectories up to `max_depth`. Symlinks are not followed.
pub fn project_dirs(roots: &[PathBuf], max_depth: usize) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for root in roots {
        let walker = WalkDir::new(root)
            .max_depth(max_depth)
            .follow_links(false)
            .sort_by_file_name()
            .into_iter()
            .filter_entry(|e| {
                if e.depth() == 0 {
                    return true;
                }
                if !e.file_type().is_dir() {
                    return false;
                }
                let name = e.file_name().to_string_lossy();
                !name.starts_with('.') && !SKIP_DIRS.contains(&name.as_ref())
            });
        for entry in walker.filter_map(Result::ok) {
            if entry.file_type().is_dir() && seen.insert(canonical(entry.path())) {
                out.push(entry.path().to_path_buf());
            }
        }
    }
    out
}

fn now_rfc3339() -> String {
    let now = time::OffsetDateTime::now_utc();
    let now = now.replace_nanosecond(0).unwrap_or(now);
    now.format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_else(|_| "1970-01-01T00:00:00Z".into())
}

/// Claude Code reads telemetry export settings only from managed settings, user settings and the
/// shell (project files ignore them), so only user and managed files count. Managed wins.
fn telemetry_configured(tool: &str, docs: &[&Doc]) -> Option<bool> {
    if tool != "claude_code" {
        return None;
    }
    let pick = |scope: Scope| docs.iter().filter(|d| d.scope == scope).find_map(|d| d.parsed.telemetry);
    Some(pick(Scope::Managed).or_else(|| pick(Scope::User)).unwrap_or(false))
}
