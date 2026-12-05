# AgentLens collector

> This is the open-source AgentLens collector. Binaries, checksums and the install scripts are
> published as [Releases](../../releases) of this repository. The code is developed in the AgentLens
> monorepo and mirrored here automatically; issues and pull requests are welcome.

`agentlens` is a small open-source (MIT) command-line tool that finds the AI coding agents on a
machine, the MCP servers connected to them, and risky settings such as plain-text secrets or
auto-approve modes.

It works **fully offline**. `agentlens scan` reads local config files, prints a report, and sends
nothing anywhere. To send results to your organization's AgentLens dashboard, enroll the machine
once with `agentlens login`, then run `agentlens scan --upload`.

```
$ agentlens scan
AgentLens scan · 2 AI tools installed · 1 more with config files · 11 MCP servers · 5 findings

CRITICAL  Secret in agent config             cursor          ~/.cursor/mcp.json  mcpServers.postgres.env.DATABASE_URL (postgres connection string)
HIGH      Auto-approve mode enabled          claude_code     ~/.claude/settings.json  defaultMode = bypassPermissions
MEDIUM    Unpinned MCP package               claude_desktop  ~/.config/Claude/claude_desktop_config.json  "filesystem" → npx -y @modelcontextprotocol/server-filesystem
...
Nothing was uploaded. Run `agentlens scan --dry-run` to see what an upload would contain.
```

## Install

macOS and Linux:

```
curl -fsSL https://github.com/<owner>/agentlens-cli/releases/latest/download/install.sh | sh
```

Windows (PowerShell):

```
irm https://github.com/<owner>/agentlens-cli/releases/latest/download/install.ps1 | iex
```

Both scripts download the archive for your platform and check its SHA-256 against the release's
`SHA256SUMS`. If the checksum doesn't match, they install nothing. The binary goes into
`~/.local/bin` (Windows: `%LOCALAPPDATA%\Programs\agentlens`, which is added to your user PATH).
No admin rights are needed. Options are set through environment variables: `AGENTLENS_VERSION`,
`AGENTLENS_INSTALL_DIR`, and `AGENTLENS_NO_MODIFY_PATH=1` (Windows only). See the script headers.

You can also download an archive from GitHub Releases yourself and check it with
`sha256sum -c SHA256SUMS --ignore-missing`.

Release builds: macOS (arm64, x64), Linux (x64, arm64; static musl), Windows (x64). The binaries
aren't code-signed yet.

## Commands

| Command | What it does |
|---|---|
| `agentlens scan` | Scan this machine and print a report. No network access. |
| `agentlens scan --json` | Print the redacted snapshot (schema v1) as JSON. |
| `agentlens scan --dry-run` | Print exactly what an upload would contain, without uploading. |
| `agentlens scan --roots <dirs…> --depth N` | Where to look for project configs (default: your home directory, depth 4, so results don't depend on where you run it). |
| `agentlens scan --no-projects` | Only scan user-level and system-level config files. |
| `agentlens scan --summary [--json]` | Print only counts: tools, MCP servers, and findings per rule and severity. No paths, names, hostnames or fingerprints, so it is safe to share. |
| `agentlens scan --version-check` | Also run `<tool> --version` for tools on PATH. This is off by default (see below). |
| `agentlens login --token <T> [--server <url>]` | Enroll this machine with a token from the dashboard. The token is checked against the server, then stored with mode 0600 in the state directory. Plain `http://` is accepted only for localhost (development). |
| `agentlens scan --upload` | Scan, print the counts-only summary, then upload the redacted snapshot. On success it prints "Uploaded to <org>". |
| `agentlens logout` | Remove the stored token. Scans stay local afterwards. |
| `agentlens version` | Print the version. |

`schedule install|remove` is reserved: it prints a message and exits with code 2.

Upload errors explain what to do:
- not logged in
- invalid or revoked token
- server unreachable
- snapshot rejected (unsupported schema version or invalid snapshot)
- too large
- rate limited

## What it looks at

All locations live in [`registry.toml`](registry.toml). Each entry is either marked with the date
it was checked against the tool's official docs, or marked `verified = false`.

| Tool | User / system files | Project files |
|---|---|---|
| Claude Code | `~/.claude/settings.json`, `~/.claude.json` (only `mcpServers` and `projects.*.mcpServers` are read), managed `managed-settings.json`, `managed-settings.d/*.json`, `managed-mcp.json` | `.mcp.json`, `.claude/settings.json`, `.claude/settings.local.json` |
| Claude Desktop | `claude_desktop_config.json` (macOS, Windows, Linux) | |
| Cursor *(unverified)* | `~/.cursor/mcp.json` | `.cursor/mcp.json` |
| VS Code | user-profile `mcp.json` and `settings.json` *(unverified)* | `.vscode/mcp.json` |
| GitHub Copilot | `~/.copilot/mcp-config.json` | `.mcp.json` |
| Windsurf *(unverified)* | `~/.codeium/windsurf/mcp_config.json` | |
| Codex CLI | `~/.codex/config.toml`, `~/.codex/*.config.toml` | `.codex/config.toml` |
| Gemini CLI | `~/.gemini/settings.json`, system `settings.json` / `system-defaults.json` | `.gemini/settings.json` |

Project discovery walks the given roots up to depth 4. It skips hidden directories,
`node_modules`, `.git`, `target`, `dist`, `build`, `vendor`, `Library` and `AppData`, and it doesn't
follow symlinks.

A tool counts as **installed** if its binary is on `PATH` or a known app or extension folder
exists, such as `Cursor.app` or `~/.vscode/extensions/anthropic.claude-code-*`.

VS Code counts as an **AI tool** only when an AI extension is installed: Copilot, Claude Code,
Codex (`openai.chatgpt`), Gemini Code Assist, Amazon Q, Continue, Cline, Roo, Kilo, Cody,
Codeium or Tabnine. The list is in `registry.toml`. Otherwise VS Code is listed under
**Editors** and isn't counted in the headline or in `--summary`'s AI-tool count. Snapshot agents
carry `category` (`ai_tool` | `editor`) and `ai_extensions`.

Only Claude Code, Codex CLI and Gemini CLI have a permission model the collector reads. Every
other tool reports `permission_mode: "not_applicable"`, shown as `-` in the report.

VS Code and GitHub Copilot are reported as two separate tools:
- **VS Code** is installed if `code` is on PATH, a standard install folder exists
  (`/usr/share/code`, `/snap/code`, Flatpak, `Visual Studio Code.app`,
  `%LOCALAPPDATA%\Programs\Microsoft VS Code`), or `~/.vscode/extensions` exists.
- **GitHub Copilot** is installed only if a `github.copilot*` extension folder exists or the
  standalone `copilot` CLI is on PATH. VS Code by itself is not Copilot, and the `copilot-shim`
  that VS Code puts on PATH doesn't count.

**Versions are read from files; no third-party binary is executed:**
- extension folder names (`anthropic.claude-code-2.1.335-linux-x64`)
- version folders in an install path (Claude Code's native installer `versions/<ver>`, Homebrew
  `Cellar/<tool>/<ver>`)
- the npm `package.json` of global installs
- macOS `Info.plist`

`--version-check` additionally runs `<tool> --version` with a 3 s timeout.

In the terminal report, findings that are identical except for the tool (for example, a shared
`.mcp.json` read by both Claude Code and Copilot) are shown on one line that lists the tools. The
JSON snapshot keeps one entry per tool.

## Findings

| Rule | Severity | Fires when |
|---|---|---|
| `SECRET_IN_AGENT_CONFIG` | critical | A config value contains a known secret format (Anthropic, OpenAI, GitHub, Slack, AWS, Stripe, Google, DB URLs with a password, PEM private keys, JWTs, bearer tokens), or a high-entropy value is stored under a `*_KEY` / `*_TOKEN` / `*_SECRET` / `*PASSWORD*` key |
| `AUTO_APPROVE_MODE` | high / medium / info | Permission prompts are skipped. **High:** Claude Code `bypassPermissions`; Codex `approval_policy = "never"` with `danger-full-access`; Gemini `trust: true` on an MCP server. **Medium:** Claude Code `auto` (classifier); Codex `never` inside a `workspace-write` or `read-only` sandbox. **Info, with note "unverified setting name":** VS Code `chat.tools.autoApprove` / `chat.tools.global.autoApprove` |
| `BROAD_SHELL_PERMISSION` | high | Allow rules permit every shell command: `Bash`, `Bash(*)`, or Gemini `run_shell_command` |
| `PROJECT_MCP_AUTO_ENABLED` | high | Claude Code `enableAllProjectMcpServers: true` |
| `UNPINNED_MCP_PACKAGE` | medium | MCP server run via `npx`/`uvx`/`pipx`/`bunx`/`pnpm dlx`… without an exact version |
| `REMOTE_MCP_UNKNOWN_HOST` | medium | HTTP/SSE MCP server on a host outside the built-in publisher list (localhost is ignored). On generic hosting platforms such as `*.run.app`, `*.vercel.app`, `*.workers.dev`, `*.railway.app`, `*.fly.dev` or `*.onrender.com`, the `note` names the platform, e.g. "Hosted on Google Cloud Run (self-hosted or third-party)" |
| `MCP_FROM_LOCAL_PATH` | low | MCP server runs a local script or binary |
| `PERSONAL_ACCOUNT` | medium | Only where a personal sign-in can be detected reliably. No tool documents such a signal yet, so this release always reports `account_type: "unknown"` |

Claude Code `dontAsk` mode auto-*denies* anything not pre-approved. It is reported as
`permission_mode: "restricted"` and does not produce a finding. If a managed policy sets
`disableBypassPermissionsMode: "disable"`, any `bypassPermissions` setting in that tool's other
files is ignored.

## Privacy

What leaves your machine (only with an explicit upload, which isn't available in this release)
is exactly what `agentlens scan --dry-run` prints. In particular:

- **No secret values.** A detected secret appears only as `{type, file, key_path, fingerprint}`.
  The fingerprint is `HMAC-SHA256(install_key, secret)` truncated to 12 hex characters. The
  `install_key` is random, created on first run, stored locally with mode 0600, and never
  uploaded.
- **No file contents, prompts or source code.** From `~/.claude.json`, only MCP server entries
  are read.
- **MCP `env` blocks become variable names only.** Credentials in URLs become `***@`, token-like
  query parameters and secret-looking arguments become `***`, and your home directory becomes `~`.
- **Project paths are hashed** with the install key. File paths are shown relative to `~`,
  `%APPDATA%` or `{project}`.
- **Your git email (`user_hint`) is only included once the device is enrolled** in an
  organization with `agentlens login`. Until then it is `null` in `--json` and `--dry-run`, and
  `git` isn't even run. `--summary` never includes it. When it is included, `--dry-run` says so:
  "Includes your git email so your team can identify this device."

Local state is stored in `$XDG_CONFIG_HOME/agentlens/` or the platform's config directory:
- `state.json` holds the device id and install key.
- `enrollment.json` holds the token and server URL, only after `login`.

Both files have mode 0600. Override the location with `AGENTLENS_STATE_DIR`.

### No network access

The collector is a Cargo workspace with two crates:

- **`crates/agentlens-core`** contains all scanning, rules, redaction and the snapshot model. It
  has **no networking code**: no HTTP, socket, TLS or async-runtime crate is in its dependency
  graph. This is enforced by [`crates/agentlens-core/deny.toml`](crates/agentlens-core/deny.toml)
  (`cargo deny` in CI) and by `crates/agentlens-core/tests/no_network_deps.rs`.
- **`crates/agentlens`** is the CLI. It adds the HTTP client (`ureq` with rustls) used only by
  `login` and `scan --upload`.

A plain `agentlens scan` (and `--json`, `--dry-run`, `--summary`) makes no network calls, even on an
enrolled machine. On Linux, `crates/agentlens/tests/no_network.rs` proves this by running scans
inside an empty network namespace and under `strace`.

The collector executes nothing by default. The only exceptions:
- `git config --global user.email`, only on enrolled devices
- `<tool> --version`, when you pass `--version-check`

## Development

```
cargo test --workspace            # unit + fixture + CLI + login/upload + no-network tests
cargo clippy --workspace --all-targets -- -D warnings
cargo deny --manifest-path crates/agentlens-core/Cargo.toml --config crates/agentlens-core/deny.toml check bans
cargo deny --workspace --config deny.toml check licenses sources bans
```

- `tests/fixtures/os/{linux,macos,windows}` hold fake machines. `Env::fixture` scans them on any
  host OS.
- `tests/fixtures/rules/cases.toml` is the rule table. Every rule needs at least one positive and
  one negative case, and the test fails otherwise.
- The snapshot schema lives in [`schema/snapshot.v1.schema.json`](schema/snapshot.v1.schema.json).
  Every fixture snapshot is validated against it.
  [`schema/hosting-providers.json`](schema/hosting-providers.json) must match `registry.toml`,
  and a test enforces that.

## License

MIT. See [LICENSE](LICENSE).
