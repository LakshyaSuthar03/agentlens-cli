# AgentLens collector

`agentlens` is a small open-source (MIT) command-line tool that finds the AI coding agents on a
machine, the MCP servers connected to them, and risky settings such as plain-text secrets or
auto-approve modes.

It works **fully offline**. `agentlens scan` reads local config files, prints a report, and sends
nothing anywhere.

```
$ agentlens scan
AgentLens scan · 3 AI tools · 11 MCP servers · 5 findings

CRITICAL  Secret in agent config             cursor          ~/.cursor/mcp.json  mcpServers.postgres.env.DATABASE_URL (postgres connection string)
HIGH      Auto-approve mode enabled          claude_code     ~/.claude/settings.json  defaultMode = bypassPermissions
MEDIUM    Unpinned MCP package               claude_desktop  ~/.config/Claude/claude_desktop_config.json  "filesystem" → npx -y @modelcontextprotocol/server-filesystem
...
Nothing was uploaded. Run `agentlens scan --dry-run` to see what an upload would contain.
```

## Commands

| Command | What it does |
|---|---|
| `agentlens scan` | Scan this machine and print a report. No network access. |
| `agentlens scan --json` | Print the redacted snapshot (schema v1) as JSON. |
| `agentlens scan --dry-run` | Print exactly what an upload would contain, without uploading. |
| `agentlens scan --roots <dirs…> --depth N` | Where to look for project configs (default: the current directory, depth 4). |
| `agentlens scan --no-projects` | Only scan user-level and system-level config files. |
| `agentlens scan --summary [--json]` | Print only counts: tools, MCP servers, and findings per rule and severity. No paths, names, hostnames or fingerprints, so it is safe to share. |
| `agentlens scan --version-check` | Also run `<tool> --version` for tools on PATH. This is off by default (see below). |
| `agentlens version` | Print the version. |

`login`, `scan --upload` and `schedule install|remove` are reserved. In this release they print a
message and exit with code 2 without doing anything.

## What it looks at

All locations live in [`registry.toml`](registry.toml). Each entry is either marked with the date
it was checked against the tool's official docs, or marked `verified = false`.

| Tool | User / system files | Project files |
|---|---|---|
| Claude Code | `~/.claude/settings.json`, `~/.claude.json` (only `mcpServers` and `projects.*.mcpServers` are read), managed `managed-settings.json`, `managed-settings.d/*.json`, `managed-mcp.json` | `.mcp.json`, `.claude/settings.json`, `.claude/settings.local.json` |
| Claude Desktop | `claude_desktop_config.json` (macOS, Windows, Linux) | |
| Cursor *(unverified)* | `~/.cursor/mcp.json` | `.cursor/mcp.json` |
| VS Code / Copilot | `~/.copilot/mcp-config.json`; user-profile `mcp.json` and `settings.json` *(unverified)* | `.mcp.json`, `.vscode/mcp.json` |
| Windsurf *(unverified)* | `~/.codeium/windsurf/mcp_config.json` | |
| Codex CLI | `~/.codex/config.toml`, `~/.codex/*.config.toml` | `.codex/config.toml` |
| Gemini CLI | `~/.gemini/settings.json`, system `settings.json` / `system-defaults.json` | `.gemini/settings.json` |

Project discovery walks the given roots up to depth 4. It skips hidden directories,
`node_modules`, `.git`, `target`, `dist`, `build`, `vendor`, `Library` and `AppData`, and it doesn't
follow symlinks.

A tool counts as **installed** if its binary is on `PATH` or a known app or extension folder
exists, such as `Cursor.app` or `~/.vscode/extensions/anthropic.claude-code-*`. For Copilot the
signal is the `github.copilot*` extension folder or the standalone `copilot` CLI. The `code`
binary doesn't count, and neither does the `copilot-shim` that VS Code puts on PATH.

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
| `REMOTE_MCP_UNKNOWN_HOST` | medium | HTTP/SSE MCP server on a host outside the built-in publisher list (localhost is ignored) |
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
- `user_hint` is your `git config --global user.email`, if set. It lets the dashboard link a
  device to a person.

Local state (device id and install key) is stored in `$XDG_CONFIG_HOME/agentlens/state.json` or
the platform's config directory. Override the location with `AGENTLENS_STATE_DIR`.

### No network access

The binary has no networking code. No HTTP, socket, TLS or async-runtime crate is in its
dependency graph. This is enforced by the `[bans]` list in [`deny.toml`](deny.toml) (`cargo deny`
in CI) and by `tests/no_network.rs`. On Linux the tests also run a scan inside an empty network
namespace and under `strace`.

The collector executes nothing by default. The only exceptions:
- `git config --global user.email`, which fills `user_hint`
- `<tool> --version`, when you pass `--version-check`

## Development

```
cargo test                        # unit + fixture + CLI + no-network tests
cargo clippy --all-targets -- -D warnings
cargo deny check                  # needs cargo-deny
```

- `tests/fixtures/os/{linux,macos,windows}` hold fake machines. `Env::fixture` scans them on any
  host OS.
- `tests/fixtures/rules/cases.toml` is the rule table. Every rule needs at least one positive and
  one negative case, and the test fails otherwise.
- The snapshot schema lives in [`../packages/schema/snapshot.v1.schema.json`](../packages/schema/snapshot.v1.schema.json).
  Every fixture snapshot is validated against it.

## License

MIT. See [LICENSE](LICENSE).
