# DK SafeShell

**DigitalKredit (DK) SafeShell** — Sandboxed shell and AppleScript execution for Claude Desktop.

DK SafeShell is a hardened MCP (Model Context Protocol) server that gives Claude Desktop controlled access to macOS system features and terminal commands while protecting your sensitive data through multiple security layers.

## Why DK SafeShell?

Claude Desktop can be incredibly useful for file management, development workflows, and system automation — but unrestricted access to your shell and AppleScript engine is a security risk. DK SafeShell provides 16 tightly scoped tools with:

- Every operation gated by a native macOS confirmation dialog (Deny is always the default)
- All terminal commands sandboxed to `~/claude-workspace/`
- Deep content scanning for SSNs, bank accounts, API keys, private keys, and 20+ other sensitive data patterns
- No free-form AppleScript — only predefined safe templates
- No shell metacharacters — no pipes, redirects, subshells, or command chaining
- Hard-blocked dangerous commands: `rm`, `curl`, `wget`, `ssh`, `sudo`, `python`, and more
- Comprehensive JSON audit logging of every operation

## Requirements

- macOS (required — uses AppleScript and `screencapture`)
- Node.js >= 18.0.0
- Claude Desktop with DXT/MCPB support

## Installation

### From DXT/MCPB Package

1. Download the latest `dk-safeshell.dxt` from [Releases](https://github.com/digitalkredit/dk-safeshell/releases)
2. Double-click to install in Claude Desktop
3. Restart Claude Desktop

### Manual Installation

1. Clone the repository:

```bash
git clone https://github.com/digitalkredit/dk-safeshell.git
cd dk-safeshell
```

2. Install dependencies:

```bash
npm install
```

3. Add to your Claude Desktop config (`~/Library/Application Support/Claude/claude_desktop_config.json`):

```json
{
  "mcpServers": {
    "dk-safeshell": {
      "command": "node",
      "args": ["/absolute/path/to/dk-safeshell/server/index.js"]
    }
  }
}
```

4. Restart Claude Desktop.

## Tools Reference

### AppleScript Tools

| Tool | Description | Risk |
|------|-------------|------|
| `dk_get_frontmost_app` | Get the name of the active application | LOW |
| `dk_get_clipboard` | Read clipboard (scanned for sensitive data) | LOW-HIGH |
| `dk_set_clipboard` | Set clipboard text | MEDIUM |
| `dk_send_notification` | Send a macOS notification | LOW |
| `dk_get_volume` | Get system volume level | LOW |
| `dk_set_volume` | Set system volume (0-100) | LOW |
| `dk_open_url` | Open an HTTPS URL in default browser | MEDIUM |
| `dk_list_running_apps` | List all running applications | LOW |
| `dk_activate_app` | Bring an app to the foreground (allow-list only) | LOW |
| `dk_get_datetime` | Get current date and time | LOW |
| `dk_show_dialog` | Display a dialog and get user text input | LOW |
| `dk_screenshot` | Take a screenshot (saved locally, NOT sent to Claude) | LOW-MEDIUM |

### Terminal & File Tools

| Tool | Description | Risk |
|------|-------------|------|
| `dk_terminal` | Execute a sandboxed terminal command | LOW-HIGH |
| `dk_read_file` | Read a file (scanned for sensitive data) | LOW-HIGH |
| `dk_write_file` | Write text or binary content to a file | MEDIUM-HIGH |
| `dk_append_file` | Append text to an existing file | MEDIUM-HIGH |

## Sandbox Directory

All terminal commands and file operations are confined to `~/claude-workspace/`. This directory is created automatically on first launch. The server will reject any path that resolves outside this directory.

## Allowed Terminal Commands

Commands are organized into categories:

- **Read**: `ls`, `cat`, `head`, `tail`, `find`, `grep`, `wc`, `file`, `stat`, `du`, `diff`, `md5`, `shasum`
- **Write**: `mkdir`, `touch`, `cp`, `mv`
- **Dev**: `node`, `npm`, `npx`, `yarn`, `pnpm`, `git`, `make`, `xcodebuild`
- **Text**: `awk`, `sed`, `sort`, `uniq`, `cut`, `tr`, `jq`
- **Diagnostic**: `ps`, `lsof`, `df`, `pwd`, `date`, `which`, `env`, `top` (enforced as `top -l 1`)

## Hard-Blocked Commands

The following are permanently rejected regardless of arguments: `rm`, `rmdir`, `curl`, `wget`, `ssh`, `scp`, `rsync`, `python`, `python3`, `ruby`, `perl`, `php`, `sudo`, `su`, `chmod`, `chown`, `open`, `pbcopy`, `osascript`, `eval`, `exec`, `bash`, `sh`, `zsh`.

## Sensitive Data Detection

DK SafeShell scans all file content, clipboard data, and command output for 20+ categories of sensitive data including:

- Social Security Numbers, EINs, ITINs
- Bank account and routing numbers
- Credit/debit card numbers (Luhn-validated)
- AWS access keys, Stripe keys, GitHub tokens
- RSA/EC private keys, PGP private blocks
- Database connection strings (PostgreSQL, MySQL, MongoDB, Redis)
- JSON Web Tokens
- 1Password vault references
- `.env` file patterns

Detection uses a hybrid contextual threat scoring system that factors in pattern match strength, co-occurrence of related patterns, filename context (financial file names boost scores), and match density.

## Confirmation Dialogs

Every operation shows a native macOS `display alert` dialog with:

- Risk level icon (LOW/MEDIUM/HIGH/CRITICAL)
- What the command does
- What Claude will see
- Any sensitive data findings
- Potential misuse notes
- **Deny is always the default button** — you must explicitly click Allow

## App Activation Allow-List

Only approved applications can be activated. Categories include browsers, development tools, productivity apps, media apps, communication tools, system utilities, and Apple built-in apps. Keychain Access is permanently blocked. 1Password can be activated but no arguments or output reading is permitted.

## Audit Logs

Two JSON audit logs are maintained at `~/.osascript-safe/`:

- `audit.log` — all AppleScript tool operations
- `terminal-audit.log` — all terminal and file operations

Each entry records timestamp, tool name, arguments, risk level, user decision (allowed/denied/auto_rejected), sensitive data findings, and a result preview.

## npm Package Investigation

When installing packages via `npm`, `npx`, `yarn`, or `pnpm`, DK SafeShell queries the npm registry to check:

- Package existence and age (flagged if < 30 days old)
- Maintainer count (flagged if single maintainer)
- Presence of install scripts (preinstall, postinstall, etc.)
- Typosquat similarity to top 50 popular packages

This is the only outgoing network connection the server makes (read-only HTTPS to `registry.npmjs.org`).

## Building a DXT Package

```bash
# From the project root
zip -r dk-safeshell.dxt manifest.json server/ package.json node_modules/ -x "node_modules/.package-lock.json"
```

Rename to `.mcpb` if targeting the newer MCPB format.

## License

MIT License. See [LICENSE](LICENSE) for details.

## Security

See [SECURITY.md](SECURITY.md) for the full security model, residual risks, and vulnerability reporting instructions.

## Author

Built by [DigitalKredit](https://github.com/digitalkredit).
