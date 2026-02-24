# Security Model

DK SafeShell is designed to minimize the attack surface of Claude Desktop's interaction with macOS. This document describes the security architecture, protections in place, residual risks, and how to report vulnerabilities.

## Security Architecture

### Defense in Depth

DK SafeShell uses multiple overlapping security layers. No single layer is relied upon exclusively.

**Layer 1 — No Free-Form Execution**
AppleScript commands are not composed from user input. Each AppleScript tool uses a hardcoded template. The only user-supplied data is inserted via `escapeAppleScript()` which strips all backslashes and double-quotes. There is no `do shell script` anywhere in the codebase.

**Layer 2 — Command Allow-List**
Terminal commands must match an explicit allow-list. The allow-list is a static Set checked before any execution occurs. If a command is not in the set, execution is rejected without any dialog.

**Layer 3 — Hard-Block List**
A separate hard-block list catches specifically dangerous commands (`rm`, `curl`, `sudo`, `python`, etc.) and rejects them with a CRITICAL-level audit log entry and a macOS notification to the user.

**Layer 4 — Shell Metacharacter Blocking**
All command arguments are scanned for shell metacharacters (`|`, `;`, `&`, `` ` ``, `$()`, `>`, `<`, `{`, `}`, `\n`). If any are found, the command is rejected. This prevents shell injection even though `execFile` is used instead of `exec`.

**Layer 5 — Sandbox Path Enforcement**
All file operations and terminal execution are confined to `~/claude-workspace/`. Paths are resolved with `path.resolve()` and checked with `startsWith()` to prevent directory traversal.

**Layer 6 — Deep Content Scanning**
File content, clipboard data, and command output are scanned against 20+ regex patterns for sensitive data. Findings are presented in the confirmation dialog.

**Layer 7 — Contextual Threat Scoring**
Pattern matches are weighted using: pattern base weight, co-occurrence boost (related patterns nearby), filename context multiplier (financial file names), and density capping. This reduces false positives from benign numeric sequences.

**Layer 8 — Native Confirmation Dialogs**
Every mutating operation and every operation involving sensitive data requires explicit user approval via macOS `display alert`. The Deny button is always the default action.

**Layer 9 — Sensitive Session Tracking**
When high-value data categories (financial PII, credentials) enter Claude's context, a sensitive session is activated with macOS notifications on start and end. Screenshots during sensitive sessions are escalated to MEDIUM risk.

**Layer 10 — Audit Logging**
All operations are logged to JSON files with timestamps, tool names, arguments, risk levels, user decisions, and sensitive data findings.

### Process Isolation

Terminal commands are executed via `child_process.execFile()`, not `exec()`. This means:
- No shell interpretation of arguments
- No environment variable expansion in arguments
- No command chaining, piping, or redirection
- Arguments are passed as an array, not a string

### Network Isolation

The server makes exactly one type of outgoing network connection: read-only HTTPS GET requests to `registry.npmjs.org` for npm package metadata. This is used exclusively by the package investigation system when dev tools attempt to install packages. No other network connections are made.

## Protections Summary

| Threat | Protection |
|--------|-----------|
| Free-form AppleScript injection | Hardcoded templates only, no `do shell script` |
| Shell injection via arguments | `execFile()` + metacharacter detection |
| Directory traversal | `path.resolve()` + `startsWith()` sandbox check |
| Blocked command execution | Hard-block list with CRITICAL audit + notification |
| Sensitive data exfiltration | Deep content scanning + confirmation dialogs |
| False positive overload | Contextual threat scoring reduces noise |
| Silent operation | Native dialogs for all operations, Deny default |
| Credential theft via clipboard | Clipboard scanning before return to Claude |
| Unrestricted app access | Allow-list with Keychain Access permanently blocked |
| Malicious npm packages | Registry investigation with typosquat detection |
| Dangerous sed -i edits | Flag detection with automatic MEDIUM escalation |
| Unrestricted git operations | Sub-command-aware risk levels (push=HIGH) |
| Process snooping | `top` enforced as `top -l 1` |
| Env variable leakage | `env` output scanned before returning to Claude |

## Residual Risks

The following risks are acknowledged and cannot be fully mitigated by DK SafeShell:

### 1. Dialog Fatigue
Users may develop a habit of clicking "Allow" on all dialogs without reading them. This is inherent to any confirmation-based system.

**Mitigation**: Clear, concise dialog text with risk-level icons. Deny is always the default button. CRITICAL-level operations fire a separate macOS notification.

### 2. Sandbox Symlink Escape
If a symlink inside `~/claude-workspace/` points to a location outside the sandbox, file operations could access external files. The `startsWith()` check applies to the resolved path, but `mv` and `cp` could potentially create such symlinks.

**Mitigation**: `mv` and `cp` are in the allow-list but arguments are path-validated. Consider adding symlink resolution (`fs.realpathSync`) in a future version.

### 3. Information in Command Output
Commands like `ps`, `lsof`, `df`, and `env` can reveal system information (process names, open files, mount points, environment variables). While `env` output is scanned, other diagnostic commands are not content-scanned.

**Mitigation**: Diagnostic commands still require user confirmation via dialog. `env` output is content-scanned. Consider adding output scanning for all diagnostic commands.

### 4. Git Credential Exposure
`git` operations in the sandbox could interact with credential helpers or `.gitconfig`. A `git clone` to a private repo could trigger credential prompts or leak tokens.

**Mitigation**: `git push`, `git clone`, and `git config --global` are flagged as HIGH risk. Consider adding `.git/config` scanning in a future version.

### 5. Node.js eval() in Dependencies
Running `node` or `npm install` could execute arbitrary code in dependencies that use `eval()`, `child_process`, or network calls.

**Mitigation**: Package investigation system checks npm registry metadata. Static analysis scans Node scripts for dangerous patterns. Install scripts are flagged. However, deeply obfuscated malicious code may evade static analysis.

### 6. Screenshot Content
Screenshots capture the entire screen and may contain sensitive data from other applications. The image data is saved locally and NOT sent to Claude, but it persists on disk.

**Mitigation**: Screenshots during sensitive sessions require MEDIUM-risk confirmation. Files are saved to a known location (`~/claude-workspace/screenshots/`) for easy review and cleanup.

### 7. Makefile Execution
`make` executes recipes from a Makefile which can contain arbitrary shell commands. Static analysis scans for known blocked commands but cannot catch all obfuscated patterns.

**Mitigation**: Makefile static analysis scans recipes for blocked commands. `make` is flagged as MEDIUM risk. The user sees the risk advisory in the dialog.

### 8. Clipboard Timing
Between reading the clipboard and displaying the confirmation dialog, the clipboard contents could change. The scanned content and the returned content could differ.

**Mitigation**: The scan and read happen in the same synchronous operation. The timing window is very small (milliseconds) and requires adversarial local process activity.

### 9. Pattern Evasion
Sensitive data that is encoded, encrypted, split across lines, or formatted unusually may evade the pattern library.

**Mitigation**: The pattern library covers 20+ categories with contextual scoring. However, no regex-based system is 100% comprehensive. Regular pattern library updates are recommended.

### 10. Audit Log Tampering
Audit logs are plain JSON files writable by the user. A compromised process running as the same user could modify or delete log entries.

**Mitigation**: Logs are append-only in normal operation. Consider log rotation with cryptographic signatures in a future version.

## Recommendations for Ongoing Use

1. **Review audit logs periodically**: Check `~/.osascript-safe/audit.log` and `terminal-audit.log` for unexpected operations or patterns.
2. **Clean screenshots**: Periodically review and delete screenshots in `~/claude-workspace/screenshots/`.
3. **Update the pattern library**: As new credential formats emerge (new cloud providers, new token formats), add patterns to the `PATTERNS` array.
4. **Monitor sandbox size**: `~/claude-workspace/` will accumulate files over time. Review and clean periodically.
5. **Watch for dialog fatigue**: If you find yourself always clicking Allow, take a moment to read the dialog contents.

## Vulnerability Reporting

If you discover a security vulnerability in DK SafeShell, please report it responsibly:

1. **Do NOT open a public GitHub issue for security vulnerabilities.**
2. Email security concerns to the repository maintainer via the contact information in the GitHub profile.
3. Include a description of the vulnerability, steps to reproduce, and potential impact.
4. Allow up to 72 hours for an initial response.

## Scope

DK SafeShell protects against Claude Desktop issuing unintended or malicious system commands. It does NOT protect against:

- Compromised Node.js runtime
- Kernel-level exploits
- Physical access attacks
- Social engineering the user into clicking Allow on a dangerous operation
- Malicious MCP clients that bypass the confirmation dialog mechanism
