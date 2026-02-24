# Changelog

All notable changes to DK SafeShell will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/) and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] - 2026-02-24

### Added

- 16 hardened MCP tools for macOS interaction via Claude Desktop
- AppleScript tools: get frontmost app, clipboard read/write, notifications, volume control, URL opening, app activation, date/time, dialogs, screenshots
- Sandboxed terminal execution in ~/claude-workspace/ with command allow-list
- File read/write/append tools with Node-native implementation (no shell redirection)
- Binary file support via base64 encoding in dk_write_file
- Deep content scanning for sensitive data (SSN, EIN, bank accounts, credit cards, API keys, private keys, JWTs, database connection strings, 1Password references)
- Hybrid contextual threat scoring: pattern weight x context boost x filename multiplier x density capping
- Native macOS confirmation dialogs for all operations (Deny is always the default button)
- App activation allow-list with 30+ approved applications across 7 categories
- Hard-blocked apps: Keychain Access and financial applications
- 1Password special handling: activation only, no arguments or output reading
- Terminal command allow-list organized into read, write, dev, text, and diagnostic categories
- Hard-blocked terminal commands: rm, rmdir, curl, wget, ssh, scp, rsync, python, python3, ruby, perl, php, sudo, su, chmod, chown, open, pbcopy, osascript, eval, exec, bash, sh, zsh
- Shell metacharacter detection and blocking (|, ;, &, `, $, >, <, etc.)
- sed -i flag detection with automatic risk escalation to MEDIUM
- top enforced as exactly "top -l 1"
- env output scanning through content scanner
- Git sub-command-aware risk levels (status/log=LOW, add/commit=MEDIUM, push/clone/config --global=HIGH)
- Dev tool risk advisory system with descriptions per command
- npm package investigation via controlled HTTPS to registry.npmjs.org
- Typosquat detection using Levenshtein distance against top 50 packages
- Package age, install script, and maintainer count analysis
- Static analysis of Node scripts (dangerous requires/globals)
- Makefile analysis (scan recipes for blocked commands)
- Sensitive session tracking with macOS notifications on start/end
- Dual JSON audit logging: audit.log (AppleScript) and terminal-audit.log (terminal/file)
- Graceful shutdown with sensitive session cleanup
- DXT/MCPB manifest for Claude Desktop installation
