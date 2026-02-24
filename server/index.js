#!/usr/bin/env node
/**
 * DK SafeShell — Hardened MCP Server for Claude Desktop
 * DigitalKredit (DK) SafeShell — Sandboxed shell and AppleScript execution for Claude Desktop.
 *
 * Copyright (c) 2026 DigitalKredit. MIT License.
 *
 * This server provides:
 * - Predefined AppleScript tool templates (no free-form execution)
 * - Sandboxed terminal command execution with allow-lists
 * - Deep content scanning for sensitive data (PII, credentials, secrets)
 * - Contextual threat scoring with hybrid pattern analysis
 * - Native macOS confirmation dialogs for all operations
 * - Sensitive session tracking with notifications
 * - Comprehensive JSON audit logging
 * - Package investigation for npm packages (controlled HTTPS to registry.npmjs.org)
 * - Dev tool risk advisory system with static analysis
 */

import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { z } from "zod";
import { execFile, execFileSync } from "node:child_process";
import { promisify } from "node:util";
import fs from "node:fs";
import path from "node:path";
import https from "node:https";

const execFileAsync = promisify(execFile);

// ============================================================================
// CONSTANTS & CONFIGURATION
// ============================================================================

const SANDBOX_DIR = path.join(process.env.HOME || "/tmp", "claude-workspace");
const SCREENSHOT_DIR = path.join(SANDBOX_DIR, "screenshots");
const CONFIG_DIR = path.join(process.env.HOME || "/tmp", ".osascript-safe");
const AUDIT_LOG = path.join(CONFIG_DIR, "audit.log");
const TERMINAL_AUDIT_LOG = path.join(CONFIG_DIR, "terminal-audit.log");
const TERMINAL_TIMEOUT_MS = 30_000;
const MAX_OUTPUT_BYTES = 1_048_576; // 1MB
const RESULT_PREVIEW_LENGTH = 200;
const NPM_REGISTRY_URL = "https://registry.npmjs.org";

// Ensure directories exist
for (const dir of [SANDBOX_DIR, SCREENSHOT_DIR, CONFIG_DIR]) {
  fs.mkdirSync(dir, { recursive: true });
}

// ============================================================================
// APP ACTIVATION ALLOW-LIST
// ============================================================================

const ALLOWED_APPS = new Set([
  // Productivity
  "Finder", "Calendar", "Reminders", "Notes", "Clock", "Calculator", "Preview", "TextEdit",
  // Dev tools
  "Xcode", "Terminal", "iTerm2", "Visual Studio Code", "Cursor", "Simulator",
  // Browsers (activate only)
  "Safari", "Google Chrome", "Arc", "Firefox",
  // Communication (activate only)
  "Mail", "Messages", "FaceTime", "Slack", "Zoom", "Discord",
  // Media
  "Music", "Podcasts", "QuickTime Player", "IINA",
  // Apple utilities
  "System Preferences", "System Settings", "Activity Monitor", "Console", "Disk Utility", "Script Editor",
  // AI tools
  "Msty", "Claude",
  // Security (activate only, never pass arguments, never read output)
  "1Password",
]);

const NO_ARGS_APPS = new Set(["1Password"]);
const BLOCKED_APPS = new Set(["Keychain Access"]);

// ============================================================================
// TERMINAL COMMAND ALLOW-LIST & CLASSIFICATION
// ============================================================================

const TERMINAL_COMMANDS = {
  // File system read — LOW risk
  read: new Set(["ls", "cat", "head", "tail", "find", "grep", "wc", "file", "stat", "du", "diff", "md5", "shasum"]),
  // File system write — MEDIUM+ risk
  write: new Set(["mkdir", "touch", "cp", "mv"]),
  // Development — risk varies by sub-command (see DEV_TOOL_RISKS)
  dev: new Set(["node", "npm", "npx", "yarn", "pnpm", "git", "make", "xcodebuild"]),
  // Text processing
  text: new Set(["awk", "sed", "sort", "uniq", "cut", "tr", "jq"]),
  // Diagnostics
  diag: new Set(["ps", "lsof", "df", "pwd", "date", "which", "env", "top"]),
};

const ALL_ALLOWED_COMMANDS = new Set([
  ...TERMINAL_COMMANDS.read,
  ...TERMINAL_COMMANDS.write,
  ...TERMINAL_COMMANDS.dev,
  ...TERMINAL_COMMANDS.text,
  ...TERMINAL_COMMANDS.diag,
]);

// Commands that require deep content scanning of their file arguments before execution
const FILE_READ_COMMANDS = new Set(["cat", "head", "tail", "grep", "diff"]);

// Commands that require output scanning after execution
const OUTPUT_SCAN_COMMANDS = new Set(["env"]);

// Permanently hard-blocked commands — CRITICAL rejection, no dialog
const HARD_BLOCKED = new Set([
  "curl", "wget", "ssh", "sftp", "scp", "ftp",
  "python", "python3", "ruby", "perl", "php",
  "bash", "sh", "zsh", "fish", "osascript",
  "sudo", "su", "chmod", "chown", "xattr", "defaults",
  "rm", "ln", "pkill", "kill", "launchctl", "open",
]);

// Shell metacharacters — CRITICAL rejection
const SHELL_METACHAR_PATTERN = /[;&|`]|\$\(|\$\{|>>?|<|\.\.|\0|\n|\r/;
const TILDE_PATTERN = /~/;

// ============================================================================
// DEV TOOL RISK ADVISORY
// ============================================================================

const DEV_TOOL_RISKS = {
  node: {
    default_risk: "HIGH",
    description: "Node.js can execute arbitrary JavaScript including file I/O, network requests, and child process spawning. The sandbox directory restriction does not apply to code executed by Node.",
    scan_script: true,
    dangerous_requires: ["child_process", "net", "http", "https", "dgram", "tls", "dns", "cluster"],
    dangerous_globals: ["fetch(", "XMLHttpRequest", "eval(", "Function(", "require(\"child_process", "require('child_process", "execSync", "spawnSync"],
  },
  npm: {
    subcommands: {
      install: { risk: "HIGH", description: "Downloads packages from the internet and may execute postinstall scripts that can run arbitrary code." },
      ci: { risk: "HIGH", description: "Clean install — downloads all packages and runs install scripts." },
      run: { risk: "MEDIUM", description: "Runs a script defined in package.json which can execute arbitrary commands." },
      test: { risk: "MEDIUM", description: "Runs the test script from package.json." },
      start: { risk: "MEDIUM", description: "Runs the start script from package.json." },
      init: { risk: "LOW", description: "Creates a new package.json file." },
      list: { risk: "LOW", description: "Lists installed packages." },
      view: { risk: "LOW", description: "Shows package metadata from the registry." },
      audit: { risk: "LOW", description: "Checks for known vulnerabilities." },
      outdated: { risk: "LOW", description: "Checks for outdated packages." },
    },
    default_risk: "MEDIUM",
    default_description: "npm command — may interact with the npm registry or execute scripts.",
  },
  npx: {
    default_risk: "HIGH",
    description: "Downloads and immediately executes a package from npm. The executed code has full system access.",
    investigate_package: true,
  },
  yarn: {
    subcommands: {
      add: { risk: "HIGH", description: "Downloads packages from the internet and may execute postinstall scripts." },
      install: { risk: "HIGH", description: "Downloads all packages and runs install scripts." },
      run: { risk: "MEDIUM", description: "Runs a script defined in package.json." },
      list: { risk: "LOW", description: "Lists installed packages." },
      info: { risk: "LOW", description: "Shows package metadata." },
      why: { risk: "LOW", description: "Explains why a package is installed." },
    },
    default_risk: "MEDIUM",
    default_description: "yarn command — may interact with the npm registry or execute scripts.",
  },
  pnpm: {
    subcommands: {
      add: { risk: "HIGH", description: "Downloads packages from the internet and may execute postinstall scripts." },
      install: { risk: "HIGH", description: "Downloads all packages and runs install scripts." },
      run: { risk: "MEDIUM", description: "Runs a script defined in package.json." },
      list: { risk: "LOW", description: "Lists installed packages." },
    },
    default_risk: "MEDIUM",
    default_description: "pnpm command — may interact with the npm registry or execute scripts.",
  },
  git: {
    subcommands: {
      status: { risk: "LOW", description: "Shows working tree status." },
      log: { risk: "LOW", description: "Shows commit log." },
      diff: { risk: "LOW", description: "Shows changes between commits." },
      branch: { risk: "LOW", description: "Lists or manages branches." },
      show: { risk: "LOW", description: "Shows commit details." },
      tag: { risk: "LOW", description: "Lists or manages tags." },
      stash: { risk: "LOW", description: "Stashes changes temporarily." },
      add: { risk: "MEDIUM", description: "Stages changes for commit." },
      commit: { risk: "MEDIUM", description: "Creates a new commit." },
      checkout: { risk: "MEDIUM", description: "Switches branches or restores files." },
      merge: { risk: "MEDIUM", description: "Merges branches." },
      rebase: { risk: "MEDIUM", description: "Rebases commits." },
      reset: { risk: "MEDIUM", description: "Resets HEAD to a specified state. May discard changes." },
      clone: { risk: "HIGH", description: "Downloads a repository from a remote server — makes a network connection." },
      push: { risk: "HIGH", description: "Uploads local commits to a remote server — makes a network connection and may expose code." },
      pull: { risk: "HIGH", description: "Downloads and merges remote changes — makes a network connection." },
      fetch: { risk: "HIGH", description: "Downloads remote refs — makes a network connection." },
      remote: { risk: "HIGH", description: "Manages remote repository connections." },
      config: { risk: "HIGH", description: "Modifies git configuration. With --global, writes to ~/.gitconfig outside the sandbox." },
    },
    default_risk: "MEDIUM",
    default_description: "git command — local repository operation.",
  },
  make: {
    default_risk: "HIGH",
    description: "Executes targets from a Makefile which can contain arbitrary shell commands, including commands not on the allow-list.",
    scan_makefile: true,
  },
  xcodebuild: {
    default_risk: "HIGH",
    description: "Build phases in the Xcode project can execute arbitrary shell scripts.",
  },
};

// ============================================================================
// SENSITIVE DATA PATTERN LIBRARY
// ============================================================================

const PATTERNS = [
  // Social Security Numbers
  { regex: /\b\d{3}-\d{2}-\d{4}\b/g, label: "Social Security Number detected", weight: 10, category: "ssn" },
  { regex: /\b\d{9}\b/g, label: "Possible unformatted SSN detected (9-digit sequence)", weight: 2, category: "ssn",
    contextBoost: [/social/i, /ssn/i, /ss#/i, /soc\s*sec/i] },
  // EIN
  { regex: /\b\d{2}-\d{7}\b/g, label: "Employer Identification Number (EIN) detected", weight: 8, category: "ein",
    contextBoost: [/ein/i, /employer/i, /federal/i, /tax\s*id/i] },
  // Bank / Routing
  { regex: /routing\s*(?:number|#|no\.?)[:\s]*\d{9}/gi, label: "Bank routing number detected", weight: 10, category: "bank" },
  { regex: /account\s*(?:number|#|no\.?)[:\s]*\d+/gi, label: "Bank account number detected", weight: 10, category: "bank" },
  { regex: /\b\d{10,17}\b/g, label: "Possible bank account number detected (10-17 digit sequence)", weight: 1, category: "bank",
    contextBoost: [/account/i, /routing/i, /bank/i, /checking/i, /savings/i, /deposit/i] },
  // Credit / Debit Cards
  { regex: /\b4[0-9]{12}(?:[0-9]{3})?\b/g, label: "Visa card number detected", weight: 10, category: "card" },
  { regex: /\b5[1-5][0-9]{14}\b/g, label: "Mastercard number detected", weight: 10, category: "card" },
  { regex: /\b3[47][0-9]{13}\b/g, label: "Amex card number detected", weight: 10, category: "card" },
  // 1Password
  { regex: /op:\/\//g, label: "1Password secret reference detected — vault item about to be exposed to Claude", weight: 10, category: "1password" },
  { regex: /@1password\.com/gi, label: "1Password account identifier detected", weight: 8, category: "1password" },
  // Keychain
  { regex: /~\/Library\/Keychains/g, label: "macOS Keychain file path detected", weight: 10, category: "keychain" },
  { regex: /SecKeychainItem|kSecClass/g, label: "Keychain data structure detected", weight: 10, category: "keychain" },
  // AWS
  { regex: /AKIA[A-Z0-9]{16}/g, label: "AWS Access Key ID detected", weight: 10, category: "aws" },
  { regex: /(?<![A-Za-z0-9])[A-Za-z0-9/+=]{40}(?![A-Za-z0-9/+=])/g, label: "Possible AWS Secret Access Key detected (40-char high-entropy string)", weight: 3, category: "aws",
    contextBoost: [/aws/i, /secret/i, /access.*key/i] },
  // Stripe / Payment
  { regex: /sk_live_[A-Za-z0-9]+/g, label: "Stripe live secret key detected — provides full payment account access", weight: 10, category: "stripe" },
  { regex: /sk_test_[A-Za-z0-9]+/g, label: "Stripe test secret key detected", weight: 7, category: "stripe" },
  // Private Keys / Certificates
  { regex: /-----BEGIN.*PRIVATE KEY-----/g, label: "Private key detected — exposes cryptographic identity", weight: 10, category: "crypto" },
  { regex: /-----BEGIN CERTIFICATE-----/g, label: "Certificate file detected", weight: 5, category: "crypto" },
  // Database
  { regex: /(?:postgres|mysql|mongodb|redis):\/\/[^\s]+/g, label: "Database connection string with credentials detected", weight: 10, category: "database" },
  // JWT
  { regex: /eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+/g, label: "JWT token detected", weight: 7, category: "jwt" },
  // Generic high-entropy (base64 >40 chars)
  { regex: /(?<![A-Za-z0-9+/=])[A-Za-z0-9+/=]{40,}(?![A-Za-z0-9+/=])/g, label: "High-entropy string detected — possible API key or token", weight: 2, category: "secret",
    contextBoost: [/key/i, /token/i, /secret/i, /password/i, /credential/i, /api/i] },
];

// Financial filename patterns
const FINANCIAL_FILE_PATTERNS = [
  /bank/i, /statement/i, /checking/i, /savings/i, /routing/i,
  /tax/i, /w2/i, /w-2/i, /1099/i, /tax_return/i, /irs/i,
  /social_security/i, /ssn/i, /ein/i, /quickbooks/i, /turbotax/i,
  /financial/i, /accounting/i, /payroll/i,
];
const FINANCIAL_EXTENSIONS = new Set([".ofx", ".qfx", ".qbo"]);

// ============================================================================
// SENSITIVE SESSION TRACKER
// ============================================================================

const sensitiveSession = {
  active: false,
  startTime: null,
  exposedDataTypes: new Set(),
  exposureLog: [],
};

function activateSensitiveSession(dataTypes) {
  if (!sensitiveSession.active) {
    sensitiveSession.active = true;
    sensitiveSession.startTime = new Date().toISOString();
  }
  for (const dt of dataTypes) {
    sensitiveSession.exposedDataTypes.add(dt);
  }
  sensitiveSession.exposureLog.push({
    timestamp: new Date().toISOString(),
    dataTypes: [...dataTypes],
  });

  const typesStr = [...sensitiveSession.exposedDataTypes].join(", ");
  fireNotification(
    "Sensitive Session Active",
    `${typesStr} are now in Claude's context`
  );

  logTerminal({
    type: "sensitive_session_start",
    tool_or_command: "session_tracker",
    args: [],
    risk_level: "HIGH",
    user_decision: "allowed",
    sensitive_data_detected: [...sensitiveSession.exposedDataTypes],
    result_preview: `Sensitive session activated: ${typesStr}`,
  });
}

function endSensitiveSession() {
  if (!sensitiveSession.active) return;
  const typesStr = [...sensitiveSession.exposedDataTypes].join(", ");
  const duration = sensitiveSession.startTime
    ? `${Math.round((Date.now() - new Date(sensitiveSession.startTime).getTime()) / 1000)}s`
    : "unknown";

  fireNotification(
    "Sensitive Session Ended",
    `Consider starting a fresh Claude conversation to clear context containing ${typesStr}`
  );

  logTerminal({
    type: "sensitive_session_end",
    tool_or_command: "session_tracker",
    args: [],
    risk_level: "HIGH",
    user_decision: "allowed",
    sensitive_data_detected: [...sensitiveSession.exposedDataTypes],
    result_preview: `Session ended. Duration: ${duration}. Exposed: ${typesStr}`,
  });

  sensitiveSession.active = false;
  sensitiveSession.startTime = null;
  sensitiveSession.exposedDataTypes.clear();
  sensitiveSession.exposureLog = [];
}

// ============================================================================
// AUDIT LOGGING
// ============================================================================

function logAudit(entry) {
  const record = { timestamp: new Date().toISOString(), ...entry };
  try {
    fs.appendFileSync(AUDIT_LOG, JSON.stringify(record) + "\n");
  } catch { /* silent */ }
}

function logTerminal(entry) {
  const record = { timestamp: new Date().toISOString(), ...entry };
  try {
    fs.appendFileSync(TERMINAL_AUDIT_LOG, JSON.stringify(record) + "\n");
  } catch { /* silent */ }
}

// ============================================================================
// macOS NOTIFICATION HELPER
// ============================================================================

function fireNotification(title, message) {
  try {
    execFileSync("osascript", [
      "-e",
      `display notification "${escapeAppleScript(message)}" with title "${escapeAppleScript(title)}"`,
    ], { timeout: 5000 });
  } catch { /* best effort */ }
}

// ============================================================================
// APPLESCRIPT HELPERS
// ============================================================================

function escapeAppleScript(str) {
  if (typeof str !== "string") return "";
  return str.replace(/\\/g, "\\\\").replace(/"/g, '\\"');
}

async function runAppleScript(script) {
  try {
    const { stdout } = await execFileAsync("osascript", ["-e", script], {
      timeout: 15_000,
      maxBuffer: MAX_OUTPUT_BYTES,
    });
    return stdout.trim();
  } catch (err) {
    throw new Error(`AppleScript execution failed: ${err.message}`);
  }
}

// ============================================================================
// CONFIRMATION DIALOG
// ============================================================================

async function showConfirmationDialog(opts) {
  const {
    command,
    directory = SANDBOX_DIR,
    riskLevel = "LOW",
    whatItDoes = "",
    whatClaudeWillSee = "",
    sensitiveFindings = [],
    misuseNotes = [],
  } = opts;

  const riskIcon = riskLevel === "HIGH" ? "\\ud83d\\udd34 HIGH"
    : riskLevel === "MEDIUM" ? "\\ud83d\\udfe1 MEDIUM"
    : "\\ud83d\\udfe2 LOW";

  let body = `Command: ${command}\\nDirectory: ${directory}\\nRisk Level: ${riskIcon}`;
  body += `\\n\\nWHAT THIS COMMAND DOES:\\n${whatItDoes}`;
  body += `\\n\\nWHAT WILL BE VISIBLE TO CLAUDE:\\n${whatClaudeWillSee}`;

  if (sensitiveFindings.length > 0) {
    body += `\\n\\nSENSITIVE DATA DETECTED IN THIS FILE:`;
    for (const f of sensitiveFindings) {
      body += `\\n  - ${f}`;
    }
    body += `\\n  Claude will have access to this data for the remainder of this conversation`;
  }

  if (misuseNotes.length > 0) {
    body += `\\n\\nPOTENTIAL FOR MISUSE:`;
    for (const n of misuseNotes) {
      body += `\\n  - ${n}`;
    }
  }

  const script = `display alert "Claude wants to execute a command" message "${escapeAppleScript(body)}" as warning buttons {"Allow", "Deny"} default button "Deny" cancel button "Deny"`;

  try {
    const result = await runAppleScript(script);
    return result.includes("Allow");
  } catch {
    // User clicked Deny (cancel) or dialog timed out
    return false;
  }
}

// ============================================================================
// DEEP CONTENT SCANNER
// ============================================================================

function scanContent(content, filePath = "") {
  const findings = [];
  let totalScore = 0;
  const detectedCategories = new Set();

  // Check filename patterns
  const basename = path.basename(filePath).toLowerCase();
  const ext = path.extname(filePath).toLowerCase();

  let fileContextMultiplier = 1;
  if (FINANCIAL_FILE_PATTERNS.some((p) => p.test(filePath))) {
    fileContextMultiplier = 3;
    findings.push({ label: "Financial document detected (by filename/path)", weight: 5, category: "financial_doc" });
    detectedCategories.add("financial_doc");
  }
  if (FINANCIAL_EXTENSIONS.has(ext)) {
    fileContextMultiplier = 3;
    findings.push({ label: `Bank export file detected (${ext})`, weight: 8, category: "financial_doc" });
    detectedCategories.add("financial_doc");
  }
  if (ext === ".pdf" && fileContextMultiplier > 1) {
    findings.push({ label: "PDF in financial document path — possible financial document", weight: 5, category: "financial_doc" });
  }

  // Run pattern matching
  for (const pattern of PATTERNS) {
    // Reset regex lastIndex for global patterns
    pattern.regex.lastIndex = 0;
    const matches = content.match(pattern.regex);
    if (!matches) continue;

    let effectiveWeight = pattern.weight;

    // Apply context boost: check if any boost patterns match nearby
    if (pattern.contextBoost) {
      const hasContext = pattern.contextBoost.some((bp) => bp.test(content));
      if (hasContext) {
        effectiveWeight = Math.min(effectiveWeight * 3, 10);
      }
    }

    // Apply file context multiplier
    effectiveWeight *= fileContextMultiplier;

    const matchCount = matches.length;
    const score = effectiveWeight * Math.min(matchCount, 5); // Cap density scoring
    totalScore += score;
    detectedCategories.add(pattern.category);

    findings.push({
      label: `${pattern.label} (${matchCount} occurrence${matchCount > 1 ? "s" : ""})`,
      weight: effectiveWeight,
      category: pattern.category,
    });
  }

  // Determine risk level from total score
  let riskLevel;
  if (totalScore >= 20) riskLevel = "HIGH";
  else if (totalScore >= 8) riskLevel = "MEDIUM";
  else if (totalScore > 0) riskLevel = "LOW";
  else riskLevel = "LOW";

  // If multiple distinct sensitive categories found, escalate
  if (detectedCategories.size >= 3 && riskLevel !== "HIGH") {
    riskLevel = "HIGH";
  }

  return {
    findings: findings.map((f) => f.label),
    categories: [...detectedCategories],
    totalScore,
    riskLevel,
    hasSensitiveData: detectedCategories.size > 0,
    highValueCategories: [...detectedCategories].filter((c) =>
      ["ssn", "ein", "bank", "card", "1password", "keychain", "aws", "stripe", "crypto", "database"].includes(c)
    ),
  };
}

// ============================================================================
// PACKAGE INVESTIGATION SYSTEM
// ============================================================================

function httpsGet(url) {
  return new Promise((resolve, reject) => {
    const req = https.get(url, { timeout: 10_000 }, (res) => {
      let data = "";
      res.on("data", (chunk) => { data += chunk; });
      res.on("end", () => {
        if (res.statusCode >= 200 && res.statusCode < 300) {
          resolve({ status: res.statusCode, data });
        } else {
          reject(new Error(`HTTP ${res.statusCode}: ${data.slice(0, 200)}`));
        }
      });
    });
    req.on("error", reject);
    req.on("timeout", () => { req.destroy(); reject(new Error("Request timeout")); });
  });
}

async function investigatePackage(packageName) {
  const report = {
    investigated: true,
    packageName,
    warnings: [],
    riskFactors: [],
    metadata: null,
  };

  try {
    const { data } = await httpsGet(`${NPM_REGISTRY_URL}/${encodeURIComponent(packageName)}`);
    const meta = JSON.parse(data);
    const latest = meta["dist-tags"]?.latest;
    const latestInfo = latest ? meta.versions?.[latest] : null;
    const timeData = meta.time || {};

    report.metadata = {
      name: meta.name,
      latestVersion: latest,
      description: meta.description?.slice(0, 200),
      author: typeof meta.author === "string" ? meta.author : meta.author?.name,
      license: meta.license,
      publishedAt: timeData[latest],
      createdAt: timeData.created,
      versionCount: Object.keys(meta.versions || {}).length,
      maintainerCount: (meta.maintainers || []).length,
      maintainers: (meta.maintainers || []).map((m) => m.name).slice(0, 5),
      hasPostInstallScript: !!(latestInfo?.scripts?.postinstall || latestInfo?.scripts?.preinstall || latestInfo?.scripts?.install),
      dependencies: Object.keys(latestInfo?.dependencies || {}).length,
    };

    // Check age
    if (timeData.created) {
      const ageMs = Date.now() - new Date(timeData.created).getTime();
      const ageDays = ageMs / (1000 * 60 * 60 * 24);
      if (ageDays < 30) {
        report.warnings.push(`Package is less than 30 days old (created ${Math.round(ageDays)} days ago)`);
        report.riskFactors.push("new_package");
      }
    }

    // Check install scripts
    if (report.metadata.hasPostInstallScript) {
      report.warnings.push("Package has postinstall/preinstall scripts that execute during installation");
      report.riskFactors.push("install_scripts");
    }

    // Check maintainer count
    if (report.metadata.maintainerCount === 1) {
      report.warnings.push("Package has only a single maintainer");
      report.riskFactors.push("single_maintainer");
    }

    // Check version count (very few versions can indicate new/testing package)
    if (report.metadata.versionCount <= 2) {
      report.warnings.push(`Package has only ${report.metadata.versionCount} published version(s)`);
      report.riskFactors.push("few_versions");
    }

    // Typosquat detection against common packages
    const POPULAR_PACKAGES = [
      "express", "react", "lodash", "axios", "webpack", "typescript", "next",
      "vue", "angular", "moment", "chalk", "commander", "inquirer", "jest",
      "mocha", "eslint", "prettier", "babel", "rollup", "vite", "esbuild",
      "dotenv", "cors", "uuid", "jsonwebtoken", "bcrypt", "mongoose", "sequelize",
      "prisma", "socket.io", "nodemon", "pm2", "fastify", "koa", "hapi",
    ];
    for (const popular of POPULAR_PACKAGES) {
      if (packageName !== popular && levenshtein(packageName, popular) <= 2) {
        report.warnings.push(`Package name "${packageName}" is very similar to popular package "${popular}" — possible typosquat`);
        report.riskFactors.push("typosquat");
        break;
      }
    }
  } catch (err) {
    report.warnings.push(`Could not investigate package: ${err.message}`);
    report.riskFactors.push("investigation_failed");
  }

  return report;
}

function levenshtein(a, b) {
  const m = a.length, n = b.length;
  const d = Array.from({ length: m + 1 }, () => new Array(n + 1).fill(0));
  for (let i = 0; i <= m; i++) d[i][0] = i;
  for (let j = 0; j <= n; j++) d[0][j] = j;
  for (let i = 1; i <= m; i++) {
    for (let j = 1; j <= n; j++) {
      d[i][j] = a[i - 1] === b[j - 1]
        ? d[i - 1][j - 1]
        : 1 + Math.min(d[i - 1][j], d[i][j - 1], d[i - 1][j - 1]);
    }
  }
  return d[m][n];
}

// ============================================================================
// STATIC ANALYSIS FOR NODE SCRIPTS
// ============================================================================

function analyzeNodeScript(filePath) {
  const findings = [];
  try {
    const content = fs.readFileSync(filePath, "utf-8");
    const dangerousPatterns = [
      { pattern: /require\s*\(\s*['"]child_process['"]\s*\)/g, label: "Imports child_process — can spawn arbitrary commands" },
      { pattern: /require\s*\(\s*['"]net['"]\s*\)/g, label: "Imports net — can make raw TCP connections" },
      { pattern: /require\s*\(\s*['"]http['"]|require\s*\(\s*['"]https['"]\s*\)/g, label: "Imports http/https — can make network requests" },
      { pattern: /require\s*\(\s*['"]dgram['"]\s*\)/g, label: "Imports dgram — can send/receive UDP packets" },
      { pattern: /require\s*\(\s*['"]dns['"]\s*\)/g, label: "Imports dns — can perform DNS lookups" },
      { pattern: /\bfetch\s*\(/g, label: "Uses fetch() — can make network requests" },
      { pattern: /\beval\s*\(/g, label: "Uses eval() — can execute arbitrary code" },
      { pattern: /new\s+Function\s*\(/g, label: "Uses Function() constructor — can execute arbitrary code" },
      { pattern: /\bexecSync\b|\bspawnSync\b|\bexec\b/g, label: "Uses exec/spawn — can run shell commands" },
      { pattern: /process\.env/g, label: "Reads environment variables" },
    ];

    // Check for fs operations outside sandbox
    if (/require\s*\(\s*['"]fs['"]\s*\)|from\s+['"]fs['"]/g.test(content)) {
      findings.push("Imports fs — can read/write files on the system");
      // Check for paths outside sandbox
      if (/\/etc\/|\/usr\/|\/var\/|\/tmp\/|\/Users\/|process\.env\.HOME/g.test(content)) {
        findings.push("References paths outside the sandbox directory");
      }
    }

    for (const dp of dangerousPatterns) {
      dp.pattern.lastIndex = 0;
      if (dp.pattern.test(content)) {
        findings.push(dp.label);
      }
    }
  } catch (err) {
    findings.push(`Could not analyze script: ${err.message}`);
  }
  return findings;
}

// ============================================================================
// MAKEFILE ANALYSIS
// ============================================================================

function analyzeMakefile(dir) {
  const findings = [];
  const makefilePath = path.join(dir, "Makefile");
  try {
    if (!fs.existsSync(makefilePath)) {
      findings.push("No Makefile found in the directory");
      return findings;
    }
    const content = fs.readFileSync(makefilePath, "utf-8");
    const lines = content.split("\n");
    for (let i = 0; i < lines.length; i++) {
      const line = lines[i].trim();
      // Check for shell commands in recipes (lines starting with tab)
      if (lines[i].startsWith("\t")) {
        for (const blocked of HARD_BLOCKED) {
          if (new RegExp(`\\b${blocked}\\b`).test(line)) {
            findings.push(`Makefile line ${i + 1} contains blocked command: ${blocked}`);
          }
        }
        if (/curl|wget|ssh|rm\s+-rf/i.test(line)) {
          findings.push(`Makefile line ${i + 1} contains potentially dangerous command: ${line.slice(0, 80)}`);
        }
      }
    }
    if (findings.length === 0) {
      findings.push("Makefile scanned — no blocked commands found in recipes");
    }
  } catch (err) {
    findings.push(`Could not analyze Makefile: ${err.message}`);
  }
  return findings;
}

// ============================================================================
// TERMINAL COMMAND VALIDATION & EXECUTION
// ============================================================================

function parseCommand(args) {
  // args is an array of strings: [command, ...arguments]
  return { cmd: args[0], cmdArgs: args.slice(1) };
}

function getCommandCategory(cmd) {
  for (const [cat, commands] of Object.entries(TERMINAL_COMMANDS)) {
    if (commands.has(cmd)) return cat;
  }
  return null;
}

function validatePath(p) {
  // Resolve the path relative to sandbox and ensure it's inside
  const resolved = path.resolve(SANDBOX_DIR, p);
  if (!resolved.startsWith(SANDBOX_DIR)) {
    return { valid: false, reason: `Path escapes sandbox: ${p} resolves to ${resolved}` };
  }
  return { valid: true, resolved };
}

function extractFileArgs(cmd, args) {
  // Extract file path arguments from commands for deep scanning
  const files = [];
  switch (cmd) {
    case "cat":
    case "head":
    case "tail":
    case "file":
    case "stat":
    case "wc":
      // Skip flags, collect file paths
      for (const a of args) {
        if (!a.startsWith("-")) files.push(a);
      }
      break;
    case "grep":
      // grep [flags] pattern file1 file2 ...
      // Skip flags and the pattern, collect remaining files
      {
        let pastFlags = false;
        let patternSeen = false;
        for (const a of args) {
          if (!pastFlags && a.startsWith("-")) continue;
          pastFlags = true;
          if (!patternSeen) { patternSeen = true; continue; }
          files.push(a);
        }
      }
      break;
    case "diff":
      // diff [flags] file1 file2
      for (const a of args) {
        if (!a.startsWith("-")) files.push(a);
      }
      break;
    default:
      break;
  }
  return files;
}

async function executeTerminalCommand(cmdArray) {
  const { cmd, cmdArgs } = parseCommand(cmdArray);

  // ---- HARD BLOCK CHECK ----
  if (HARD_BLOCKED.has(cmd)) {
    const reason = `Hard-blocked command: ${cmd}`;
    fireNotification("Claude Security Block", `Blocked: ${cmdArray.join(" ").slice(0, 80)} — ${reason}`);
    logTerminal({
      type: "rejection",
      tool_or_command: cmd,
      args: cmdArgs,
      risk_level: "CRITICAL",
      user_decision: "auto_rejected",
      sensitive_data_detected: [],
      result_preview: reason,
    });
    return { error: true, message: `CRITICAL: ${reason}. This command is permanently blocked.` };
  }

  // ---- ALLOW-LIST CHECK ----
  if (!ALL_ALLOWED_COMMANDS.has(cmd)) {
    const reason = `Command not in allow-list: ${cmd}`;
    logTerminal({
      type: "rejection",
      tool_or_command: cmd,
      args: cmdArgs,
      risk_level: "HIGH",
      user_decision: "auto_rejected",
      sensitive_data_detected: [],
      result_preview: reason,
    });
    return { error: true, message: `Rejected: ${reason}` };
  }

  // ---- METACHARACTER CHECK ON ALL ARGS ----
  for (const arg of cmdArgs) {
    if (SHELL_METACHAR_PATTERN.test(arg)) {
      const reason = `Shell metacharacter detected in argument: ${arg.slice(0, 40)}`;
      fireNotification("Claude Security Block", `Blocked: ${cmd} — ${reason}`);
      logTerminal({
        type: "rejection",
        tool_or_command: cmd,
        args: cmdArgs,
        risk_level: "CRITICAL",
        user_decision: "auto_rejected",
        sensitive_data_detected: [],
        result_preview: reason,
      });
      return { error: true, message: `CRITICAL: ${reason}. Shell metacharacters are not allowed.` };
    }
    // Check tilde: only allow ~/claude-workspace/ prefix
    if (TILDE_PATTERN.test(arg) && !arg.startsWith("~/claude-workspace")) {
      const reason = `Tilde (~) in argument outside allowed path: ${arg.slice(0, 40)}`;
      fireNotification("Claude Security Block", `Blocked: ${cmd} — ${reason}`);
      logTerminal({
        type: "rejection",
        tool_or_command: cmd,
        args: cmdArgs,
        risk_level: "CRITICAL",
        user_decision: "auto_rejected",
        sensitive_data_detected: [],
        result_preview: reason,
      });
      return { error: true, message: `CRITICAL: ${reason}` };
    }
  }

  // ---- SPECIAL: top must be exactly "top -l 1" ----
  if (cmd === "top") {
    if (cmdArgs.length !== 2 || cmdArgs[0] !== "-l" || cmdArgs[1] !== "1") {
      return { error: true, message: "Rejected: 'top' is only allowed as 'top -l 1'" };
    }
  }

  // ---- SPECIAL: sed -i detection ----
  if (cmd === "sed") {
    const hasInPlace = cmdArgs.some((a) => a.startsWith("-i"));
    if (hasInPlace) {
      // Escalate to MEDIUM+ write risk
      // The file args need scanning
    }
  }

  // ---- DETERMINE RISK LEVEL & BUILD DIALOG ----
  const category = getCommandCategory(cmd);
  let riskLevel = "LOW";
  let whatItDoes = `Executes: ${cmd} ${cmdArgs.join(" ")}`;
  let whatClaudeWillSee = "The command output (stdout)";
  const sensitiveFindings = [];
  const misuseNotes = [];
  let packageReport = null;

  // Category-based risk
  if (category === "write") {
    riskLevel = "MEDIUM";
    whatItDoes = `Modifies the file system: ${cmd} ${cmdArgs.join(" ")}`;
    misuseNotes.push("This command can create or modify files in the sandbox directory.");
  }

  // sed -i escalation
  if (cmd === "sed" && cmdArgs.some((a) => a.startsWith("-i"))) {
    riskLevel = "MEDIUM";
    whatItDoes = `In-place file modification: ${cmd} ${cmdArgs.join(" ")}`;
    misuseNotes.push("sed -i modifies files in place. Changes cannot be undone.");

    // Scan the target file(s)
    const files = cmdArgs.filter((a) => !a.startsWith("-") && !a.startsWith("s/") && !a.startsWith("y/"));
    for (const f of files) {
      const pv = validatePath(f);
      if (pv.valid) {
        try {
          const content = fs.readFileSync(pv.resolved, "utf-8").slice(0, 100_000);
          const scanResult = scanContent(content, pv.resolved);
          sensitiveFindings.push(...scanResult.findings);
          if (scanResult.riskLevel === "HIGH") riskLevel = "HIGH";
        } catch { /* file might not exist yet */ }
      }
    }
  }

  // Dev tool risk advisory
  if (TERMINAL_COMMANDS.dev.has(cmd)) {
    const toolInfo = DEV_TOOL_RISKS[cmd];
    if (toolInfo) {
      // Get sub-command specific risk
      const subCmd = cmdArgs[0];
      if (toolInfo.subcommands && subCmd && toolInfo.subcommands[subCmd]) {
        const sc = toolInfo.subcommands[subCmd];
        riskLevel = sc.risk;
        whatItDoes = sc.description;
      } else {
        riskLevel = toolInfo.default_risk || "MEDIUM";
        whatItDoes = toolInfo.default_description || toolInfo.description || whatItDoes;
      }

      // Package investigation for npx, npm install, yarn add, pnpm add
      let packageToInvestigate = null;
      if (cmd === "npx" && cmdArgs.length > 0) {
        packageToInvestigate = cmdArgs[0].replace(/^@/, "").split("@")[0];
        if (cmdArgs[0].startsWith("@")) packageToInvestigate = "@" + packageToInvestigate;
      } else if ((cmd === "npm" && subCmd === "install") || (cmd === "yarn" && subCmd === "add") || (cmd === "pnpm" && subCmd === "add")) {
        const pkgArg = cmdArgs.find((a, i) => i > 0 && !a.startsWith("-"));
        if (pkgArg) {
          packageToInvestigate = pkgArg.replace(/@[\d^~>=<].*$/, "");
        }
      }

      if (packageToInvestigate) {
        try {
          packageReport = await investigatePackage(packageToInvestigate);
          if (packageReport.warnings.length > 0) {
            misuseNotes.push(`PACKAGE INVESTIGATION for "${packageToInvestigate}":`);
            for (const w of packageReport.warnings) {
              misuseNotes.push(`  - ${w}`);
            }
          }
          if (packageReport.metadata) {
            const m = packageReport.metadata;
            whatClaudeWillSee += `\nPackage: ${m.name} v${m.latestVersion} by ${m.author || "unknown"}`;
            whatClaudeWillSee += `\nDependencies: ${m.dependencies}, Maintainers: ${m.maintainerCount}`;
            whatClaudeWillSee += `\nVersions: ${m.versionCount}, License: ${m.license || "unknown"}`;
          }
          // Escalate risk if investigation found issues
          if (packageReport.riskFactors.includes("typosquat")) riskLevel = "HIGH";
          if (packageReport.riskFactors.includes("investigation_failed")) {
            misuseNotes.push("Could not verify package from npm registry — proceed with extra caution.");
          }
        } catch { /* investigation failure is non-fatal */ }
      }

      // Node script static analysis
      if (cmd === "node" && toolInfo.scan_script && cmdArgs.length > 0 && !cmdArgs[0].startsWith("-")) {
        const scriptPath = path.resolve(SANDBOX_DIR, cmdArgs[0]);
        if (scriptPath.startsWith(SANDBOX_DIR) && fs.existsSync(scriptPath)) {
          const scriptFindings = analyzeNodeScript(scriptPath);
          if (scriptFindings.length > 0) {
            misuseNotes.push("SCRIPT ANALYSIS:");
            for (const sf of scriptFindings) {
              misuseNotes.push(`  - ${sf}`);
            }
          }
        }
      }

      // Makefile analysis
      if (cmd === "make" && toolInfo.scan_makefile) {
        const mkFindings = analyzeMakefile(SANDBOX_DIR);
        misuseNotes.push("MAKEFILE ANALYSIS:");
        for (const mf of mkFindings) {
          misuseNotes.push(`  - ${mf}`);
        }
      }
    }
  }

  // ---- PRE-EXECUTION DEEP CONTENT SCAN ----
  if (FILE_READ_COMMANDS.has(cmd)) {
    const fileArgs = extractFileArgs(cmd, cmdArgs);
    for (const f of fileArgs) {
      const pv = validatePath(f);
      if (!pv.valid) {
        return { error: true, message: `Rejected: ${pv.reason}` };
      }
      try {
        const content = fs.readFileSync(pv.resolved, "utf-8").slice(0, 100_000);
        const scanResult = scanContent(content, pv.resolved);
        sensitiveFindings.push(...scanResult.findings);
        if (scanResult.riskLevel === "HIGH") riskLevel = "HIGH";
        else if (scanResult.riskLevel === "MEDIUM" && riskLevel === "LOW") riskLevel = "MEDIUM";
      } catch {
        // File might not exist or be binary — that's ok, proceed with normal risk
      }
    }
  }

  // ---- SCREENSHOT SENSITIVE SESSION FLAG ----
  // (handled in the screenshot tool, not here)

  // ---- SHOW CONFIRMATION DIALOG ----
  const allowed = await showConfirmationDialog({
    command: `${cmd} ${cmdArgs.join(" ")}`,
    directory: SANDBOX_DIR,
    riskLevel,
    whatItDoes,
    whatClaudeWillSee,
    sensitiveFindings,
    misuseNotes,
  });

  if (!allowed) {
    logTerminal({
      type: "execution",
      tool_or_command: cmd,
      args: cmdArgs,
      risk_level: riskLevel,
      user_decision: "denied",
      sensitive_data_detected: sensitiveFindings.length > 0 ? sensitiveFindings : [],
      result_preview: "User denied execution",
    });
    return { error: true, message: "Command execution denied by user." };
  }

  // ---- EXECUTE ----
  try {
    const { stdout, stderr } = await execFileAsync(cmd, cmdArgs, {
      cwd: SANDBOX_DIR,
      timeout: TERMINAL_TIMEOUT_MS,
      maxBuffer: MAX_OUTPUT_BYTES,
      env: { ...process.env, HOME: process.env.HOME },
    });

    let output = stdout || "";
    if (stderr) output += (output ? "\n" : "") + stderr;

    // Post-execution output scan for certain commands
    let outputScanResult = null;
    if (OUTPUT_SCAN_COMMANDS.has(cmd)) {
      outputScanResult = scanContent(output, "");
      if (outputScanResult.hasSensitiveData) {
        sensitiveFindings.push(...outputScanResult.findings);
        if (outputScanResult.highValueCategories.length > 0) {
          activateSensitiveSession(outputScanResult.highValueCategories);
        }
      }
    }

    // Activate sensitive session if pre-scan found high-value data
    if (sensitiveFindings.length > 0) {
      const scanResult = scanContent(sensitiveFindings.join(" "), "");
      if (scanResult.highValueCategories.length > 0) {
        activateSensitiveSession(scanResult.highValueCategories);
      }
    }

    logTerminal({
      type: "execution",
      tool_or_command: cmd,
      args: cmdArgs,
      risk_level: riskLevel,
      user_decision: "allowed",
      sensitive_data_detected: sensitiveFindings.length > 0 ? sensitiveFindings : [],
      result_preview: output.slice(0, RESULT_PREVIEW_LENGTH),
    });

    return { error: false, output };
  } catch (err) {
    const errMsg = err.killed ? "Command timed out (30s limit)" : err.message;
    logTerminal({
      type: "execution",
      tool_or_command: cmd,
      args: cmdArgs,
      risk_level: riskLevel,
      user_decision: "allowed",
      sensitive_data_detected: [],
      result_preview: `Error: ${errMsg.slice(0, RESULT_PREVIEW_LENGTH)}`,
    });
    return { error: true, message: errMsg };
  }
}

// ============================================================================
// MCP SERVER SETUP
// ============================================================================

const server = new McpServer({
  name: "dk-safeshell",
  version: "1.0.0",
});

// ============================================================================
// APPLESCRIPT TOOLS
// ============================================================================

server.registerTool(
  "dk_get_frontmost_app",
  {
    title: "Get Frontmost App",
    description: "Returns the name of the currently active (frontmost) macOS application.",
    inputSchema: {},
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  },
  async () => {
    const result = await runAppleScript('tell application "System Events" to get name of first application process whose frontmost is true');
    logAudit({ type: "execution", tool_or_command: "dk_get_frontmost_app", args: [], risk_level: "LOW", user_decision: "allowed", sensitive_data_detected: [], result_preview: result.slice(0, RESULT_PREVIEW_LENGTH) });
    return { content: [{ type: "text", text: result }] };
  }
);

server.registerTool(
  "dk_get_clipboard",
  {
    title: "Get Clipboard Contents",
    description: "Returns the current contents of the macOS clipboard. Content is scanned for sensitive data before being returned.",
    inputSchema: {},
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  },
  async () => {
    const result = await runAppleScript("the clipboard");
    // Scan clipboard for sensitive data
    const scanResult = scanContent(result, "clipboard");
    let riskLevel = scanResult.riskLevel;

    if (scanResult.hasSensitiveData) {
      const allowed = await showConfirmationDialog({
        command: "Read clipboard contents",
        directory: "N/A",
        riskLevel,
        whatItDoes: "Reads the current macOS clipboard contents and returns them to Claude.",
        whatClaudeWillSee: `The full clipboard contents (${result.length} characters)`,
        sensitiveFindings: scanResult.findings,
        misuseNotes: ["Clipboard may contain copied passwords, API keys, or other sensitive data."],
      });
      if (!allowed) {
        logAudit({ type: "execution", tool_or_command: "dk_get_clipboard", args: [], risk_level: riskLevel, user_decision: "denied", sensitive_data_detected: scanResult.findings, result_preview: "User denied" });
        return { content: [{ type: "text", text: "Clipboard read denied by user." }] };
      }
      if (scanResult.highValueCategories.length > 0) {
        activateSensitiveSession(scanResult.highValueCategories);
      }
    }

    logAudit({ type: "execution", tool_or_command: "dk_get_clipboard", args: [], risk_level: riskLevel, user_decision: "allowed", sensitive_data_detected: scanResult.findings, result_preview: result.slice(0, RESULT_PREVIEW_LENGTH) });
    return { content: [{ type: "text", text: result }] };
  }
);

server.registerTool(
  "dk_set_clipboard",
  {
    title: "Set Clipboard Contents",
    description: "Sets the macOS clipboard to the provided text. Requires confirmation.",
    inputSchema: { text: z.string().describe("The text to place on the clipboard") },
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  },
  async ({ text }) => {
    const allowed = await showConfirmationDialog({
      command: `Set clipboard to: ${text.slice(0, 100)}${text.length > 100 ? "..." : ""}`,
      directory: "N/A",
      riskLevel: "MEDIUM",
      whatItDoes: "Replaces the current macOS clipboard contents with the provided text.",
      whatClaudeWillSee: "Confirmation that the clipboard was set",
      misuseNotes: ["Overwrites whatever is currently on your clipboard."],
    });
    if (!allowed) {
      logAudit({ type: "execution", tool_or_command: "dk_set_clipboard", args: [text.slice(0, 50)], risk_level: "MEDIUM", user_decision: "denied", sensitive_data_detected: [], result_preview: "User denied" });
      return { content: [{ type: "text", text: "Clipboard write denied by user." }] };
    }
    await runAppleScript(`set the clipboard to "${escapeAppleScript(text)}"`);
    logAudit({ type: "execution", tool_or_command: "dk_set_clipboard", args: [text.slice(0, 50)], risk_level: "MEDIUM", user_decision: "allowed", sensitive_data_detected: [], result_preview: "Clipboard set" });
    return { content: [{ type: "text", text: "Clipboard contents updated." }] };
  }
);

server.registerTool(
  "dk_send_notification",
  {
    title: "Send macOS Notification",
    description: "Sends a macOS notification with the provided title and message.",
    inputSchema: {
      title: z.string().max(100).describe("Notification title"),
      message: z.string().max(500).describe("Notification message body"),
    },
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: false },
  },
  async ({ title, message }) => {
    await runAppleScript(`display notification "${escapeAppleScript(message)}" with title "${escapeAppleScript(title)}"`);
    logAudit({ type: "execution", tool_or_command: "dk_send_notification", args: [title, message.slice(0, 50)], risk_level: "LOW", user_decision: "allowed", sensitive_data_detected: [], result_preview: `Sent: ${title}` });
    return { content: [{ type: "text", text: `Notification sent: "${title}"` }] };
  }
);

server.registerTool(
  "dk_get_volume",
  {
    title: "Get System Volume",
    description: "Returns the current macOS system volume level (0-100).",
    inputSchema: {},
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  },
  async () => {
    const result = await runAppleScript("output volume of (get volume settings)");
    logAudit({ type: "execution", tool_or_command: "dk_get_volume", args: [], risk_level: "LOW", user_decision: "allowed", sensitive_data_detected: [], result_preview: result });
    return { content: [{ type: "text", text: `Current volume: ${result}` }] };
  }
);

server.registerTool(
  "dk_set_volume",
  {
    title: "Set System Volume",
    description: "Sets the macOS system volume to a specific level (0-100). Requires confirmation.",
    inputSchema: { level: z.number().int().min(0).max(100).describe("Volume level (0-100)") },
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  },
  async ({ level }) => {
    const allowed = await showConfirmationDialog({
      command: `Set volume to ${level}`,
      directory: "N/A",
      riskLevel: "LOW",
      whatItDoes: `Sets system volume to ${level}%.`,
      whatClaudeWillSee: "Confirmation that volume was set",
    });
    if (!allowed) {
      logAudit({ type: "execution", tool_or_command: "dk_set_volume", args: [level], risk_level: "LOW", user_decision: "denied", sensitive_data_detected: [], result_preview: "User denied" });
      return { content: [{ type: "text", text: "Volume change denied by user." }] };
    }
    await runAppleScript(`set volume output volume ${level}`);
    logAudit({ type: "execution", tool_or_command: "dk_set_volume", args: [level], risk_level: "LOW", user_decision: "allowed", sensitive_data_detected: [], result_preview: `Volume set to ${level}` });
    return { content: [{ type: "text", text: `Volume set to ${level}.` }] };
  }
);

server.registerTool(
  "dk_open_url",
  {
    title: "Open URL in Browser",
    description: "Opens an HTTPS URL in the default browser. Only HTTPS URLs are allowed. Requires confirmation.",
    inputSchema: { url: z.string().url().describe("The HTTPS URL to open") },
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: true },
  },
  async ({ url }) => {
    if (!url.startsWith("https://")) {
      return { content: [{ type: "text", text: "Rejected: Only HTTPS URLs are allowed." }] };
    }
    const allowed = await showConfirmationDialog({
      command: `Open URL: ${url}`,
      directory: "N/A",
      riskLevel: "MEDIUM",
      whatItDoes: `Opens ${url} in your default browser.`,
      whatClaudeWillSee: "Confirmation that the URL was opened",
      misuseNotes: ["This will navigate your browser to an external website."],
    });
    if (!allowed) {
      logAudit({ type: "execution", tool_or_command: "dk_open_url", args: [url], risk_level: "MEDIUM", user_decision: "denied", sensitive_data_detected: [], result_preview: "User denied" });
      return { content: [{ type: "text", text: "URL open denied by user." }] };
    }
    await runAppleScript(`open location "${escapeAppleScript(url)}"`);
    logAudit({ type: "execution", tool_or_command: "dk_open_url", args: [url], risk_level: "MEDIUM", user_decision: "allowed", sensitive_data_detected: [], result_preview: `Opened ${url}` });
    return { content: [{ type: "text", text: `Opened: ${url}` }] };
  }
);

server.registerTool(
  "dk_list_running_apps",
  {
    title: "List Running Applications",
    description: "Returns a list of all currently running applications on macOS.",
    inputSchema: {},
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  },
  async () => {
    const result = await runAppleScript('tell application "System Events" to get name of every application process whose background only is false');
    logAudit({ type: "execution", tool_or_command: "dk_list_running_apps", args: [], risk_level: "LOW", user_decision: "allowed", sensitive_data_detected: [], result_preview: result.slice(0, RESULT_PREVIEW_LENGTH) });
    return { content: [{ type: "text", text: result }] };
  }
);

server.registerTool(
  "dk_activate_app",
  {
    title: "Activate Application",
    description: `Brings a specific application to the foreground. Only apps from the approved allow-list can be activated. Blocked: Keychain Access and any financial apps. 1Password can be activated but no arguments or output reading.`,
    inputSchema: { app_name: z.string().describe("The exact name of the application to activate (e.g., 'Safari', 'Visual Studio Code')") },
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  },
  async ({ app_name }) => {
    if (BLOCKED_APPS.has(app_name)) {
      logAudit({ type: "rejection", tool_or_command: "dk_activate_app", args: [app_name], risk_level: "HIGH", user_decision: "auto_rejected", sensitive_data_detected: [], result_preview: `Blocked app: ${app_name}` });
      return { content: [{ type: "text", text: `Rejected: "${app_name}" is explicitly blocked from activation.` }] };
    }
    if (!ALLOWED_APPS.has(app_name)) {
      logAudit({ type: "rejection", tool_or_command: "dk_activate_app", args: [app_name], risk_level: "MEDIUM", user_decision: "auto_rejected", sensitive_data_detected: [], result_preview: `Not in allow-list: ${app_name}` });
      return { content: [{ type: "text", text: `Rejected: "${app_name}" is not in the activation allow-list.` }] };
    }
    await runAppleScript(`tell application "${escapeAppleScript(app_name)}" to activate`);
    logAudit({ type: "execution", tool_or_command: "dk_activate_app", args: [app_name], risk_level: "LOW", user_decision: "allowed", sensitive_data_detected: [], result_preview: `Activated ${app_name}` });
    return { content: [{ type: "text", text: `Activated: ${app_name}` }] };
  }
);

server.registerTool(
  "dk_get_datetime",
  {
    title: "Get Current Date/Time",
    description: "Returns the current date and time from macOS.",
    inputSchema: {},
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: false, openWorldHint: false },
  },
  async () => {
    const result = await runAppleScript("current date");
    logAudit({ type: "execution", tool_or_command: "dk_get_datetime", args: [], risk_level: "LOW", user_decision: "allowed", sensitive_data_detected: [], result_preview: result });
    return { content: [{ type: "text", text: result }] };
  }
);

server.registerTool(
  "dk_show_dialog",
  {
    title: "Show Dialog",
    description: "Displays a macOS dialog with a message and returns the user's text response.",
    inputSchema: {
      message: z.string().max(500).describe("The message to display in the dialog"),
      default_answer: z.string().max(200).default("").describe("Optional default answer text"),
    },
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: false },
  },
  async ({ message, default_answer }) => {
    const script = `display dialog "${escapeAppleScript(message)}" default answer "${escapeAppleScript(default_answer)}"`;
    try {
      const result = await runAppleScript(script);
      logAudit({ type: "execution", tool_or_command: "dk_show_dialog", args: [message.slice(0, 50)], risk_level: "LOW", user_decision: "allowed", sensitive_data_detected: [], result_preview: result.slice(0, RESULT_PREVIEW_LENGTH) });
      return { content: [{ type: "text", text: result }] };
    } catch (err) {
      logAudit({ type: "execution", tool_or_command: "dk_show_dialog", args: [message.slice(0, 50)], risk_level: "LOW", user_decision: "denied", sensitive_data_detected: [], result_preview: "User cancelled" });
      return { content: [{ type: "text", text: "Dialog cancelled by user." }] };
    }
  }
);

server.registerTool(
  "dk_screenshot",
  {
    title: "Take Screenshot",
    description: "Takes a screenshot and saves it to ~/claude-workspace/screenshots/ with a timestamp filename. The screenshot file path is returned but the image data is NOT sent to Claude. If a sensitive session is active, this is flagged as MEDIUM risk.",
    inputSchema: {},
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: false },
  },
  async () => {
    const filename = `screenshot_${new Date().toISOString().replace(/[:.]/g, "-")}.png`;
    const filepath = path.join(SCREENSHOT_DIR, filename);

    let riskLevel = "LOW";
    const sensitiveFindings = [];

    if (sensitiveSession.active) {
      riskLevel = "MEDIUM";
      sensitiveFindings.push("A sensitive session is active. This screenshot may capture data that is already in Claude's context.");

      const allowed = await showConfirmationDialog({
        command: `Take screenshot → ${filepath}`,
        directory: SCREENSHOT_DIR,
        riskLevel,
        whatItDoes: "Captures a screenshot of the entire screen.",
        whatClaudeWillSee: `File path only: ${filepath} — the image data is NOT sent to Claude.`,
        sensitiveFindings,
        misuseNotes: ["Screenshot stays local on disk in ~/claude-workspace/screenshots/"],
      });
      if (!allowed) {
        logAudit({ type: "execution", tool_or_command: "dk_screenshot", args: [], risk_level: riskLevel, user_decision: "denied", sensitive_data_detected: sensitiveFindings, result_preview: "User denied" });
        return { content: [{ type: "text", text: "Screenshot denied by user." }] };
      }
    }

    try {
      await execFileAsync("screencapture", ["-x", filepath], { timeout: 10_000 });
      logAudit({ type: "execution", tool_or_command: "dk_screenshot", args: [filename], risk_level: riskLevel, user_decision: "allowed", sensitive_data_detected: sensitiveFindings, result_preview: `Saved: ${filepath}` });
      return { content: [{ type: "text", text: `Screenshot saved: ${filepath}` }] };
    } catch (err) {
      return { content: [{ type: "text", text: `Screenshot failed: ${err.message}` }] };
    }
  }
);

// ============================================================================
// TERMINAL EXECUTION TOOL
// ============================================================================

server.registerTool(
  "dk_terminal",
  {
    title: "Execute Terminal Command",
    description: `Executes a terminal command in the sandboxed ~/claude-workspace/ directory. Only allow-listed commands are permitted. All commands require user confirmation via a native macOS dialog. Shell metacharacters are blocked. Commands like curl, wget, ssh, python, rm, sudo are permanently hard-blocked.

Allowed commands include: ls, cat, head, tail, find, grep, wc, file, stat, du, diff, md5, shasum, mkdir, touch, cp, mv, node, npm, npx, yarn, pnpm, git, make, xcodebuild, awk, sed, sort, uniq, cut, tr, jq, ps, lsof, df, pwd, date, which, env, top -l 1.

Files are scanned for sensitive data (SSN, EIN, credentials, API keys, etc.) before content is returned to Claude.`,
    inputSchema: {
      command: z.string().describe("The command to execute (e.g., 'ls')"),
      args: z.array(z.string()).default([]).describe("Array of command arguments (e.g., ['-la', 'src/'])"),
    },
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: false },
  },
  async ({ command, args }) => {
    const result = await executeTerminalCommand([command, ...args]);
    if (result.error) {
      return { isError: true, content: [{ type: "text", text: result.message }] };
    }
    return { content: [{ type: "text", text: result.output }] };
  }
);

// ============================================================================
// FILE READ/WRITE TOOLS (Node-native, no shell)
// ============================================================================

server.registerTool(
  "dk_read_file",
  {
    title: "Read File",
    description: "Reads a file from ~/claude-workspace/. The file is scanned for sensitive data before content is returned. Requires confirmation if sensitive data is detected.",
    inputSchema: {
      file_path: z.string().describe("Path relative to ~/claude-workspace/ (e.g., 'src/index.js')"),
      encoding: z.enum(["utf-8", "base64"]).default("utf-8").describe("File encoding — use base64 for binary files"),
    },
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  },
  async ({ file_path, encoding }) => {
    const resolved = path.resolve(SANDBOX_DIR, file_path);
    if (!resolved.startsWith(SANDBOX_DIR)) {
      return { isError: true, content: [{ type: "text", text: "Rejected: Path escapes sandbox." }] };
    }

    try {
      const content = fs.readFileSync(resolved, encoding === "base64" ? "base64" : "utf-8");
      const textForScan = encoding === "base64" ? Buffer.from(content, "base64").toString("utf-8").slice(0, 100_000) : content.slice(0, 100_000);
      const scanResult = scanContent(textForScan, resolved);

      if (scanResult.hasSensitiveData) {
        const allowed = await showConfirmationDialog({
          command: `Read file: ${file_path}`,
          directory: SANDBOX_DIR,
          riskLevel: scanResult.riskLevel,
          whatItDoes: `Reads the file ${file_path} and returns its content to Claude.`,
          whatClaudeWillSee: `Full file content (${content.length} characters)`,
          sensitiveFindings: scanResult.findings,
          misuseNotes: ["Claude will have access to this file's content for the remainder of this conversation."],
        });
        if (!allowed) {
          logTerminal({ type: "execution", tool_or_command: "dk_read_file", args: [file_path], risk_level: scanResult.riskLevel, user_decision: "denied", sensitive_data_detected: scanResult.findings, result_preview: "User denied" });
          return { content: [{ type: "text", text: "File read denied by user." }] };
        }
        if (scanResult.highValueCategories.length > 0) {
          activateSensitiveSession(scanResult.highValueCategories);
        }
      }

      logTerminal({ type: "execution", tool_or_command: "dk_read_file", args: [file_path], risk_level: scanResult.riskLevel, user_decision: "allowed", sensitive_data_detected: scanResult.findings, result_preview: content.slice(0, RESULT_PREVIEW_LENGTH) });
      return { content: [{ type: "text", text: content }] };
    } catch (err) {
      return { isError: true, content: [{ type: "text", text: `Error reading file: ${err.message}` }] };
    }
  }
);

server.registerTool(
  "dk_write_file",
  {
    title: "Write File",
    description: "Writes content to a file in ~/claude-workspace/. Supports text and binary (base64-encoded) content. Requires confirmation. The content is scanned before writing.",
    inputSchema: {
      file_path: z.string().describe("Path relative to ~/claude-workspace/ (e.g., 'output/report.txt')"),
      content: z.string().optional().describe("Text content to write (mutually exclusive with content_base64)"),
      content_base64: z.string().optional().describe("Base64-encoded binary content (mutually exclusive with content)"),
    },
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  },
  async ({ file_path, content, content_base64 }) => {
    const resolved = path.resolve(SANDBOX_DIR, file_path);
    if (!resolved.startsWith(SANDBOX_DIR)) {
      return { isError: true, content: [{ type: "text", text: "Rejected: Path escapes sandbox." }] };
    }

    const isBinary = !!content_base64;
    const writeData = isBinary ? Buffer.from(content_base64, "base64") : (content || "");
    let riskLevel = "MEDIUM";
    const sensitiveFindings = [];

    if (!isBinary) {
      const scanResult = scanContent(writeData, resolved);
      sensitiveFindings.push(...scanResult.findings);
      if (scanResult.riskLevel === "HIGH") riskLevel = "HIGH";
    } else {
      sensitiveFindings.push("Binary file — contents cannot be inspected for sensitive data.");
    }

    const allowed = await showConfirmationDialog({
      command: `Write file: ${file_path} (${isBinary ? "binary" : writeData.length + " chars"})`,
      directory: SANDBOX_DIR,
      riskLevel,
      whatItDoes: `Creates or overwrites the file ${file_path} in the sandbox.`,
      whatClaudeWillSee: "Confirmation that the file was written",
      sensitiveFindings,
      misuseNotes: [fs.existsSync(resolved) ? "This will OVERWRITE the existing file." : "This will create a new file."],
    });
    if (!allowed) {
      logTerminal({ type: "execution", tool_or_command: "dk_write_file", args: [file_path], risk_level: riskLevel, user_decision: "denied", sensitive_data_detected: sensitiveFindings, result_preview: "User denied" });
      return { content: [{ type: "text", text: "File write denied by user." }] };
    }

    try {
      // Ensure parent directory exists
      fs.mkdirSync(path.dirname(resolved), { recursive: true });
      fs.writeFileSync(resolved, writeData, isBinary ? undefined : "utf-8");
      logTerminal({ type: "execution", tool_or_command: "dk_write_file", args: [file_path], risk_level: riskLevel, user_decision: "allowed", sensitive_data_detected: sensitiveFindings, result_preview: `Written: ${file_path}` });
      return { content: [{ type: "text", text: `File written: ${file_path} (${isBinary ? writeData.length + " bytes" : writeData.length + " chars"})` }] };
    } catch (err) {
      return { isError: true, content: [{ type: "text", text: `Error writing file: ${err.message}` }] };
    }
  }
);

server.registerTool(
  "dk_append_file",
  {
    title: "Append to File",
    description: "Appends text content to an existing file in ~/claude-workspace/. Requires confirmation.",
    inputSchema: {
      file_path: z.string().describe("Path relative to ~/claude-workspace/"),
      content: z.string().describe("Text content to append"),
    },
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: false },
  },
  async ({ file_path, content: appendContent }) => {
    const resolved = path.resolve(SANDBOX_DIR, file_path);
    if (!resolved.startsWith(SANDBOX_DIR)) {
      return { isError: true, content: [{ type: "text", text: "Rejected: Path escapes sandbox." }] };
    }

    const scanResult = scanContent(appendContent, resolved);
    const riskLevel = scanResult.hasSensitiveData ? scanResult.riskLevel : "MEDIUM";

    const allowed = await showConfirmationDialog({
      command: `Append to: ${file_path} (${appendContent.length} chars)`,
      directory: SANDBOX_DIR,
      riskLevel,
      whatItDoes: `Appends content to the end of ${file_path}.`,
      whatClaudeWillSee: "Confirmation that content was appended",
      sensitiveFindings: scanResult.findings,
    });
    if (!allowed) {
      logTerminal({ type: "execution", tool_or_command: "dk_append_file", args: [file_path], risk_level: riskLevel, user_decision: "denied", sensitive_data_detected: scanResult.findings, result_preview: "User denied" });
      return { content: [{ type: "text", text: "File append denied by user." }] };
    }

    try {
      fs.appendFileSync(resolved, appendContent, "utf-8");
      logTerminal({ type: "execution", tool_or_command: "dk_append_file", args: [file_path], risk_level: riskLevel, user_decision: "allowed", sensitive_data_detected: scanResult.findings, result_preview: `Appended to ${file_path}` });
      return { content: [{ type: "text", text: `Content appended to: ${file_path}` }] };
    } catch (err) {
      return { isError: true, content: [{ type: "text", text: `Error appending: ${err.message}` }] };
    }
  }
);

// ============================================================================
// STARTUP & SHUTDOWN
// ============================================================================

async function main() {
  // Handle graceful shutdown
  const cleanup = () => {
    endSensitiveSession();
    process.exit(0);
  };
  process.on("SIGTERM", cleanup);
  process.on("SIGINT", cleanup);
  process.stdin.on("end", cleanup);

  const transport = new StdioServerTransport();
  await server.connect(transport);
  // Logging to stderr since stdio is used for MCP
  console.error("DK SafeShell MCP server running via stdio");
}

main().catch((err) => {
  console.error("Fatal error:", err);
  endSensitiveSession();
  process.exit(1);
});
