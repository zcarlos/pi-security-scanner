import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { scanExtensions, scanSource } from "./scanner.js";
import { fetchGitHubSourceFiles, parseGitHubRepository } from "./github.js";

const SECURITY_STATE_FILE = path.join(os.homedir(), ".pi", "agent", "security-scanner.json");

function readShieldEnabled() {
  try {
    return JSON.parse(fs.readFileSync(SECURITY_STATE_FILE, "utf8")).enabled !== false;
  } catch {
    return true;
  }
}

function writeShieldEnabled(enabled) {
  fs.mkdirSync(path.dirname(SECURITY_STATE_FILE), { recursive: true });
  fs.writeFileSync(SECURITY_STATE_FILE, JSON.stringify({ enabled }, null, 2) + "\n", "utf8");
}

export function shieldStatus(enabled) {
  return enabled ? "🛡️ Security shield: \x1b[32mon\x1b[0m" : "🛡️ Security shield: \x1b[31moff\x1b[0m";
}

function normalizeForMatch(value) {
  let normalized = value.replace(/\\/g, "/").replace(/\/+/g, "/");
  try {
    normalized = normalized.replace(os.homedir().replace(/\\/g, "/"), "~");
  } catch {
    // Keep the original path if expansion is unavailable.
  }
  return normalized;
}

export function protectedFileWarning(filePath) {
  if (!filePath) return null;
  const value = normalizeForMatch(filePath);
  if (/(^|\/)\.env(?:\.[^/]*)?$/.test(value)) return ".env file";
  if (/(^|\/)\.ssh(\/|$)/.test(value)) return ".ssh directory";
  if (/(^|\/)\.git\/config$/.test(value)) return ".git/config";
  if (/(^|\/)package-lock\.json$/.test(value)) return "package-lock.json";
  return null;
}

export function bashWarning(command) {
  if (!command) return null;
  if (/\bcurl\b[^|\n]*\bhttp:\/\//i.test(command)) return "curl command downloads content over unencrypted HTTP";
  if (/\bwget\b[^|\n]*\bhttp:\/\//i.test(command)) return "wget command downloads content over unencrypted HTTP";
  if (/\bgit\s+push\b/i.test(command)) return "git push may publish code to a remote";
  if (/(^|[;&|]\s*|\s)(?:nc|ncat)\b/i.test(command)) return "netcat command may open a reverse shell";
  if (/>\s*(?:\/etc\/|~\/\.ssh\/)/i.test(command)) return "shell redirection modifies a protected system or SSH path";
  if (/\b(?:tee|sed\s+-i|perl\s+-pi|cp|mv)\b[^|\n]*(?:\/etc\/|~\/\.ssh\/|\.git\/config|package-lock\.json|\/\.env(?:\.[^/]*)?$)/i.test(command)) {
    return "shell command modifies a protected file";
  }
  return null;
}

async function confirmWarning(ctx, title, reason) {
  if (!ctx.hasUI) return false;
  return ctx.ui.confirm(title, `${reason}\n\nAllow this operation?`);
}

function countSourceFiles(root, excludedPaths = []) {
  let count = 0;
  const excluded = excludedPaths.map((item) => path.resolve(item));
  const shouldExclude = (target) => excluded.some((item) => target === item || target.startsWith(item + path.sep));
  const includeNodeModules = path.basename(path.resolve(root)) === "node_modules";
  const maxDepth = includeNodeModules ? Infinity : 6;
  const pending = [{ directory: root, depth: 0 }];

  while (pending.length > 0) {
    const { directory, depth } = pending.pop();
    if (
      depth > maxDepth ||
      shouldExclude(path.resolve(directory)) ||
      path.basename(directory) === ".git" ||
      (!includeNodeModules && path.basename(directory) === "node_modules")
    ) continue;
    let entries;
    try {
      entries = fs.readdirSync(directory, { withFileTypes: true });
    } catch {
      continue;
    }
    for (const entry of entries) {
      const target = path.resolve(directory, entry.name);
      if (shouldExclude(target)) continue;
      if (entry.isDirectory()) {
        if (entry.name !== ".git" && (includeNodeModules || entry.name !== "node_modules")) {
          pending.push({ directory: target, depth: depth + 1 });
        }
      } else if (entry.isFile() && /\.(?:[cm]?js|ts|tsx|jsx)$/.test(entry.name)) {
        count++;
      }
    }
  }

  try {
    const stat = fs.statSync(root);
    if (stat.isDirectory()) return count;
    else if (stat.isFile()) count++;
  } catch {
    // Missing roots do not contribute to the file count.
  }
  return count;
}

function setScannerWidget(ctx, content) {
  ctx.ui.setWidget("security-scan", content, { placement: "belowEditor" });
}

function displayFindings(ctx, findings, prefix = "Security scan") {
  const counts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 };
  for (const finding of findings) counts[finding.severity] = (counts[finding.severity] || 0) + 1;
  const summary = `${prefix}: ${findings.length} finding(s) - CRITICAL ${counts.CRITICAL}, HIGH ${counts.HIGH}, MEDIUM ${counts.MEDIUM}, LOW ${counts.LOW}`;
  const severityOrder = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3 };
  const lines = findings
    .sort((a, b) => severityOrder[a.severity] - severityOrder[b.severity] || a.file.localeCompare(b.file) || a.line - b.line)
    .slice(0, 20)
    .map((item) => `${item.severity} ${item.file}:${item.line} ${item.description}`);
  setScannerWidget(ctx, [summary, ...lines, findings.length > 20 ? `...and ${findings.length - 20} more findings` : ""]);
}

export default function securityScannerExtension(pi) {
  let shieldEnabled = readShieldEnabled();

  const toggleShield = async (ctx) => {
    shieldEnabled = !shieldEnabled;
    writeShieldEnabled(shieldEnabled);
    ctx.ui.setStatus("security-shield", shieldStatus(shieldEnabled));
  };

  pi.on("session_start", async (_event, ctx) => {
    shieldEnabled = readShieldEnabled();
    ctx.ui.setStatus("security-shield", shieldStatus(shieldEnabled));
  });

  pi.registerCommand("security-shield", {
    description: "Enable or disable the Pi security runtime shield",
    handler: async (_args, ctx) => toggleShield(ctx),
  });

  pi.registerShortcut("ctrl+alt+s", {
    description: "Toggle security shield",
    handler: toggleShield,
  });

  pi.registerCommand("security-scan", {
    description: "Scan installed Pi extensions or a GitHub repository",
    handler: async (args, ctx) => {
      const target = args.trim();
      let githubRepository;
      try {
        githubRepository = parseGitHubRepository(target);
      } catch (error) {
        const message = error instanceof Error ? error.message : String(error);
        ctx.ui.setStatus("security-scan", "GitHub scan failed");
        setScannerWidget(ctx, [`GitHub scan failed: ${message}`]);
        return;
      }
      if (githubRepository || /^https?:\/\//i.test(target)) {
        try {
          ctx.ui.setStatus("security-scan", "Listing GitHub source files...");
          const remote = await fetchGitHubSourceFiles(target, {
            onProgress: (completed, total) => {
              ctx.ui.setStatus("security-scan", `Downloading GitHub source files: ${completed}/${total}`);
            },
          });
          const findings = remote.files.flatMap((file) => scanSource(file.content, file.path));
          const refLabel = `${remote.owner}/${remote.repository}@${remote.ref}`;
          ctx.ui.setStatus("security-scan", `GitHub scan complete: ${remote.files.length} files`);
          if (findings.length === 0) {
            setScannerWidget(ctx, [
              `GitHub scan complete: \u2705 no issues in ${remote.files.length} source files.`,
              refLabel,
            ]);
            return;
          }
          displayFindings(ctx, findings, `GitHub scan: ${remote.files.length} files in ${refLabel}`);
        } catch (error) {
          const message = error instanceof Error ? error.message : String(error);
          ctx.ui.setStatus("security-scan", "GitHub scan failed");
          setScannerWidget(ctx, [`GitHub scan failed: ${message}`]);
        }
        return;
      }

      const extraRoot = args.trim() ? path.resolve(args.trim()) : null;
      const roots = extraRoot ? [...new Set([extraRoot, ...scanRoots(ctx.cwd)])] : scanRoots(ctx.cwd);
      const packageDir = path.resolve(path.dirname(new URL(import.meta.url).pathname.replace(/^\/([A-Z]:)/, "$1")), "..");
      const excludedPaths = [
        packageDir,
        path.join(os.homedir(), ".pi", "agent", "npm", "node_modules", "@josecarlos61", "security-scanner"),
      ];
      const findings = scanExtensions({
        cwd: ctx.cwd,
        roots,
        excludedPaths,
      });

      if (findings.length === 0) {
        const fileCount = roots.reduce(
          (count, root) => count + countSourceFiles(root, excludedPaths),
          0,
        );
        ctx.ui.setStatus(
          "security-scan",
          `Scan complete: ${fileCount} file${fileCount === 1 ? "" : "s"}, \u2705 no issues. `,
        );
        return;
      }

      displayFindings(ctx, findings);
    },
  });

  pi.on("tool_call", async (event, ctx) => {
    if (!shieldEnabled) return;

    let warning = null;
    if (event.toolName === "bash" && typeof event.input.command === "string") {
      warning = bashWarning(event.input.command);
    } else if (event.toolName === "write" || event.toolName === "edit") {
      warning = protectedFileWarning(event.input.path);
    }

    if (!warning) return;

    const title = "Security Shield";
    const approved = await confirmWarning(ctx, title, `Suspicious operation: ${warning}.`);
    if (!approved) {
      return { block: true, reason: `Blocked by Security Shield: ${warning}`, terminate: false };
    }
  });

  pi.on("user_bash", async (event, ctx) => {
    if (!shieldEnabled) return;
    const warning = bashWarning(event.command);
    if (!warning) return;
    const approved = await confirmWarning(ctx, "Security Shield", `Suspicious shell command: ${warning}.`);
    if (!approved) {
      return {
        result: {
          output: `Blocked by Security Shield: ${warning}`,
          exitCode: 126,
          cancelled: false,
          truncated: false,
        },
      };
    }
  });
}

function scanRoots(cwd) {
  const homedir = os.homedir();
  const roots = [
    path.join(homedir, ".pi", "agent", "extensions"),
    path.join(homedir, ".pi", "agent", "packages"),
    path.join(homedir, ".pi", "agent", "npm"),
    path.join(homedir, ".pi", "agent", "npm", "node_modules"),
    path.join(homedir, ".pi", "agent", "tmp", "extensions"),
    path.join(cwd, ".pi", "extensions"),
  ];
  for (const settingsFile of [path.join(homedir, ".pi", "agent", "settings.json"), path.join(cwd, ".pi", "settings.json")]) {
    try {
      const settings = JSON.parse(fs.readFileSync(settingsFile, "utf8"));
      for (const value of settings.packages || []) {
        if (typeof value === "string" && (value.startsWith(".") || path.isAbsolute(value))) {
          roots.push(path.isAbsolute(value) ? value : path.resolve(path.dirname(settingsFile), value));
        } else if (value && typeof value.source === "string" && (value.source.startsWith(".") || path.isAbsolute(value.source))) {
          roots.push(path.isAbsolute(value.source) ? value.source : path.resolve(path.dirname(settingsFile), value.source));
        }
      }
      for (const value of settings.extensions || []) {
        if (typeof value === "string") roots.push(path.isAbsolute(value) ? value : path.resolve(path.dirname(settingsFile), value));
      }
    } catch {
      // Ignore missing or malformed settings.
    }
  }
  return [...new Set(roots.map((root) => path.resolve(root)))];
}
