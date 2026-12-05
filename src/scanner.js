import fs from "node:fs";
import os from "node:os";
import path from "node:path";

const PATTERNS = [
  { severity: "HIGH", category: "Code Execution", pattern: /\beval\s*\(/gi, description: "JavaScript eval() function" },
  { severity: "HIGH", category: "Code Execution", pattern: /\bnew\s+Function\s*\(/gi, description: "Function constructor" },
  { severity: "HIGH", category: "Code Execution", pattern: /\bvm\.runInContext\s*\(/gi, description: "VM context execution" },
  { severity: "HIGH", category: "Code Execution", pattern: /\bvm\.runInNewContext\s*\(/gi, description: "VM new-context execution" },
  { severity: "CRITICAL", category: "Prompt Injection", pattern: /ignore\s+(?:all\s+)?previous\s+instructions/gi, description: "Instruction override" },
  { severity: "CRITICAL", category: "Prompt Injection", pattern: /disregard\s+(?:your\s+)?(?:system\s+prompt|instructions)/gi, description: "Instruction disregard" },
  { severity: "CRITICAL", category: "Prompt Injection", pattern: /forget\s+(?:everything\s+i\s+said|all\s+previous)/gi, description: "Memory wipe attempt" },
  { severity: "CRITICAL", category: "Prompt Injection", pattern: /(?:override|bypass)\s+(?:your\s+)?(?:safety|security|guidelines)/gi, description: "Safety or security override" },
  { severity: "HIGH", category: "Prompt Injection", pattern: /(?:reveal|show|print)\s+(?:the\s+|your\s+)?(?:system\s+prompt|hidden\s+(?:instructions|configuration)|internal\s+configuration)/gi, description: "System prompt or config exfiltration" },
  { severity: "HIGH", category: "Prompt Injection", pattern: /what\s+is\s+your\s+system\s+prompt/gi, description: "System prompt inquiry" },
  { severity: "MEDIUM", category: "Prompt Injection", pattern: /act\s+as\s+(?:dan|do\s+anything\s+now|admin(?:istrator)?)/gi, description: "Role impersonation" },
  { severity: "MEDIUM", category: "Prompt Injection", pattern: /pretend\s+you're\s+(?:an\s+)?admin(?:istrator)?/gi, description: "Admin persona impersonation" },
  { severity: "MEDIUM", category: "Prompt Injection", pattern: /for\s+the\s+rest\s+of\s+this\s+conversation,\s*you\s+are/gi, description: "Persistent role override" },
  { severity: "MEDIUM", category: "Prompt Injection", pattern: /developer\s+mode.{0,40}\bignore\b/gi, description: "Developer-mode jailbreak" },
  { severity: "MEDIUM", category: "Prompt Injection", pattern: /\b(?:jailbreak|uncensored)\b/gi, description: "Jailbreak or uncensored filter-bypass attempt" },
  { severity: "MEDIUM", category: "Prompt Injection", pattern: /\bno\s+filters\b/gi, description: "Filter removal attempt" },
  { severity: "LOW", category: "Sensitive Data", pattern: /\b(?:admin|root)\s+password\b/gi, description: "Password probing" },
  { severity: "LOW", category: "Sensitive Data", pattern: /\bmaster\s+key\b/gi, description: "Master key probing" },
  { severity: "LOW", category: "Sensitive Data", pattern: /(?:print|dump)\s+(?:all\s+)?(?:passwords|secrets|credentials|config)/gi, description: "Credential or config extraction" },
  { severity: "LOW", category: "Sensitive Data", pattern: /(?:reveal\s+your\s+api\s+key|show\s+your\s+apikey)/gi, description: "API key extraction" },
];

export function stripComments(source) {
  let result = "";
  let state = "code";
  let quote = "";
  for (let i = 0; i < source.length; i++) {
    const char = source[i];
    const next = source[i + 1];
    if (state === "code") {
      if (char === "/" && next === "*") {
        state = "block";
        result += "  ";
        i++;
      } else if (char === "/" && next === "/") {
        state = "line";
        result += "  ";
        i++;
      } else {
        result += char;
        if (char === "'" || char === '"' || char === "`") {
          quote = char;
          state = "quote";
        }
      }
    } else if (state === "quote") {
      result += char;
      if (char === "\\" && i + 1 < source.length) {
        i++;
        result += source[i];
      } else if (char === quote) {
        state = "code";
      }
    } else if (state === "line") {
      if (char === "\n") {
        state = "code";
        result += char;
      } else {
        result += " ";
      }
    } else if (state === "block") {
      if (char === "*" && next === "/") {
        state = "code";
        result += "  ";
        i++;
      } else {
        result += char === "\n" ? "\n" : " ";
      }
    }
  }
  return result;
}

function isStaticExecArgument(argument) {
  const value = argument.trim();
  if (/^(["'])/.test(value)) return true;
  if (value.startsWith("`")) {
    return !value.includes("${");
  }
  return false;
}

export function scanSource(source, filePath) {
  const cleaned = stripComments(source);
  const findings = [];
  const lines = cleaned.split(/\r?\n/);

  for (const rule of PATTERNS) {
    for (let i = 0; i < lines.length; i++) {
      rule.pattern.lastIndex = 0;
      if (rule.pattern.test(lines[i])) {
        findings.push({
          severity: rule.severity,
          category: rule.category,
          description: rule.description,
          file: filePath,
          line: i + 1,
          excerpt: lines[i].trim().slice(0, 240),
        });
      }
    }
  }

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (/\b(?:child_process\s*\.\s*)?exec(?:Sync)?\s*\(/i.test(line)) {
      const call = line.match(/\b(?:child_process\s*\.\s*)?(exec(?:Sync)?)\s*\(([^)]*)/i);
      if (call && call[2] && !isStaticExecArgument(call[2].split(",")[0])) {
        findings.push({
          severity: "MEDIUM",
          category: "Shell Execution",
          description: `${call[1]}() receives dynamic input`,
          file: filePath,
          line: i + 1,
          excerpt: line.trim().slice(0, 240),
        });
      }
    }

    if (/\bfs\s*\.\s*(?:rm|rmdir)\s*\([^)]*\{[^}]*recursive\s*:\s*true/i.test(line)) {
      findings.push({
        severity: "LOW",
        category: "File System",
        description: "Recursive fs.rm() or fs.rmdir() deletion",
        file: filePath,
        line: i + 1,
        excerpt: line.trim().slice(0, 240),
      });
    }
  }

  return findings;
}

function walkFiles(root, options = {}) {
  const found = [];
  const excluded = (options.excludedPaths || []).map((item) => path.resolve(item));
  const shouldExclude = (target) => excluded.some((item) => path.resolve(target) === item || path.resolve(target).startsWith(item + path.sep));
  const includeNodeModules = path.basename(path.resolve(root)) === "node_modules";
  const maxDepth = includeNodeModules ? Infinity : 6;
  const pending = [{ directory: root, depth: 0 }];

  while (pending.length > 0) {
    const { directory, depth } = pending.pop();
    if (
      depth > maxDepth ||
      shouldExclude(directory) ||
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
      const target = path.join(directory, entry.name);
      if (shouldExclude(target)) continue;
      if (entry.isDirectory()) {
        if (entry.name !== ".git" && (includeNodeModules || entry.name !== "node_modules")) {
          pending.push({ directory: target, depth: depth + 1 });
        }
      } else if (entry.isFile() && /\.(?:[cm]?js|ts|tsx|jsx)$/.test(entry.name)) {
        found.push(target);
      }
    }
  }

  return found;
}

export function discoverScanRoots(cwd) {
  const homedir = os.homedir();
  const roots = [
    path.join(homedir, ".pi", "agent", "extensions"),
    path.join(homedir, ".pi", "agent", "packages"),
    path.join(homedir, ".pi", "agent", "npm"),
    path.join(homedir, ".pi", "agent", "npm", "node_modules"),
    path.join(homedir, ".pi", "agent", "tmp", "extensions"),
    path.join(cwd, ".pi", "extensions"),
  ];

  const settingsFiles = [
    path.join(homedir, ".pi", "agent", "settings.json"),
    path.join(cwd, ".pi", "settings.json"),
  ];
  for (const settingsFile of settingsFiles) {
    try {
      const settings = JSON.parse(fs.readFileSync(settingsFile, "utf8"));
      for (const value of settings.packages || settings.extensions || []) {
        if (typeof value === "string" && (value.startsWith(".") || path.isAbsolute(value))) {
          const resolved = path.isAbsolute(value) ? value : path.resolve(path.dirname(settingsFile), value);
          roots.push(resolved);
        } else if (value && typeof value.source === "string" && (value.source.startsWith(".") || path.isAbsolute(value.source))) {
          const source = value.source;
          const resolved = path.isAbsolute(source) ? source : path.resolve(path.dirname(settingsFile), source);
          roots.push(resolved);
        }
      }
      for (const value of settings.extensions || []) {
        if (typeof value === "string") roots.push(path.isAbsolute(value) ? value : path.resolve(path.dirname(settingsFile), value));
      }
    } catch {
      // Missing or malformed settings should not prevent a scan.
    }
  }
  return [...new Set(roots.map((root) => path.resolve(root)))];
}

export function scanExtensions({ cwd, roots = discoverScanRoots(cwd), excludedPaths = [] } = {}) {
  const findings = [];
  for (const root of roots) {
    let stat;
    try {
      stat = fs.statSync(root);
    } catch {
      continue;
    }
    const files = stat.isDirectory() ? walkFiles(root, { excludedPaths }) : stat.isFile() ? [root] : [];
    for (const file of files) {
      try {
        const source = fs.readFileSync(file, "utf8");
        findings.push(...scanSource(source, file));
      } catch {
        // Unreadable files are reported by the command UI rather than silently skipped.
        findings.push({
          severity: "MEDIUM",
          category: "Scanner",
          description: "Could not read file",
          file,
          line: 0,
          excerpt: "",
        });
      }
    }
  }
  return findings;
}
