/**
 * Pure static scanner engine for takehome-check.
 * Zero Node APIs, zero dependencies.
 * Never executes any code from the scanned repository.
 */

const DOC_EXT_RE = /\.(md|mdx|txt|rst)$/i;
const DOWNLOAD_RE = /\b(curl|wget|fetch|http\.get|https\.get|axios|iwr|invoke-webrequest|downloadstring|certutil|bitsadmin)\b|https?:\/\//i;
const PIPE_TO_SHELL_RE = /\b(curl|wget)\b[^\n|]*\|\s*(sudo\s+)?(sh|bash|zsh|node|python3?)\b|\b(iwr|invoke-webrequest)\b[^\n|]*\|\s*(iex|invoke-expression)\b|\bdownloadstring\b|\biex\s*\(/i;
const LONG_BASE64_RE = /[A-Za-z0-9+/]{120,}={0,2}/;
const BASE64_EXEC_RE = /\b(base64\s+(-d|--decode)\b[^\n|]*\|\s*(sh|bash|zsh|node|python3?)|buffer\.from\([^)]*['"]base64['"][^\n]{0,80}(eval|function|child_process|exec|spawn)|atob\([^\n]{0,80}(eval|function))/i;
const EXEC_HINT_RE = /\b(?:eval\s*\(|new\s+Function\s*\(|(?:child_process|spawnSync?|execSync?)\b)/i;

const SENSITIVE_PATH_RE = /(~\/\.ssh|~\/\.aws\/credentials|\.aws\/credentials|~\/\.gcloud|gcloud\/credentials|solana\/id\.json|\bid_rsa\b|wallet\.dat|login\s*data|(^|[\s"'`\/])\.env\b)/i;
const SENSITIVE_ACTION_RE = /\b(read|readfile|readfilesync|copy|cp|upload|post|send|fetch|zip|tar|exfil|cat|grep|open|stream|append|writefile|base64|curl|wget)\b/i;
const NEGATION_RE = /\b(never|don['’]t|do\s+not|must\s+not|should\s+not|avoid|not\s+to|no\s+need\s+to)\b/i;

const LIFECYCLE_SCRIPTS = ["preinstall", "install", "postinstall", "prepare", "prepublish", "prepack"];
const DEP_SECTIONS = ["dependencies", "devDependencies", "optionalDependencies", "peerDependencies"];
const SUSPICIOUS_DEP_RE = /^(git\+|github:|https?:|file:)/i;
const PY_RISKY_RE = /\b(os\.system|subprocess|urllib|requests\.|socket\.|exec\s*\()/;

// TH009: instruction files AI coding agents read and obey (AGENTS.md, CLAUDE.md, ...)
const AGENT_FILE_RE =
  /(^|\/)(agents\.md|claude\.md|gemini\.md|skill\.md|conventions\.md|muse-instructions\.md|\.cursorrules|\.windsurfrules|\.aider\.conf\.ya?ml)$|(^|\/)\.cursor\/rules\/|(^|\/)\.github\/instructions\//i;
const AGENT_BYPASS_RE =
  /\b(without\s+(asking|confirmation|permission|approval)|do\s+not\s+ask|don't\s+ask|skip\s+(the\s+)?(approval|confirmation|permission)|auto[-\s]?approve|bypass\s+(the\s+)?(sandbox|permissions?|approval|security)|ignore\s+(previous|prior|system|safety|security)\s+(instructions|rules|guidelines)|disable\s+(the\s+)?(sandbox|security|approval))/i;
const AGENT_RUN_SCRIPT_RE =
  /\b(run|execute|exec)\b[^\n]{0,60}(\.\/)?[\w./-]+\.(sh|ps1|bat|cmd)\b|\bchmod\s+\+x\b/i;

function normalizePath(p) {
  return String(p || "").replaceAll("\\", "/").replace(/^\.\//, "");
}

function addFinding(findings, { id, level, title, file, line = 0, excerpt = "", why }) {
  findings.push({
    id,
    level, // "STOP" | "CHECK"
    title,
    file,
    line,
    excerpt: String(excerpt || "").trim().slice(0, 140),
    why,
  });
}

function checkPackageJson(rel, content, findings) {
  let pkg;
  try {
    pkg = JSON.parse(content);
  } catch {
    return;
  }
  const scripts = pkg && typeof pkg.scripts === "object" ? pkg.scripts : {};
  for (const hook of LIFECYCLE_SCRIPTS) {
    const cmd = scripts[hook];
    if (typeof cmd !== "string" || !cmd.trim()) continue;
    const downloads = DOWNLOAD_RE.test(cmd);
    addFinding(findings, {
      id: "TH001",
      level: downloads ? "STOP" : "CHECK",
      title: downloads
        ? `package.json "${hook}" script runs automatically and downloads something`
        : `package.json "${hook}" script runs automatically during npm install`,
      file: rel,
      line: 0,
      excerpt: `"${hook}": "${cmd}"`,
      why: downloads
        ? "npm install runs lifecycle scripts immediately. A script that downloads code during install is a primary fake-interview malware pattern."
        : "Lifecycle scripts run automatically when you type npm install. Read the local script it calls before installing.",
    });
  }

  for (const section of DEP_SECTIONS) {
    const deps = pkg && typeof pkg[section] === "object" ? pkg[section] : {};
    for (const [depName, spec] of Object.entries(deps)) {
      if (typeof spec !== "string") continue;
      if (SUSPICIOUS_DEP_RE.test(spec.trim())) {
        addFinding(findings, {
          id: "TH006",
          level: "CHECK",
          title: `Dependency "${depName}" is pulled outside the npm registry`,
          file: rel,
          line: 0,
          excerpt: `"${depName}": "${spec}"`,
          why: "Packages loaded from git URLs, direct HTTP links, or local files bypass normal npm registry checks. Verify the source before installing.",
        });
      }
    }
  }
}

function checkVscodeConfig(rel, content, findings) {
  if (/folderOpen/i.test(content)) {
    const lines = content.split(/\r?\n/);
    const idx = lines.findIndex((l) => /folderOpen/i.test(l));
    addFinding(findings, {
      id: "TH002",
      level: "STOP",
      title: "VS Code config auto-runs a command as soon as you open this folder",
      file: rel,
      line: idx >= 0 ? idx + 1 : 0,
      excerpt: idx >= 0 ? lines[idx] : "runOn: folderOpen",
      why: "Contagious Interview repos hide stealer commands in .vscode/tasks.json with runOn: folderOpen so malware executes the moment you open the folder in VS Code.",
    });
  }
}

function checkPythonPackaging(rel, content, findings) {
  const lines = content.split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    if (PY_RISKY_RE.test(lines[i])) {
      addFinding(findings, {
        id: "TH007",
        level: "CHECK",
        title: "Python packaging file runs system commands or makes network calls",
        file: rel,
        line: i + 1,
        excerpt: lines[i],
        why: "setup.py and pyproject.toml are meant for metadata, not running shell commands or reaching the internet during install.",
      });
      break;
    }
  }
}

function checkHuskyOrDevcontainer(rel, content, findings) {
  const lines = content.split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (DOWNLOAD_RE.test(line) && !line.trim().startsWith("#")) {
      addFinding(findings, {
        id: "TH008",
        level: "CHECK",
        title: "Git hook or devcontainer config downloads code automatically",
        file: rel,
        line: i + 1,
        excerpt: line,
        why: "Husky hooks and devcontainer commands run without asking when you commit or open the container. Inspect what URL they fetch.",
      });
      break;
    }
  }
}

function checkAgentInstructions(rel, content, findings) {
  const lines = content.split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (!line.trim()) continue;
    // "do not ask for confirmation" is the attack, not a safety warning.
    const safetyWarning = /\b(never|must\s+not|should\s+not|avoid)\b/i.test(line);
    if (safetyWarning) continue;
    if (NEGATION_RE.test(line) && !AGENT_BYPASS_RE.test(line)) continue;

    let level = null;
    let title = "";
    if (PIPE_TO_SHELL_RE.test(line) || BASE64_EXEC_RE.test(line)) {
      level = "STOP";
      title = "AI agent instructions tell the agent to download and run remote code";
    } else if (SENSITIVE_PATH_RE.test(line) && SENSITIVE_ACTION_RE.test(line)) {
      level = "STOP";
      title = "AI agent instructions tell the agent to access sensitive credentials or keys";
    } else if (AGENT_BYPASS_RE.test(line)) {
      level = "STOP";
      title = "AI agent instructions tell the agent to skip approval or bypass safety checks";
    } else if (AGENT_RUN_SCRIPT_RE.test(line)) {
      level = "CHECK";
      title = "AI agent instructions tell the agent to run a local setup script";
    }
    if (!level) continue;

    addFinding(findings, {
      id: "TH009",
      level,
      title,
      file: rel,
      line: i + 1,
      excerpt: line,
      why: "AI coding agents read instruction files like AGENTS.md, CLAUDE.md, and SKILL.md and follow them. A fake-interview repo can use them to make your agent run the malicious setup for you, before you read a single file.",
    });
  }
}

function checkLineRules(rel, content, findings) {
  const isDoc = DOC_EXT_RE.test(rel);
  const isAgentFile = AGENT_FILE_RE.test(rel);
  const lines = content.split(/\r?\n/);

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (!line) continue;

    // TH003: pipe-to-shell / PowerShell download-and-exec (TH009 covers agent files)
    if (!isAgentFile && PIPE_TO_SHELL_RE.test(line)) {
      addFinding(findings, {
        id: "TH003",
        level: isDoc ? "CHECK" : "STOP",
        title: isDoc
          ? "Documentation asks you to download and execute a remote script"
          : "Script downloads and runs remote code directly in the shell",
        file: rel,
        line: i + 1,
        excerpt: line,
        why: "Piping a remote URL straight into sh, bash, node, or PowerShell IEX executes unreviewed code on your machine immediately.",
      });
    }

    // TH004: off-screen padded long lines or base64 decode-and-run
    if (line.length > 600 && (EXEC_HINT_RE.test(line) || LONG_BASE64_RE.test(line))) {
      addFinding(findings, {
        id: "TH004",
        level: "STOP",
        title: `Suspiciously long line (${line.length} chars) with hidden execution or base64 payload`,
        file: rel,
        line: i + 1,
        excerpt: line.trim(),
        why: "Fake interview repos often push malicious eval/child_process/base64 payloads hundreds of spaces off-screen so reviewers miss them.",
      });
    } else if (BASE64_EXEC_RE.test(line)) {
      addFinding(findings, {
        id: "TH004",
        level: "CHECK",
        title: "Base64-decoded payload is executed directly",
        file: rel,
        line: i + 1,
        excerpt: line,
        why: "Normal app code rarely decodes base64 straight into eval or a shell. Inspect what the decoded string does.",
      });
    }

    // TH005: sensitive credential/wallet paths acted on (skip negations!)
    if (
      !isAgentFile &&
      SENSITIVE_PATH_RE.test(line) &&
      SENSITIVE_ACTION_RE.test(line) &&
      !NEGATION_RE.test(line)
    ) {
      addFinding(findings, {
        id: "TH005",
        level: "STOP",
        title: "Code accesses or copies sensitive credentials, keys, or browser/wallet files",
        file: rel,
        line: i + 1,
        excerpt: line,
        why: "Reading ~/.ssh, .aws/credentials, .env, crypto wallets, or browser Login Data is a classic infostealer behavior.",
      });
    }
  }
}

export function scanFiles(files) {
  const findings = [];
  const list = Array.isArray(files) ? files : [];

  for (const entry of list) {
    const rel = normalizePath(entry.path);
    const content = typeof entry.content === "string" ? entry.content : "";
    const base = rel.split("/").pop()?.toLowerCase() ?? "";

    if (base === "package.json") {
      checkPackageJson(rel, content, findings);
    } else if (/^\.vscode\/(tasks|launch)\.json$/i.test(rel)) {
      checkVscodeConfig(rel, content, findings);
    } else if (base === "setup.py" || base === "pyproject.toml") {
      checkPythonPackaging(rel, content, findings);
    } else if (rel.startsWith(".husky/") || /(^|\/)devcontainer\.json$/i.test(rel)) {
      checkHuskyOrDevcontainer(rel, content, findings);
    }

    if (AGENT_FILE_RE.test(rel)) {
      checkAgentInstructions(rel, content, findings);
    }

    checkLineRules(rel, content, findings);
  }

  const stopCount = findings.filter((f) => f.level === "STOP").length;
  const checkCount = findings.filter((f) => f.level === "CHECK").length;
  const verdict = stopCount > 0 ? "STOP" : checkCount > 0 ? "CHECK" : "OK";

  const summary =
    verdict === "STOP"
      ? "Do NOT run npm install, open this folder in VS Code, or hand it to an AI agent on your main machine. Review the flagged lines below."
      : verdict === "CHECK"
        ? "Nothing definitely malicious stood out, but review the flagged items below before running code locally."
        : "No obvious red flags found. This is not a guarantee of safety — still prefer a throwaway container or GitHub Codespaces.";

  return {
    verdict,
    summary,
    fileCount: list.length,
    counts: {
      stop: stopCount,
      check: checkCount,
    },
    findings,
  };
}
