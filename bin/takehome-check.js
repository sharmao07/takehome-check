#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";
import { scanFiles } from "../lib/scanner.js";

const SKIP_DIRS = new Set([
  "node_modules",
  ".git",
  "dist",
  "build",
  ".next",
  "vendor",
]);

const MAX_FILE_BYTES = 512 * 1024;

function collectFiles(rootDir) {
  const files = [];

  function walk(dir) {
    const entries = fs.readdirSync(dir, { withFileTypes: true });
    for (const ent of entries) {
      if (SKIP_DIRS.has(ent.name)) continue;
      const abs = path.join(dir, ent.name);
      if (ent.isDirectory()) {
        walk(abs);
      } else if (ent.isFile()) {
        let stat;
        try {
          stat = fs.statSync(abs);
        } catch {
          continue;
        }
        if (stat.size > MAX_FILE_BYTES) continue;
        try {
          const content = fs.readFileSync(abs, "utf8");
          if (content.includes("\u0000")) continue; // skip binary files
          const rel = path.relative(rootDir, abs).replaceAll(path.sep, "/");
          files.push({ path: rel, content });
        } catch {
          continue;
        }
      }
    }
  }

  walk(rootDir);
  files.sort((a, b) => a.path.localeCompare(b.path));
  return files;
}

function main() {
  const args = process.argv.slice(2);
  let asJson = false;
  let targetArg = ".";

  for (const arg of args) {
    if (arg === "--json") {
      asJson = true;
    } else if (arg === "--help" || arg === "-h") {
      console.log("takehome-check v0.1.1 — Check a take-home repo before you run it.");
      console.log("Usage: takehome-check [folder] [--json]");
      console.log("Exit codes: 0 OK | 1 CHECK | 2 STOP | 3 unreadable folder");
      return;
    } else if (!arg.startsWith("-")) {
      targetArg = arg;
    }
  }

  const targetDir = path.resolve(targetArg);
  if (!fs.existsSync(targetDir) || !fs.statSync(targetDir).isDirectory()) {
    console.error(`Error: cannot read folder "${targetArg}"`);
    process.exit(3);
  }

  let files;
  try {
    files = collectFiles(targetDir);
  } catch (err) {
    console.error(`Error reading "${targetArg}": ${err instanceof Error ? err.message : String(err)}`);
    process.exit(3);
  }

  const report = scanFiles(files);

  if (asJson) {
    console.log(JSON.stringify(report, null, 2));
  } else {
    console.log(`[${report.verdict}] ${path.basename(targetDir)} (${report.fileCount} file(s) scanned)`);
    console.log(report.summary);
    if (report.findings.length > 0) {
      console.log("");
      for (const f of report.findings) {
        const loc = f.line > 0 ? `${f.file}:${f.line}` : f.file;
        console.log(`- [${f.level} ${f.id}] ${f.title}`);
        console.log(`  Location: ${loc}`);
        if (f.excerpt) console.log(`  Line:     ${f.excerpt}`);
        console.log(`  Why:      ${f.why}`);
      }
    }
  }

  if (report.verdict === "STOP") process.exit(2);
  if (report.verdict === "CHECK") process.exit(1);
  process.exit(0);
}

main();
