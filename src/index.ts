#!/usr/bin/env node

import { resolve } from "node:path";
import { scan, checkGitignore, type ScanResult } from "./scanner.js";
import type { Finding } from "./rules.js";

// ANSI color codes
const RED = "\x1b[31m";
const YELLOW = "\x1b[33m";
const CYAN = "\x1b[36m";
const GRAY = "\x1b[90m";
const BOLD = "\x1b[1m";
const DIM = "\x1b[2m";
const RESET = "\x1b[0m";
const BG_RED = "\x1b[41m";
const BG_YELLOW = "\x1b[43m";
const BG_CYAN = "\x1b[46m";
const WHITE = "\x1b[97m";
const GREEN = "\x1b[32m";

function severityIcon(severity: Finding["severity"]): string {
  switch (severity) {
    case "critical":
      return `${BG_RED}${WHITE} CRIT ${RESET}`;
    case "warning":
      return `${BG_YELLOW}${WHITE} WARN ${RESET}`;
    case "info":
      return `${BG_CYAN}${WHITE} INFO ${RESET}`;
  }
}

function severityColor(severity: Finding["severity"]): string {
  switch (severity) {
    case "critical":
      return RED;
    case "warning":
      return YELLOW;
    case "info":
      return CYAN;
  }
}

function printFindings(findings: Finding[]): void {
  let currentFile = "";

  for (const f of findings) {
    if (f.file !== currentFile) {
      currentFile = f.file;
      console.log(`\n${BOLD}${f.file}${RESET}`);
    }

    const icon = severityIcon(f.severity);
    const color = severityColor(f.severity);
    const line = f.line > 0 ? `${DIM}:${f.line}${RESET}` : "";
    console.log(`  ${icon} ${color}${f.message}${RESET}${line}`);
    if (f.match && f.match !== "(missing .env pattern)") {
      console.log(`       ${GRAY}${f.match}${RESET}`);
    }
  }
}

function printSummary(
  findings: Finding[],
  filesScanned: number,
  duration: number
): void {
  const critical = findings.filter((f) => f.severity === "critical").length;
  const warnings = findings.filter((f) => f.severity === "warning").length;
  const info = findings.filter((f) => f.severity === "info").length;
  const total = findings.length;

  console.log(`\n${"─".repeat(50)}`);
  console.log(`${BOLD}vibe check complete${RESET}`);
  console.log(`${DIM}${filesScanned} files scanned in ${duration.toFixed(0)}ms${RESET}\n`);

  if (total === 0) {
    console.log(`${GREEN}${BOLD}  no issues found - your vibes are immaculate${RESET}\n`);
    return;
  }

  if (critical > 0) console.log(`  ${RED}${BOLD}${critical} critical${RESET}`);
  if (warnings > 0) console.log(`  ${YELLOW}${BOLD}${warnings} warnings${RESET}`);
  if (info > 0) console.log(`  ${CYAN}${BOLD}${info} info${RESET}`);
  console.log(`  ${DIM}${total} total issues${RESET}`);

  // vibe score
  const deductions = critical * 20 + warnings * 5 + info * 1;
  const score = Math.max(0, 100 - deductions);
  let scoreColor = GREEN;
  let verdict = "clean vibes";
  if (score < 30) {
    scoreColor = RED;
    verdict = "needs serious work";
  } else if (score < 60) {
    scoreColor = YELLOW;
    verdict = "getting there";
  } else if (score < 80) {
    scoreColor = CYAN;
    verdict = "decent but check the warnings";
  }

  console.log(`\n  ${BOLD}vibe score: ${scoreColor}${score}/100${RESET} ${DIM}— ${verdict}${RESET}\n`);

  if (critical > 0) {
    console.log(`  ${RED}${BOLD}fix the critical issues before deploying.${RESET}`);
    console.log(`  ${DIM}secrets in source code = game over.${RESET}\n`);
  }
}

function printHelp(): void {
  console.log(`
${BOLD}vibe-check${RESET} — security linter for vibe-coded projects

${BOLD}usage:${RESET}
  vibe-check <directory>     scan a directory
  vibe-check .               scan current directory
  npx vibe-check .           run without installing

${BOLD}options:${RESET}
  --json                     output as JSON
  --severity <level>         minimum severity: critical, warning, info (default: info)
  --help, -h                 show this help

${BOLD}examples:${RESET}
  vibe-check .
  vibe-check ./my-project --severity warning
  vibe-check . --json | jq '.findings[] | select(.severity == "critical")'
`);
}

async function main(): Promise<void> {
  const args = process.argv.slice(2);

  if (args.includes("--help") || args.includes("-h") || args.length === 0) {
    printHelp();
    process.exit(0);
  }

  const jsonOutput = args.includes("--json");
  const sevIdx = args.indexOf("--severity");
  const minSeverity = sevIdx !== -1 ? args[sevIdx + 1] : "info";
  const severityLevels = ["critical", "warning", "info"];
  const minSevIndex = severityLevels.indexOf(minSeverity);

  // find the target directory (first arg that isn't a flag)
  let targetDir = ".";
  for (const arg of args) {
    if (!arg.startsWith("--") && !arg.startsWith("-")) {
      targetDir = arg;
      break;
    }
  }

  const absPath = resolve(targetDir);

  if (!jsonOutput) {
    console.log(`\n${BOLD}vibe-check${RESET} ${DIM}scanning ${absPath}${RESET}\n`);
  }

  try {
    const result = await scan(absPath);
    const gitignoreFindings = await checkGitignore(absPath);
    const allFindings = [...gitignoreFindings, ...result.findings].filter(
      (f) => severityLevels.indexOf(f.severity) <= minSevIndex
    );

    if (jsonOutput) {
      console.log(
        JSON.stringify(
          {
            findings: allFindings,
            summary: {
              filesScanned: result.filesScanned,
              duration: Math.round(result.duration),
              critical: allFindings.filter((f) => f.severity === "critical").length,
              warnings: allFindings.filter((f) => f.severity === "warning").length,
              info: allFindings.filter((f) => f.severity === "info").length,
              total: allFindings.length,
              score: Math.max(
                0,
                100 -
                  allFindings.filter((f) => f.severity === "critical").length * 20 -
                  allFindings.filter((f) => f.severity === "warning").length * 5 -
                  allFindings.filter((f) => f.severity === "info").length
              ),
            },
          },
          null,
          2
        )
      );
    } else {
      printFindings(allFindings);
      printSummary(allFindings, result.filesScanned, result.duration);
    }

    // exit with error code if critical issues found
    const hasCritical = allFindings.some((f) => f.severity === "critical");
    if (hasCritical) process.exit(1);
  } catch (err: any) {
    console.error(`${RED}error: ${err.message}${RESET}`);
    process.exit(2);
  }
}

main();
