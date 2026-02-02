import { readFile, readdir, stat, access } from "node:fs/promises";
import { join, relative, extname } from "node:path";
import { rules, type Finding, type Rule } from "./rules.js";

const SKIP_DIRS = new Set([
  "node_modules",
  ".git",
  ".next",
  ".nuxt",
  "dist",
  "build",
  "out",
  ".output",
  "coverage",
  ".cache",
  ".turbo",
  "vendor",
  "__pycache__",
  ".venv",
  "venv",
  "env",
]);

const SCAN_EXTENSIONS = new Set([
  ".js", ".ts", ".jsx", ".tsx", ".mjs", ".cjs",
  ".py", ".rb", ".go", ".rs", ".java",
  ".html", ".htm", ".vue", ".svelte",
  ".json", ".yaml", ".yml", ".toml",
  ".env", ".env.local", ".env.production", ".env.development",
  ".sql", ".graphql", ".gql",
  ".php", ".sh", ".bash",
]);

function shouldScanFile(filePath: string): boolean {
  const ext = extname(filePath);
  const basename = filePath.split("/").pop() || "";
  if (basename.startsWith(".env")) return true;
  if (ext === "") return false;
  return SCAN_EXTENSIONS.has(ext);
}

async function walkDir(dir: string, baseDir: string): Promise<string[]> {
  const files: string[] = [];
  let entries;
  try {
    entries = await readdir(dir, { withFileTypes: true });
  } catch {
    return files;
  }

  const promises: Promise<string[]>[] = [];

  for (const entry of entries) {
    const fullPath = join(dir, entry.name);
    if (entry.isDirectory()) {
      if (!SKIP_DIRS.has(entry.name) && !entry.name.startsWith(".")) {
        promises.push(walkDir(fullPath, baseDir));
      }
    } else if (entry.isFile() && shouldScanFile(entry.name)) {
      files.push(fullPath);
    }
  }

  const nested = await Promise.all(promises);
  for (const list of nested) {
    files.push(...list);
  }

  return files;
}

function scanContent(
  content: string,
  filePath: string,
  rule: Rule
): Finding[] {
  const findings: Finding[] = [];
  const lines = content.split("\n");

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    // reset regex lastIndex for global patterns
    rule.pattern.lastIndex = 0;
    let match;
    while ((match = rule.pattern.exec(line)) !== null) {
      const matchText = match[0];
      // skip matches in comments for some rules
      const trimmed = line.trimStart();
      if (
        rule.id.startsWith("secret-") &&
        (trimmed.startsWith("//") || trimmed.startsWith("#") || trimmed.startsWith("*"))
      ) {
        // still flag secrets even in comments — they shouldn't be there
      }

      findings.push({
        rule: rule.id,
        severity: rule.severity,
        file: filePath,
        line: i + 1,
        message: rule.message,
        match: matchText.length > 60 ? matchText.slice(0, 57) + "..." : matchText,
      });

      // prevent infinite loops on zero-length matches
      if (match.index === rule.pattern.lastIndex) {
        rule.pattern.lastIndex++;
      }
    }
  }

  return findings;
}

export interface ScanResult {
  findings: Finding[];
  filesScanned: number;
  duration: number;
}

export async function scan(targetDir: string): Promise<ScanResult> {
  const start = performance.now();

  // check if directory exists
  try {
    await access(targetDir);
  } catch {
    throw new Error(`Directory not found: ${targetDir}`);
  }

  const files = await walkDir(targetDir, targetDir);
  const allFindings: Finding[] = [];

  // process files concurrently in batches
  const BATCH_SIZE = 50;
  for (let i = 0; i < files.length; i += BATCH_SIZE) {
    const batch = files.slice(i, i + BATCH_SIZE);
    const results = await Promise.all(
      batch.map(async (filePath) => {
        const findings: Finding[] = [];
        try {
          const content = await readFile(filePath, "utf-8");
          const relPath = relative(targetDir, filePath);

          for (const rule of rules) {
            if (rule.fileFilter && !rule.fileFilter.test(filePath)) {
              continue;
            }
            findings.push(...scanContent(content, relPath, rule));
          }
        } catch {
          // skip files we can't read
        }
        return findings;
      })
    );
    for (const result of results) {
      allFindings.push(...result);
    }
  }

  // sort: critical first, then warning, then info
  const severityOrder = { critical: 0, warning: 1, info: 2 };
  allFindings.sort((a, b) => {
    const diff = severityOrder[a.severity] - severityOrder[b.severity];
    if (diff !== 0) return diff;
    return a.file.localeCompare(b.file);
  });

  return {
    findings: allFindings,
    filesScanned: files.length,
    duration: performance.now() - start,
  };
}

// check for .gitignore missing .env
export async function checkGitignore(targetDir: string): Promise<Finding[]> {
  const findings: Finding[] = [];
  const gitignorePath = join(targetDir, ".gitignore");

  try {
    const content = await readFile(gitignorePath, "utf-8");
    if (!content.includes(".env")) {
      findings.push({
        rule: "gitignore-no-env",
        severity: "critical",
        file: ".gitignore",
        line: 1,
        message: ".gitignore does not exclude .env files. Secrets may be committed.",
        match: "(missing .env pattern)",
      });
    }
  } catch {
    // check if .env exists without .gitignore
    try {
      await access(join(targetDir, ".env"));
      findings.push({
        rule: "gitignore-missing",
        severity: "critical",
        file: "(project root)",
        line: 0,
        message: ".env file exists but no .gitignore found. Secrets may be committed.",
        match: ".env without .gitignore",
      });
    } catch {
      // no .env, no .gitignore — fine
    }
  }

  return findings;
}
