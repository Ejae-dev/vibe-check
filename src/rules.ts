export interface Finding {
  rule: string;
  severity: "critical" | "warning" | "info";
  file: string;
  line: number;
  message: string;
  match: string;
}

export interface Rule {
  id: string;
  name: string;
  severity: "critical" | "warning" | "info";
  pattern: RegExp;
  message: string;
  fileFilter?: RegExp;
}

export const rules: Rule[] = [
  // === CRITICAL: hardcoded secrets ===
  {
    id: "secret-openai",
    name: "Hardcoded OpenAI Key",
    severity: "critical",
    pattern: /sk-[a-zA-Z0-9]{20,}/g,
    message: "OpenAI API key hardcoded in source. Use environment variables.",
  },
  {
    id: "secret-stripe",
    name: "Hardcoded Stripe Key",
    severity: "critical",
    pattern: /(?:sk|pk)_(?:test|live)_[a-zA-Z0-9]{10,}/g,
    message: "Stripe API key hardcoded in source. Use environment variables.",
  },
  {
    id: "secret-aws",
    name: "Hardcoded AWS Key",
    severity: "critical",
    pattern: /AKIA[0-9A-Z]{16}/g,
    message: "AWS access key hardcoded in source. Use environment variables.",
  },
  {
    id: "secret-supabase",
    name: "Hardcoded Supabase Key",
    severity: "critical",
    pattern: /eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9\.[a-zA-Z0-9_-]{20,}\.[a-zA-Z0-9_-]{20,}/g,
    message: "Supabase/JWT token hardcoded in source. Use environment variables.",
  },
  {
    id: "secret-github",
    name: "Hardcoded GitHub Token",
    severity: "critical",
    pattern: /ghp_[a-zA-Z0-9]{36}/g,
    message: "GitHub personal access token hardcoded in source.",
  },
  {
    id: "secret-generic",
    name: "Hardcoded Secret Assignment",
    severity: "critical",
    pattern: /(?:api[_-]?key|api[_-]?secret|password|secret[_-]?key|access[_-]?token|auth[_-]?token)\s*[:=]\s*["'][a-zA-Z0-9+/=_-]{16,}["']/gi,
    message: "Possible secret hardcoded in source. Use environment variables.",
  },
  {
    id: "secret-private-key",
    name: "Private Key in Source",
    severity: "critical",
    pattern: /-----BEGIN (?:RSA |EC |DSA )?PRIVATE KEY-----/g,
    message: "Private key found in source code. Never commit private keys.",
  },

  // === CRITICAL: injection vectors ===
  {
    id: "sqli-concat",
    name: "SQL Injection via Concatenation",
    severity: "critical",
    pattern: /(?:query|execute|raw|sql)\s*\(\s*(?:`[^`]*\$\{|['"][^'"]*['"]\s*\+\s*(?:req\.|params\.|body\.|query\.))/gi,
    message: "SQL query built with string concatenation. Use parameterized queries.",
  },
  {
    id: "sqli-template",
    name: "SQL Injection via Template Literal",
    severity: "critical",
    pattern: /(?:SELECT|INSERT|UPDATE|DELETE|FROM|WHERE)\s[^;]*\$\{(?:req\.|params\.|body\.|query\.|args\.|input)/gi,
    message: "SQL query uses unsanitized template literal interpolation. Use parameterized queries.",
  },
  {
    id: "eval-usage",
    name: "eval() Usage",
    severity: "critical",
    pattern: /\beval\s*\(/g,
    message: "eval() can execute arbitrary code. Avoid it entirely.",
    fileFilter: /\.(js|ts|jsx|tsx|mjs|cjs)$/,
  },
  {
    id: "function-constructor",
    name: "Function Constructor",
    severity: "critical",
    pattern: /new\s+Function\s*\(/g,
    message: "new Function() is equivalent to eval(). Avoid it.",
  },
  {
    id: "child-process-unsanitized",
    name: "Unsanitized Shell Execution",
    severity: "critical",
    pattern: /(?:exec|execSync|spawn|spawnSync)\s*\(\s*(?:`[^`]*\$\{|['"][^'"]*['"]\s*\+)/g,
    message: "Shell command built with string interpolation. Risk of command injection.",
  },

  // === WARNING: missing security patterns ===
  {
    id: "no-rate-limit",
    name: "Route Without Rate Limiting",
    severity: "warning",
    pattern: /(?:app|router)\s*\.\s*(?:get|post|put|patch|delete)\s*\(\s*['"`][^'"`]+['"`]\s*,\s*(?:async\s+)?\(?(?:req|ctx)/g,
    message: "Route handler has no rate limiting middleware. Consider adding rate limiting.",
    fileFilter: /\.(js|ts|mjs|cjs)$/,
  },
  {
    id: "no-helmet",
    name: "Express Without Helmet",
    severity: "warning",
    pattern: /require\s*\(\s*['"]express['"]\s*\)|from\s+['"]express['"]/g,
    message: "Express app detected. Consider using helmet() for security headers.",
    fileFilter: /\.(js|ts|mjs|cjs)$/,
  },
  {
    id: "cors-wildcard",
    name: "CORS Wildcard Origin",
    severity: "warning",
    pattern: /(?:cors\s*\(\s*\)|['"]Access-Control-Allow-Origin['"]\s*,\s*['"]?\*['"]?|origin:\s*(?:true|\*|['"]?\*['"]?))/g,
    message: "CORS allows all origins. Restrict to specific domains in production.",
  },
  {
    id: "no-input-validation",
    name: "Unvalidated Request Body",
    severity: "warning",
    pattern: /(?:req\.body\.[a-zA-Z]+|req\.query\.[a-zA-Z]+|req\.params\.[a-zA-Z]+)\s*(?:;|\))/g,
    message: "Request input used without validation. Validate and sanitize user input.",
    fileFilter: /\.(js|ts|mjs|cjs)$/,
  },
  {
    id: "innerHTML-usage",
    name: "innerHTML Assignment",
    severity: "warning",
    pattern: /\.innerHTML\s*[=+](?!=)/g,
    message: "innerHTML can cause XSS. Use textContent or sanitize the input.",
  },
  {
    id: "dangerously-set-html",
    name: "React dangerouslySetInnerHTML",
    severity: "warning",
    pattern: /dangerouslySetInnerHTML/g,
    message: "dangerouslySetInnerHTML can cause XSS if input isn't sanitized.",
  },
  {
    id: "jwt-no-verify",
    name: "JWT Without Verification",
    severity: "warning",
    pattern: /jwt\.decode\s*\(/g,
    message: "jwt.decode() does not verify the token. Use jwt.verify() instead.",
  },
  {
    id: "http-no-https",
    name: "HTTP URL (Not HTTPS)",
    severity: "warning",
    pattern: /['"]http:\/\/(?!localhost|127\.0\.0\.1|0\.0\.0\.0)[^'"]+['"]/g,
    message: "Non-HTTPS URL detected. Use HTTPS in production.",
  },
  {
    id: "console-log-sensitive",
    name: "Logging Potentially Sensitive Data",
    severity: "warning",
    pattern: /console\.log\s*\([^)]*(?:password|secret|token|key|auth|credential|cookie)/gi,
    message: "Logging potentially sensitive data. Remove before production.",
  },
  {
    id: "todo-security",
    name: "Security TODO Left Behind",
    severity: "warning",
    pattern: /\/\/\s*(?:TODO|FIXME|HACK|XXX).*(?:auth|secur|validat|sanitiz|encrypt|hash|permission|csrf|xss|inject)/gi,
    message: "Unresolved security-related TODO comment found.",
  },

  // === INFO: best practices ===
  {
    id: "env-file-committed",
    name: ".env File in Source",
    severity: "info",
    pattern: /^(?:DATABASE_URL|API_KEY|SECRET|PASSWORD|TOKEN)\s*=/gm,
    message: "This looks like a .env file. Make sure it's in .gitignore.",
    fileFilter: /\.env(?:\.\w+)?$/,
  },
  {
    id: "disabled-eslint",
    name: "ESLint Disabled",
    severity: "info",
    pattern: /(?:\/\/\s*eslint-disable|\/\*\s*eslint-disable)/g,
    message: "ESLint rule disabled. Review if this suppression is necessary.",
  },
  {
    id: "ts-ignore",
    name: "TypeScript Ignore",
    severity: "info",
    pattern: /@ts-ignore|@ts-nocheck/g,
    message: "TypeScript checking suppressed. Fix the type error instead.",
  },
  {
    id: "any-type",
    name: "TypeScript any Type",
    severity: "info",
    pattern: /:\s*any\b/g,
    message: "Using 'any' type defeats TypeScript's safety. Use a specific type.",
    fileFilter: /\.tsx?$/,
  },
];
