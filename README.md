# vibe-check

> security linter for vibe-coded projects — catch what AI forgot

[![npm version](https://img.shields.io/npm/v/vibe-check)](https://www.npmjs.com/package/vibe-check)
[![license](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

---

## why

remember when someone [registered 500k fake users](https://x.com/galnagli) on an agent platform because there was zero rate limiting, no RLS, and API keys sitting in the open? that's what happens when AI writes your code and nobody reviews the security.

vibe coding is great for speed. but AI tends to:
- hardcode API keys instead of using env vars
- skip rate limiting on routes
- build SQL queries with string concatenation
- forget input validation entirely
- leave CORS wide open

**vibe-check** scans your codebase and flags these patterns before they become headlines.

---

## install

```bash
# run directly (no install)
npx vibe-check .

# or install globally
npm install -g vibe-check
```

---

## usage

```bash
# scan current directory
vibe-check .

# scan a specific project
vibe-check ./my-saas-app

# only show critical + warning (skip info)
vibe-check . --severity warning

# JSON output for CI/CD
vibe-check . --json

# pipe to jq for filtering
vibe-check . --json | jq '.findings[] | select(.severity == "critical")'
```

---

## example output

```
vibe-check scanning /Users/dev/my-app

src/api/auth.ts
   CRIT  OpenAI API key hardcoded in source. Use environment variables.  :14
         sk-proj-abc123def456ghi789...
   CRIT  SQL query uses unsanitized template literal interpolation.      :28
         SELECT * FROM users WHERE email = '${req.body.email}'

src/server.ts
   WARN  Route handler has no rate limiting middleware.                   :15
         app.post('/api/login', async (req...
   WARN  CORS allows all origins. Restrict to specific domains.          :8
         cors()

src/utils/render.ts
   WARN  innerHTML can cause XSS. Use textContent or sanitize.           :42
         .innerHTML =

──────────────────────────────────────────────────
vibe check complete
142 files scanned in 89ms

  2 critical
  3 warnings
  0 info
  5 total issues

  vibe score: 45/100 — getting there

  fix the critical issues before deploying.
  secrets in source code = game over.
```

---

## what it checks

### critical (these will get you hacked)
| rule | description |
|------|------------|
| `secret-openai` | hardcoded OpenAI API keys |
| `secret-stripe` | hardcoded Stripe keys |
| `secret-aws` | hardcoded AWS access keys |
| `secret-supabase` | hardcoded Supabase/JWT tokens |
| `secret-github` | hardcoded GitHub tokens |
| `secret-generic` | generic secret assignments (`api_key = "..."`) |
| `secret-private-key` | private keys in source |
| `sqli-concat` | SQL injection via string concatenation |
| `sqli-template` | SQL injection via template literals with user input |
| `eval-usage` | `eval()` usage |
| `function-constructor` | `new Function()` usage |
| `child-process-unsanitized` | shell commands with unsanitized input |
| `gitignore-no-env` | .gitignore doesn't exclude .env files |

### warning (fix before production)
| rule | description |
|------|------------|
| `no-rate-limit` | route handlers without rate limiting |
| `no-helmet` | express app without helmet security headers |
| `cors-wildcard` | CORS allowing all origins |
| `no-input-validation` | request input used without validation |
| `innerHTML-usage` | innerHTML assignment (XSS risk) |
| `dangerously-set-html` | React dangerouslySetInnerHTML |
| `jwt-no-verify` | jwt.decode() without verification |
| `http-no-https` | non-HTTPS URLs |
| `console-log-sensitive` | logging sensitive data |
| `todo-security` | unresolved security TODOs |

### info (worth reviewing)
| rule | description |
|------|------------|
| `env-file-committed` | .env file that might be committed |
| `disabled-eslint` | eslint rules disabled |
| `ts-ignore` | TypeScript checking suppressed |
| `any-type` | TypeScript `any` type usage |

---

## CI/CD integration

```yaml
# GitHub Actions
- name: Security check
  run: npx vibe-check . --severity warning
  # exits with code 1 if critical issues found
```

```yaml
# GitLab CI
security-scan:
  script:
    - npx vibe-check . --json > security-report.json
  artifacts:
    reports:
      - security-report.json
```

---

## how it works

vibe-check is a zero-dependency static analysis tool. it:

1. walks your project directory (skipping `node_modules`, `.git`, etc.)
2. reads source files concurrently in batches
3. runs regex-based pattern matching against 25+ security rules
4. outputs findings sorted by severity with file:line references
5. calculates a vibe score (100 = clean, 0 = on fire)

it's fast because it's simple — no AST parsing, no language servers, just battle-tested patterns that catch the most common AI-generated security mistakes.

---

## license

MIT
