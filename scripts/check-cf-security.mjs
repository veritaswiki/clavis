#!/usr/bin/env node
/**
 * Clavis Cloudflare Workers / Durable Objects & Security L1 Gate
 * Zero third-party dependencies (Node.js >= 20 built-ins only).
 *
 * Distilled from:
 * - cloudflare/skills@47dfc2ce (durable-objects, workers-best-practices, flagship, wrangler)
 * - trailofbits/skills@149d7b21 (insecure-defaults, differential-review)
 *
 * Usage:
 *   node scripts/check-cf-security.mjs [--root <repo-root>] [--targets apps/worker/src,packages/shared/src]
 *
 * Inline suppression (requires rule id + reason):
 *   // cf-sec-ignore: <rule-id> (reason)
 */
import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { dirname, extname, join, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const args = process.argv.slice(2);
function getArg(flag, fallback) {
  const idx = args.indexOf(flag);
  return idx !== -1 && args[idx + 1] ? args[idx + 1] : fallback;
}

const DEFAULT_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const ROOT = resolve(getArg('--root', DEFAULT_ROOT));
const TARGETS = getArg('--targets', 'apps/worker/src,packages/shared/src')
  .split(',')
  .map((s) => s.trim())
  .filter(Boolean);

const SKIP_DIRS = new Set(['node_modules', 'dist', '.wrangler', '.git', 'test', 'tests', '__tests__']);
const CODE_EXTS = new Set(['.ts', '.tsx', '.mts', '.js', '.mjs']);

const findings = [];
function report(severity, rule, filePath, line, message) {
  const relPath = relative(ROOT, filePath).split('\\').join('/');
  findings.push({ severity, rule, file: relPath, line, message });
}

function isSuppressed(lines, lineIdx, rule) {
  const cur = lines[lineIdx] ?? '';
  const prev = lines[lineIdx - 1] ?? '';
  const rx = new RegExp(`cf-sec-ignore:\\s*${rule}\\b`);
  return rx.test(cur) || rx.test(prev);
}

function walk(dir, out = []) {
  if (!existsSync(dir)) return out;
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    if (SKIP_DIRS.has(entry.name)) continue;
    const full = join(dir, entry.name);
    if (entry.isDirectory()) {
      walk(full, out);
    } else if (CODE_EXTS.has(extname(entry.name)) && !/\.(test|spec)\.[cm]?[jt]sx?$/.test(entry.name)) {
      out.push(full);
    }
  }
  return out;
}

/** Strip line/block comments while preserving newline offsets for accurate line numbers. */
function stripComments(src) {
  return src.replace(/\/\*[\s\S]*?\*\/|(?<![:\\])\/\/[^\n]*/g, (m) => m.replace(/[^\n]/g, ' '));
}

function lineOf(src, index) {
  let line = 1;
  for (let i = 0; i < index; i += 1) {
    if (src.charCodeAt(i) === 10) line += 1;
  }
  return line;
}

// Line-level deterministic rules
const LINE_RULES = [
  {
    id: 'cf-fail-open-default',
    severity: 'ERROR',
    rx: /\b(?:env|process\.env)\.[A-Z0-9_]*(?:SECRET|KEY|TOKEN|KEK|SALT|PEPPER|SIGNING|JWT|AUTH|PASSWORD)[A-Z0-9_]*\s*(?:\?\?|\|\|)\s*['"`][^'"`]+['"`]/,
    msg: 'Fail-open fallback secret/auth default detected; fail closed when secret env var is missing.',
  },
  {
    id: 'cf-fail-open-switch',
    severity: 'ERROR',
    rx: /\b(?:REQUIRE_AUTH|VERIFY_SIGNATURE|TLS_VERIFY|SSL_VERIFY|CSRF_CHECK|AUTH_REQUIRED)\s*[:=]\s*(?:false|0|['"`](?:false|0|off|no)['"`])|\b(?:passThroughOnException)\s*\(/i,
    msg: 'Fail-open security switch or ctx.passThroughOnException() detected; use explicit try/catch and fail closed.',
  },
  {
    id: 'cf-unsafe-eval',
    severity: 'ERROR',
    rx: /\b(?:eval|Function)\s*\(|\bnew\s+Function\s*\(|\b(?:setTimeout|setInterval)\s*\(\s*['"`]/,
    msg: 'Dynamic code execution (eval / new Function / string timer) is blocked in Workers and unsafe.',
  },
  {
    id: 'cf-weak-crypto',
    severity: 'ERROR',
    rx: /\bMath\.random\s*\(|(?:digest|createHash|createHmac)\s*\(\s*['"`](?:MD5|SHA-1|SHA1|md5|sha1)['"`]|\b(?:alg|algorithm|cipher)\s*[:=]\s*['"`](?:none|md5|sha1|des|rc4|aes-\d+-ecb)['"`]/i,
    msg: 'Weak randomness (Math.random) or deprecated crypto primitive (MD5/SHA-1/ECB/alg:none); use Web Crypto CSPRNG & SHA-256+/AES-GCM.',
  },
  {
    id: 'cf-hardcoded-secret',
    severity: 'ERROR',
    rx: /\b(?:api[_-]?key|client[_-]?secret|access[_-]?key|private[_-]?key|master[_-]?key|jwt[_-]?secret|signing[_-]?key)\s*[:=]\s*['"`](?![\s$<{])[^'"`]{12,}['"`]|(?:postgres(?:ql)?|mysql|mongodb|redis|amqp):\/\/[^:@\s]+:[^@\s]+@/i,
    msg: 'Possible hardcoded credential or secret URI in source; inject via `wrangler secret put`.',
  },
  {
    id: 'cf-ctx-destructure',
    severity: 'ERROR',
    rx: /\bconst\s*\{[^}]*\b(?:waitUntil|passThroughOnException)\b[^}]*\}\s*=\s*(?:ctx|this\.ctx)\b/,
    msg: 'Destructuring ctx.waitUntil loses `this` binding and throws Illegal invocation at runtime.',
  },
  {
    id: 'cf-rest-api-in-worker',
    severity: 'WARN',
    rx: /\bfetch\s*\(\s*['"`]https:\/\/api\.cloudflare\.com\/client\/v4\//,
    msg: 'Calling Cloudflare REST API inside a Worker; prefer direct zero-hop bindings (R2/DO/KV/Queues).',
  },
  {
    id: 'cf-do-sql-interp',
    severity: 'ERROR',
    rx: /\.sql\.exec\s*(?:<[^>]+>)?\s*\(\s*`[^`]*\$\{/,
    msg: 'Template interpolation inside DO sql.exec(); use parameterized `?` bindings (or add audited cf-sec-ignore for static table names).',
  },
];

function checkFile(filePath) {
  const raw = readFileSync(filePath, 'utf8');
  const lines = raw.split('\n');
  const clean = stripComments(raw);
  const cleanLines = clean.split('\n');

  // 1. Line-level rules
  for (let i = 0; i < cleanLines.length; i += 1) {
    const lineText = cleanLines[i];
    if (!lineText.trim()) continue;
    for (const rule of LINE_RULES) {
      if (rule.rx.test(lineText) && !isSuppressed(lines, i, rule.id)) {
        report(rule.severity, rule.id, filePath, i + 1, rule.msg);
      }
    }
  }

  // 2. Empty catch block without comment/body (check raw so intentional comment explains why)
  const emptyCatchRx = /\bcatch\s*(?:\([^)]*\))?\s*\{\s*\}/g;
  for (const m of raw.matchAll(emptyCatchRx)) {
    const ln = lineOf(raw, m.index);
    if (!isSuppressed(lines, ln - 1, 'cf-swallowed-error')) {
      report('WARN', 'cf-swallowed-error', filePath, ln, 'Empty catch block swallows errors silently; log structured JSON or document rationale.');
    }
  }

  // 3. Durable Object structural checks
  if (/\bextends\s+DurableObject\b/.test(clean)) {
    // 3a. Constructor with SQL init but missing blockConcurrencyWhile
    const ctorMatch = /\bconstructor\s*\([^)]*\)\s*\{([\s\S]{0,1800}?)\n  \}/.exec(clean);
    if (ctorMatch) {
      const ctorBody = ctorMatch[1];
      const ctorLine = lineOf(clean, ctorMatch.index);
      const doesSqlInit = /\b(?:initSchema|sql\.exec|CREATE TABLE)\b/.test(ctorBody);
      const usesGate = /\bblockConcurrencyWhile\s*\(/.test(ctorBody);
      if (doesSqlInit && !usesGate && !isSuppressed(lines, ctorLine - 1, 'cf-do-ctor-gate')) {
        report('WARN', 'cf-do-ctor-gate', filePath, ctorLine, 'DurableObject constructor initializes SQLite schema without ctx.blockConcurrencyWhile().');
      }
    }

    // 3b. blockConcurrencyWhile with external fetch() inside
    const bcwRx = /\bblockConcurrencyWhile\s*\(\s*async\s*\([^)]*\)\s*=>\s*\{([\s\S]{0,1500}?)\}\s*\)/g;
    for (const m of clean.matchAll(bcwRx)) {
      const ln = lineOf(clean, m.index);
      if (/\bfetch\s*\(/.test(m[1]) && !isSuppressed(lines, ln - 1, 'cf-do-bcw-io')) {
        report('ERROR', 'cf-do-bcw-io', filePath, ln, 'External fetch() inside blockConcurrencyWhile() stalls all concurrent DO requests.');
      }
    }
  }

  // 4. Async await inside synchronous SQLite transactionSync()
  const txSyncRx = /\btransactionSync\s*\(\s*(?:async\s*)?\([^)]*\)\s*=>\s*\{([\s\S]{0,2000}?)\}\s*\)/g;
  for (const m of clean.matchAll(txSyncRx)) {
    const ln = lineOf(clean, m.index);
    if (/\bawait\b/.test(m[1]) && !isSuppressed(lines, ln - 1, 'cf-do-tx-async')) {
      report('ERROR', 'cf-do-tx-async', filePath, ln, '`await` inside transactionSync() breaks SQLite transaction atomicity.');
    }
  }

  // 5. L1 monotonic ratchet against new internal DO HTTP-over-DO glue
  checkDoHttpGlueRatchet(filePath, lines, cleanLines);

  // 6. Wildcard CORS combined with Allow-Credentials: true
  if (
    /Access-Control-Allow-Origin['"`]\s*[,:]\s*['"`]\*['"`]/.test(clean) &&
    /Access-Control-Allow-Credentials['"`]\s*[,:]\s*['"`]true['"`]/i.test(clean)
  ) {
    const idx = clean.search(/Access-Control-Allow-Origin/);
    const ln = lineOf(clean, idx);
    if (!isSuppressed(lines, ln - 1, 'cf-cors-wildcard-creds')) {
      report('ERROR', 'cf-cors-wildcard-creds', filePath, ln, 'Wildcard CORS (*) paired with Access-Control-Allow-Credentials: true.');
    }
  }
}

// L1 monotonic shrinking ratchet for legacy internal DO HTTP-over-DO glue.
// - `apps/worker/src/lib/do.ts` (helper definitions) and `doUpgrade()` (WebSocket/SSE) are allowlisted.
// - Any file NOT listed below has cap 0: introducing doJson/doPost/doPut/doPatch/doDelete/doRawFetch
//   or direct DO stub .fetch() fails closed with ERROR [cf-do-http-glue-ratchet].
// - Listed files may only shrink; when a file drops below its cap, tighten the ratchet here.
const DO_HTTP_GLUE_ALLOWLIST_FILES = new Set(['apps/worker/src/lib/do.ts']);
const DO_HTTP_GLUE_RATCHET = Object.freeze({
  'apps/worker/src/routes/bitwarden-protocol.ts': 19,
  'apps/worker/src/routes/gateway-admin.ts': 19,
  'apps/worker/src/routes/vault.ts': 18,
  'apps/worker/src/routes/auth.ts': 16,
  'apps/worker/src/routes/alias-compat.ts': 11,
  'apps/worker/src/routes/oidc.ts': 10,
  'apps/worker/src/routes/setup.ts': 10,
  'apps/worker/src/routes/gateway-drafts-shares.ts': 9,
  'apps/worker/src/routes/gateway-webauthn.ts': 9,
  'apps/worker/src/routes/security.ts': 8,
  'apps/worker/src/lib/mail-ops.ts': 7,
  'apps/worker/src/lib/webpush.ts': 7,
  'apps/worker/src/lib/mail-send.ts': 6,
  'apps/worker/src/routes/bitwarden-admin.ts': 5,
  'apps/worker/src/routes/domain-settings.ts': 4,
  'apps/worker/src/lib/custody-tools.ts': 3,
  'apps/worker/src/lib/effects.ts': 3,
  'apps/worker/src/routes/identities.ts': 2,
});
const DO_HTTP_GLUE_CALL_RX = /\b(?:doJson|doPost|doPut|doPatch|doDelete|doRawFetch)\s*(?:<|\()/g;
const RAW_DO_STUB_FETCH_RX = /\b(?:get(?:Account|Identity|Gateway|Vault|Realtime)Stub\s*\([^)]*\)|(?:account|identity|gateway|vault|realtime)Stub)\.fetch\s*\(/g;

function checkDoHttpGlueRatchet(filePath, lines, cleanLines) {
  const relPath = relative(ROOT, filePath).split('\\').join('/');
  if (!relPath.startsWith('apps/worker/src/') || DO_HTTP_GLUE_ALLOWLIST_FILES.has(relPath)) return;

  const hits = [];
  for (let i = 0; i < cleanLines.length; i += 1) {
    const lineText = cleanLines[i];
    if (!lineText.trim() || lineText.trimStart().startsWith('import ')) continue;
    for (const m of lineText.matchAll(DO_HTTP_GLUE_CALL_RX)) {
      if (!isSuppressed(lines, i, 'cf-do-http-glue-ratchet')) {
        hits.push({ line: i + 1, kind: m[0].replace(/\s*[<(].*$/, '') });
      }
    }
    for (const _m of lineText.matchAll(RAW_DO_STUB_FETCH_RX)) {
      if (!isSuppressed(lines, i, 'cf-do-http-glue-ratchet')) {
        report(
          'ERROR',
          'cf-do-http-glue-ratchet',
          filePath,
          i + 1,
          'Direct Durable Object stub.fetch() call detected; use strongly-typed DO RPC via doRpc() (or doUpgrade() for WS/SSE).',
        );
      }
    }
  }

  const cap = Object.prototype.hasOwnProperty.call(DO_HTTP_GLUE_RATCHET, relPath)
    ? DO_HTTP_GLUE_RATCHET[relPath]
    : 0;
  if (hits.length > cap) {
    report(
      'ERROR',
      'cf-do-http-glue-ratchet',
      filePath,
      hits[cap].line,
      `Internal DO HTTP glue count (${hits.length}) exceeds monotonic ratchet cap (${cap}); use strongly-typed DO RPC via doRpc() instead of ${hits[cap].kind}().`,
    );
  } else if (cap > 0 && hits.length < cap) {
    report(
      'WARN',
      'cf-do-http-glue-stale-ratchet',
      filePath,
      1,
      `DO HTTP glue count (${hits.length}) is below ratchet cap (${cap}); tighten DO_HTTP_GLUE_RATCHET in scripts/check-cf-security.mjs.`,
    );
  }
}

function checkWranglerConfig() {
  const cfgPath = join(ROOT, 'wrangler.jsonc');
  if (!existsSync(cfgPath)) return;
  const raw = readFileSync(cfgPath, 'utf8');
  const lines = raw.split('\n');
  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i];
    if (/"(?:SECRET|API_KEY|PRIVATE_KEY|TOKEN|KEK|PASSWORD)[^"]*"\s*:\s*"[^"]{8,}"/i.test(line)) {
      if (!isSuppressed(lines, i, 'cf-wrangler-secret')) {
        report('ERROR', 'cf-wrangler-secret', cfgPath, i + 1, 'Plaintext secret in wrangler.jsonc; use `wrangler secret put` instead.');
      }
    }
    if (/"new_classes"\s*:/.test(line) && !isSuppressed(lines, i, 'cf-do-legacy-kv')) {
      report('WARN', 'cf-do-legacy-kv', cfgPath, i + 1, 'Legacy KV Durable Object migration (`new_classes`); prefer `new_sqlite_classes`.');
    }
  }
}

for (const t of TARGETS) {
  for (const file of walk(join(ROOT, t))) {
    checkFile(file);
  }
}
checkWranglerConfig();

const errors = findings.filter((f) => f.severity === 'ERROR');
const warns = findings.filter((f) => f.severity === 'WARN');

for (const f of findings) {
  console.log(`${f.severity} [${f.rule}] ${f.file}:${f.line} — ${f.message}`);
}

console.log(
  `\ncheck-cf-security: ${errors.length} error(s), ${warns.length} warning(s) across ${TARGETS.join(', ')}`,
);
process.exit(errors.length > 0 ? 1 : 0);
