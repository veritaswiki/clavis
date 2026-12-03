#!/usr/bin/env node
/**
 * Clavis Architecture Verifier (`pnpm check:arch`)
 *
 * Machine-enforces architectural boundaries, acyclicity, version SSOT,
 * Wrangler prod/test parity, workspace test hygiene, UX invariants, and
 * a shrinking monolith LOC ratchet using Node built-ins + the TypeScript
 * compiler API (zero extra runtime dependencies).
 */
import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { dirname, extname, join, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import ts from 'typescript';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const WORKSPACES = [
  'packages/shared',
  'packages/varlock-plugin',
  'apps/worker',
  'apps/web',
  'apps/extension',
  'apps/cli',
];

const DEFAULT_MAX_LOC = 650;

/**
 * Shrinking baseline ratchet for existing large files.
 * - Any file NOT listed here must stay <= DEFAULT_MAX_LOC.
 * - Listed files may NEVER grow above their recorded cap.
 * - Removing or lowering caps as files are decomposed locks in progress.
 */
const LEGACY_LOC_RATCHET = {};

/** Temporary allowlists for known baseline violations scheduled for removal. */
const ALLOWED_WORKER_ROUTE_IMPORTS = new Set([]);
const ALLOWED_WEB_LIB_COMPONENT_IMPORTS = new Set([]);
const ALLOWED_TYPE_CYCLES = new Set([]);

const errors = [];
function fail(rule, detail) {
  errors.push(`[${rule}] ${detail}`);
}

function toPosix(p) {
  return p.split('\\').join('/');
}

function rel(absPath) {
  return toPosix(relative(ROOT, absPath));
}

function walkFiles(dir, predicate, out = []) {
  if (!existsSync(dir)) return out;
  for (const entry of readdirSync(dir)) {
    if (
      entry === 'node_modules' ||
      entry === 'dist' ||
      entry === 'dist-firefox' ||
      entry === 'dist-packages' ||
      entry === '.wrangler'
    ) {
      continue;
    }
    const full = join(dir, entry);
    const st = statSync(full);
    if (st.isDirectory()) {
      walkFiles(full, predicate, out);
    } else if (predicate(full)) {
      out.push(full);
    }
  }
  return out;
}

function readJson(relPath) {
  return JSON.parse(readFileSync(join(ROOT, relPath), 'utf8'));
}

function stripJsonc(text) {
  let out = '';
  let inString = false;
  let escaped = false;
  let i = 0;
  while (i < text.length) {
    const ch = text[i];
    const next = text[i + 1];
    if (inString) {
      out += ch;
      if (escaped) {
        escaped = false;
      } else if (ch === '\\') {
        escaped = true;
      } else if (ch === '"') {
        inString = false;
      }
      i += 1;
      continue;
    }
    if (ch === '"') {
      inString = true;
      out += ch;
      i += 1;
      continue;
    }
    if (ch === '/' && next === '/') {
      while (i < text.length && text[i] !== '\n') i += 1;
      continue;
    }
    if (ch === '/' && next === '*') {
      i += 2;
      while (i < text.length && !(text[i] === '*' && text[i + 1] === '/')) i += 1;
      i += 2;
      continue;
    }
    out += ch;
    i += 1;
  }
  return out;
}

function readJsonc(relPath) {
  return JSON.parse(stripJsonc(readFileSync(join(ROOT, relPath), 'utf8')));
}

function resolveLocalImport(fromAbs, specifier) {
  if (!specifier.startsWith('.')) return null;
  const baseDir = dirname(fromAbs);
  const candidates = [];
  const stripped = specifier.endsWith('.js')
    ? specifier.slice(0, -3)
    : specifier.endsWith('.jsx')
      ? specifier.slice(0, -4)
      : specifier;

  const raw = resolve(baseDir, stripped);
  candidates.push(
    raw,
    `${raw}.ts`,
    `${raw}.tsx`,
    join(raw, 'index.ts'),
    join(raw, 'index.tsx'),
  );
  for (const c of candidates) {
    if (existsSync(c) && statSync(c).isFile()) {
      return rel(c);
    }
  }
  return null;
}

function parseModuleEdges(absPath) {
  const sourceText = readFileSync(absPath, 'utf8');
  const scriptKind = absPath.endsWith('.tsx') ? ts.ScriptKind.TSX : ts.ScriptKind.TS;
  const sf = ts.createSourceFile(absPath, sourceText, ts.ScriptTarget.Latest, true, scriptKind);
  const edges = [];
  const stringLiterals = [];
  const nativeDialogCalls = [];

  function addEdge(specifier, typeOnly) {
    const target = resolveLocalImport(absPath, specifier);
    edges.push({ specifier, target, typeOnly });
  }

  function visit(node) {
    if (ts.isImportDeclaration(node) && ts.isStringLiteral(node.moduleSpecifier)) {
      const clause = node.importClause;
      let typeOnly = false;
      if (clause) {
        if (clause.isTypeOnly) {
          typeOnly = true;
        } else if (!clause.name && clause.namedBindings && ts.isNamedImports(clause.namedBindings)) {
          const elems = clause.namedBindings.elements;
          if (elems.length > 0 && elems.every((e) => e.isTypeOnly)) {
            typeOnly = true;
          }
        }
      }
      addEdge(node.moduleSpecifier.text, typeOnly);
    } else if (ts.isExportDeclaration(node) && node.moduleSpecifier && ts.isStringLiteral(node.moduleSpecifier)) {
      let typeOnly = Boolean(node.isTypeOnly);
      if (!typeOnly && node.exportClause && ts.isNamedExports(node.exportClause)) {
        const elems = node.exportClause.elements;
        if (elems.length > 0 && elems.every((e) => e.isTypeOnly)) {
          typeOnly = true;
        }
      }
      addEdge(node.moduleSpecifier.text, typeOnly);
    } else if (
      ts.isCallExpression(node) &&
      node.expression.kind === ts.SyntaxKind.ImportKeyword &&
      node.arguments.length === 1 &&
      ts.isStringLiteral(node.arguments[0])
    ) {
      addEdge(node.arguments[0].text, false);
    } else if (ts.isCallExpression(node)) {
      const expr = node.expression;
      const dialogNames = new Set(['confirm', 'alert', 'prompt']);
      if (ts.isIdentifier(expr) && dialogNames.has(expr.text)) {
        nativeDialogCalls.push(`${expr.text}()`);
      } else if (
        ts.isPropertyAccessExpression(expr) &&
        ts.isIdentifier(expr.expression) &&
        (expr.expression.text === 'window' || expr.expression.text === 'globalThis') &&
        dialogNames.has(expr.name.text)
      ) {
        nativeDialogCalls.push(`${expr.expression.text}.${expr.name.text}()`);
      }
    } else if (
      ts.isStringLiteral(node) ||
      ts.isNoSubstitutionTemplateLiteral(node) ||
      ts.isTemplateHead(node) ||
      ts.isTemplateMiddle(node) ||
      ts.isTemplateTail(node)
    ) {
      stringLiterals.push(node.text);
    }
    ts.forEachChild(node, visit);
  }

  visit(sf);
  return { sourceText, edges, stringLiterals, nativeDialogCalls };
}

// 1. Collect all source files and build the import graph.
const tsFiles = [];
const allSrcFiles = [];
for (const ws of WORKSPACES) {
  const srcDir = join(ROOT, ws, 'src');
  walkFiles(srcDir, (f) => /\.(ts|tsx)$/.test(f), tsFiles);
  walkFiles(srcDir, (f) => /\.(ts|tsx|css)$/.test(f), allSrcFiles);
}

const graphAll = new Map();
const graphRuntime = new Map();
const fileTexts = new Map();

for (const absPath of tsFiles) {
  const from = rel(absPath);
  const { sourceText, edges, stringLiterals, nativeDialogCalls } = parseModuleEdges(absPath);
  fileTexts.set(from, sourceText);
  graphAll.set(from, []);
  graphRuntime.set(from, []);

  // Rule 1h: Literal & AST SSOT/UX checks (comments/JSDoc never false-positive)
  if (from.startsWith('apps/')) {
    if (stringLiterals.some((lit) => lit.includes('/api/v1'))) {
      fail('ssot:api-prefix', `${from} must import API_PREFIX / API_PATHS from @clavis/shared instead of hardcoding "/api/v1"`);
    }
    if (
      from !== 'apps/extension/src/lib/vault.ts' &&
      stringLiterals.some((lit) => lit === 'clavis-auto-lock')
    ) {
      fail('ssot:ext-alarm', `${from} must import AUTO_LOCK_ALARM from apps/extension/src/lib/vault.ts`);
    }
    if (nativeDialogCalls.length > 0) {
      fail(
        'ux:no-native-dialog',
        `${from} must not call blocking native dialogs (${[...new Set(nativeDialogCalls)].join(', ')})`,
      );
    }
  }

  for (const edge of edges) {
    if (edge.target) {
      graphAll.get(from).push(edge.target);
      if (!edge.typeOnly) {
        graphRuntime.get(from).push(edge.target);
      }
    }

    // Rule 1a: packages/shared purity
    if (from.startsWith('packages/shared/src/')) {
      if (
        edge.specifier.startsWith('node:') ||
        edge.specifier.startsWith('cloudflare:') ||
        edge.specifier === 'react' ||
        edge.specifier === 'react-dom' ||
        edge.specifier === 'hono' ||
        edge.specifier.startsWith('hono/') ||
        (edge.target && edge.target.startsWith('apps/'))
      ) {
        fail('boundary:shared-pure', `${from} must not import "${edge.specifier}"`);
      }
    }

    // Rule 1b: No cross-app relative imports
    const fromAppMatch = from.match(/^apps\/([^/]+)\//);
    if (fromAppMatch && edge.target) {
      const targetAppMatch = edge.target.match(/^apps\/([^/]+)\//);
      if (targetAppMatch && targetAppMatch[1] !== fromAppMatch[1]) {
        fail('boundary:cross-app', `${from} must not import across apps (${edge.target})`);
      }
    }

    // Rule 1c: Worker DOs must not depend on HTTP routes or middleware
    if (from.startsWith('apps/worker/src/durable/') && edge.target) {
      if (
        edge.target.startsWith('apps/worker/src/routes/') ||
        edge.target === 'apps/worker/src/middleware.ts'
      ) {
        fail('boundary:worker-do', `${from} must not import HTTP layer (${edge.target})`);
      }
    }

    // Rule 1d: Worker routes must not import other routes
    if (
      from.startsWith('apps/worker/src/routes/') &&
      edge.target &&
      edge.target.startsWith('apps/worker/src/routes/') &&
      edge.target !== from
    ) {
      const key = `${from} -> ${edge.target}`;
      if (!ALLOWED_WORKER_ROUTE_IMPORTS.has(key)) {
        fail('boundary:worker-route-coupling', `${key} (extract shared domain logic to src/lib/)`);
      }
    }

    // Rule 1e: Web layering (lib -> components/pages, components -> pages)
    if (from.startsWith('apps/web/src/components/') && edge.target?.startsWith('apps/web/src/pages/')) {
      fail('boundary:web-layer', `${from} must not import page module ${edge.target}`);
    }
    if (from.startsWith('apps/web/src/lib/') && edge.target?.startsWith('apps/web/src/pages/')) {
      fail('boundary:web-layer', `${from} must not import page module ${edge.target}`);
    }
    if (from.startsWith('apps/web/src/lib/') && edge.target?.startsWith('apps/web/src/components/')) {
      const key = `${from} -> ${edge.target}`;
      if (!ALLOWED_WEB_LIB_COMPONENT_IMPORTS.has(key)) {
        fail('boundary:web-layer', `${key} (lib must not depend on components)`);
      }
    }

    // Rule 1f: Extension Popup/Options/Components UI isolation from privileged background modules
    if (
      (from.startsWith('apps/extension/src/popup/') ||
        from.startsWith('apps/extension/src/options/') ||
        from.startsWith('apps/extension/src/components/')) &&
      edge.target &&
      [
        'apps/extension/src/lib/storage.ts',
        'apps/extension/src/lib/vault.ts',
        'apps/extension/src/lib/api.ts',
        'apps/extension/src/background.ts',
      ].includes(edge.target)
    ) {
      fail('boundary:ext-ui-isolation', `${from} must talk to SW via messages-client, not import ${edge.target}`);
    }
  }
}

// Rule 1g: Transitive untrusted-page isolation for extension content script
const PRIVILEGED_EXT_MODULES = new Set([
  'apps/extension/src/lib/storage.ts',
  'apps/extension/src/lib/vault.ts',
  'apps/extension/src/lib/api.ts',
  'apps/extension/src/background.ts',
]);
const contentRoots = [...graphRuntime.keys()].filter(
  (f) =>
    f === 'apps/extension/src/content.ts' ||
    f === 'apps/extension/src/lib/key-capture.ts' ||
    f.startsWith('apps/extension/src/overlay/'),
);
for (const root of contentRoots) {
  const seen = new Set();
  const stack = [[root, [root]]];
  while (stack.length > 0) {
    const [cur, path] = stack.pop();
    if (seen.has(cur)) continue;
    seen.add(cur);
    for (const next of graphRuntime.get(cur) ?? []) {
      if (PRIVILEGED_EXT_MODULES.has(next)) {
        fail('boundary:ext-content-security', `Content script reaches privileged module: ${[...path, next].join(' -> ')}`);
      }
      stack.push([next, [...path, next]]);
    }
  }
}

// Rule 2: Circular dependency detection
function findCycles(adj) {
  const state = new Map(); // 0=unvisited, 1=visiting, 2=done
  const stack = [];
  const cycles = new Set();

  function dfs(u) {
    state.set(u, 1);
    stack.push(u);
    for (const v of adj.get(u) ?? []) {
      const st = state.get(v) ?? 0;
      if (st === 1) {
        const idx = stack.indexOf(v);
        const loop = stack.slice(idx);
        // Canonicalize cycle rotation so each unique cycle is reported once
        const minNode = [...loop].sort()[0];
        const rotIdx = loop.indexOf(minNode);
        const canonical = [...loop.slice(rotIdx), ...loop.slice(0, rotIdx)].join(' -> ');
        cycles.add(canonical);
      } else if (st === 0) {
        dfs(v);
      }
    }
    stack.pop();
    state.set(u, 2);
  }

  for (const node of [...adj.keys()].sort()) {
    if ((state.get(node) ?? 0) === 0) dfs(node);
  }
  return [...cycles];
}

for (const cycle of findCycles(graphRuntime)) {
  fail('cycle:runtime', `Runtime circular import detected: ${cycle}`);
}
for (const cycle of findCycles(graphAll)) {
  if (!ALLOWED_TYPE_CYCLES.has(cycle)) {
    fail('cycle:type', `Circular import detected: ${cycle}`);
  }
}

// Rule 3: Version SSOT
const rootPkg = readJson('package.json');
const expectedVersion = rootPkg.version;
for (const ws of WORKSPACES) {
  const pkg = readJson(`${ws}/package.json`);
  if (pkg.version !== expectedVersion) {
    fail('ssot:version', `${ws}/package.json version (${pkg.version}) !== root (${expectedVersion})`);
  }
}
const extManifest = readJson('apps/extension/public/manifest.json');
if (extManifest.version !== expectedVersion) {
  fail('ssot:version', `apps/extension/public/manifest.json version (${extManifest.version}) !== root (${expectedVersion})`);
}
const sharedTypesText = fileTexts.get('packages/shared/src/types.ts') ?? '';
const clavisVersionMatch = sharedTypesText.match(/export const CLAVIS_VERSION\s*=\s*['"]([^'"]+)['"]/);
if (!clavisVersionMatch || clavisVersionMatch[1] !== expectedVersion) {
  fail('ssot:version', `packages/shared/src/types.ts CLAVIS_VERSION (${clavisVersionMatch?.[1] ?? 'missing'}) !== root (${expectedVersion})`);
}
for (const [file, text] of fileTexts) {
  if (file.startsWith('apps/cli/src/') && /CLI_VERSION\s*=\s*['"][^'"]+['"]/.test(text)) {
    fail('ssot:version', `${file} must re-export CLAVIS_VERSION rather than hardcoding CLI_VERSION`);
  }
}

// Rule 4: Wrangler prod/test parity
const prodWrangler = readJsonc('wrangler.jsonc');
const testWrangler = readJsonc('apps/worker/wrangler.test.jsonc');
if (prodWrangler.compatibility_date !== testWrangler.compatibility_date) {
  fail(
    'ssot:wrangler',
    `compatibility_date drift: wrangler.jsonc (${prodWrangler.compatibility_date}) !== apps/worker/wrangler.test.jsonc (${testWrangler.compatibility_date})`,
  );
}
if (JSON.stringify(prodWrangler.durable_objects?.bindings) !== JSON.stringify(testWrangler.durable_objects?.bindings)) {
  fail('ssot:wrangler', 'durable_objects.bindings drift between wrangler.jsonc and apps/worker/wrangler.test.jsonc');
}
if (JSON.stringify(prodWrangler.migrations) !== JSON.stringify(testWrangler.migrations)) {
  fail('ssot:wrangler', 'migrations drift between wrangler.jsonc and apps/worker/wrangler.test.jsonc');
}
const workerIndexText = fileTexts.get('apps/worker/src/index.ts') ?? '';
for (const binding of prodWrangler.durable_objects?.bindings ?? []) {
  const cls = binding.class_name;
  const exportRe = new RegExp(`export\\s*\\{[^}]*\\b${cls}\\b[^}]*\\}`);
  if (!exportRe.test(workerIndexText)) {
    fail('ssot:wrangler-exports', `wrangler.jsonc DO class_name "${cls}" is not exported from apps/worker/src/index.ts`);
  }
}

// Rule 5: Workspace test & typecheck hygiene
if ((rootPkg.scripts?.test ?? '').includes('--root ../../')) {
  fail('hygiene:test', 'Root package.json test script must not use cross-workspace --root hacks');
}
for (const ws of WORKSPACES) {
  const pkg = readJson(`${ws}/package.json`);
  if (!pkg.scripts?.typecheck) fail('hygiene:typecheck', `${ws}/package.json missing scripts.typecheck`);
  if (!pkg.scripts?.test) fail('hygiene:test', `${ws}/package.json missing scripts.test`);
  if (!existsSync(join(ROOT, ws, 'vitest.config.ts'))) {
    fail('hygiene:test', `${ws} missing vitest.config.ts`);
  }
  const tsconfig = readJson(`${ws}/tsconfig.json`);
  const includesTest = (tsconfig.include ?? []).some((inc) => inc.startsWith('test/'));
  if (!includesTest) {
    fail('hygiene:typecheck', `${ws}/tsconfig.json must include test/** so tests are typechecked`);
  }
  const tests = walkFiles(join(ROOT, ws, 'test'), (f) => /\.test\.tsx?$/.test(f));
  if (tests.length === 0) {
    fail('hygiene:test', `${ws}/test/ must contain at least one *.test.ts(x) file`);
  }
}

// Rule 6: UI/UX & CSS anti-regression guardrails
for (const [file, text] of fileTexts) {
  if (!file.startsWith('apps/')) continue;
  if (/\btransition-all\b/.test(text)) {
    fail('ux:no-transition-all', `${file} must not use transition-all (animate explicit GPU-safe properties only)`);
  }
  if (file.startsWith('apps/extension/src/') && /--kc-/.test(text)) {
    fail('ssot:ext-shadow-tokens', `${file} must use canonical --clv-* tokens from SHADOW_TOKENS_CSS, not legacy --kc-*`);
  }
}
const webStylesPath = join(ROOT, 'apps/web/src/styles.css');
if (existsSync(webStylesPath)) {
  const webStylesText = readFileSync(webStylesPath, 'utf8');
  if (/@media\s*\(\s*prefers-color-scheme\s*:\s*light\s*\)/.test(webStylesText)) {
    fail(
      'ssot:theme-css',
      "apps/web/src/styles.css must use :root[data-theme='light'] SSOT, not duplicate @media (prefers-color-scheme: light) blocks",
    );
  }
}

// Rule 7: File-size LOC ratchet
const seenRatchet = new Set();
for (const absPath of allSrcFiles) {
  const file = rel(absPath);
  const ext = extname(file);
  if (!['.ts', '.tsx', '.css'].includes(ext)) continue;
  const loc = readFileSync(absPath, 'utf8').split('\n').length;
  const cap = LEGACY_LOC_RATCHET[file] ?? DEFAULT_MAX_LOC;
  if (LEGACY_LOC_RATCHET[file] !== undefined) {
    seenRatchet.add(file);
  }
  if (loc > cap) {
    fail('size:ratchet', `${file} is ${loc} LOC (max ${cap}). Decompose into cohesive deep modules.`);
  }
}
for (const file of Object.keys(LEGACY_LOC_RATCHET)) {
  if (!seenRatchet.has(file)) {
    fail('size:stale-ratchet', `Remove stale LEGACY_LOC_RATCHET entry for missing file: ${file}`);
  }
}

// Rule 8: Static Zero-PII guard (`privacy:no-pii`)
const PII_SKIP_DIRS = new Set([
  '.git',
  'node_modules',
  '.wrangler',
  'coverage',
  'playwright-report',
  'test-results',
]);
const PII_SKIP_FILES = new Set(['pnpm-lock.yaml', 'scripts/check-arch.mjs']);
const PII_BINARY_EXTS = new Set([
  '.png',
  '.jpg',
  '.jpeg',
  '.gif',
  '.webp',
  '.ico',
  '.woff',
  '.woff2',
  '.ttf',
  '.eot',
  '.zip',
  '.gz',
  '.tar',
  '.pdf',
  '.mp4',
  '.webm',
]);
const SAFE_EMAIL_DOMAINS = new Set([
  'example.com',
  'example.org',
  'example.net',
  'clavis.wiki',
  'users.noreply.github.com',
]);
const BLOCKED_PERSONAL_EMAIL_DOMAINS = new Set([
  'gmail.com',
  'protonmail.com',
  'proton.me',
  'qq.com',
  '163.com',
  'icloud.com',
  'outlook.com',
  'hotmail.com',
]);
/** Exact synthetic test/UI placeholder emails pinned to their specific files. */
const ALLOWED_SYNTHETIC_EMAILS = new Map([
  ['packages/shared/test/ssot.test.ts', new Set(['alice@gmail.com'])],
  ['apps/worker/test/alias-compat.test.ts', new Set(['ios-autofill@icloud.com'])],
  ['apps/web/src/components/mobile-notifications-card.tsx', new Set(['you@icloud.com'])],
]);

function isSafeEmailDomain(domain) {
  return (
    SAFE_EMAIL_DOMAINS.has(domain) ||
    domain.endsWith('.example.com') ||
    domain.endsWith('.example.org') ||
    domain.endsWith('.example.net') ||
    domain.endsWith('.clavis.wiki') ||
    domain.endsWith('.test') ||
    domain.endsWith('.invalid')
  );
}

function isBlockedPersonalEmailDomain(domain) {
  return (
    BLOCKED_PERSONAL_EMAIL_DOMAINS.has(domain) ||
    /\.edu(?:\.[a-z]{2})?$/i.test(domain)
  );
}

function walkPrivacyFiles(dir, out = []) {
  if (!existsSync(dir)) return out;
  for (const entry of readdirSync(dir)) {
    if (PII_SKIP_DIRS.has(entry) || entry.startsWith('dist')) continue;
    const full = join(dir, entry);
    const st = statSync(full);
    if (st.isDirectory()) {
      walkPrivacyFiles(full, out);
    } else {
      const relPath = rel(full);
      if (PII_SKIP_FILES.has(relPath)) continue;
      if (PII_BINARY_EXTS.has(extname(entry).toLowerCase())) continue;
      out.push(full);
    }
  }
  return out;
}

const EMAIL_RE = /\b([A-Za-z0-9._%+-]+)@([A-Za-z0-9.-]+\.[A-Za-z]{2,})\b/g;
const ACCOUNT_ID_ASSIGN_RE = /\baccount_id\b\s*[:=]\s*["']([0-9a-f]{32})["']/gi;
const privacyFiles = walkPrivacyFiles(ROOT);

for (const absPath of privacyFiles) {
  const relPath = rel(absPath);
  const text = readFileSync(absPath, 'utf8');
  const allowedInFile = ALLOWED_SYNTHETIC_EMAILS.get(relPath);

  for (const match of text.matchAll(EMAIL_RE)) {
    const fullEmail = match[0].toLowerCase();
    const domain = match[2].toLowerCase();
    if (isSafeEmailDomain(domain)) continue;
    if (allowedInFile?.has(fullEmail)) continue;
    if (isBlockedPersonalEmailDomain(domain)) {
      fail(
        'privacy:no-pii',
        `${relPath} contains blocked personal email domain "${fullEmail}" (use example.com or clavis.wiki instead)`,
      );
    }
  }

  for (const match of text.matchAll(ACCOUNT_ID_ASSIGN_RE)) {
    fail(
      'privacy:no-pii',
      `${relPath} contains a hardcoded 32-hex Cloudflare account_id (${match[1].slice(0, 6)}...)`,
    );
  }
}

for (const wranglerRel of ['wrangler.jsonc', 'apps/worker/wrangler.test.jsonc', 'site/wrangler.jsonc']) {
  const wranglerAbs = join(ROOT, wranglerRel);
  if (!existsSync(wranglerAbs)) continue;
  const cfg = readJsonc(wranglerRel);
  if (typeof cfg.account_id === 'string' && cfg.account_id.trim().length > 0) {
    fail(
      'privacy:no-pii',
      `${wranglerRel} must not commit a hardcoded "account_id" (leave unset for portable self-hosted deploys)`,
    );
  }
}

if (errors.length > 0) {
  console.error(`\nArchitecture check failed with ${errors.length} violation(s):\n`);
  for (const err of errors) {
    console.error(`  ✗ ${err}`);
  }
  console.error('');
  process.exit(1);
}

console.log(
  `✓ Architecture check passed (${tsFiles.length} TS/TSX modules across ${WORKSPACES.length} workspaces, ${privacyFiles.length} files scanned for Zero-PII, 0 boundary violations, 0 runtime cycles, 0 PII violations, version ${expectedVersion})`,
);
