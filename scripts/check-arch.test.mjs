import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { checkBoundaries } from './arch/boundaries.mjs';
import { parseModuleAst } from './arch/graph.mjs';
import {
  checkWorkspaceTsconfigAndDeps,
  findOffPaletteClasses,
  findProcessExitInTryFinally,
} from './arch/hygiene.mjs';
import {
  compareCatalogParity,
  extractCatalogEntries,
  extractSupportedLocales,
} from './arch/i18n.mjs';
import {
  checkAuditHashChain,
  checkHostCookiePrefix,
  checkKekHkdfV2,
  checkPqSubpathIsolation,
} from './arch/pqc-security.mjs';
import {
  MAX_WEB_STYLES_LOC,
  checkApiSecurityMiddleware,
  checkNoBooleanTrustBridge,
  checkNoPlaintextVapid,
  checkNoUnsafeDom,
  checkSharedSideEffects,
  checkWebStylesGuard,
  findBooleanTrustBridge,
  findCssAttrHacks,
  findUnsafeDomUsages,
} from './arch/security.mjs';
import {
  checkCloudflareApiOrigin,
  checkDuplicateSharedHelpers,
  checkNpmPublishGuard,
  checkSsot,
  checkThemeKeySsot,
  checkWranglerParity,
} from './arch/ssot.mjs';
import { ACTIVE_ARCH_RULES, runArchChecks } from './check-arch.mjs';
import {
  BUDGETS,
  detectNonEnglishExtensionCatalogs,
  detectTldtsPslMarkers,
  formatBudgetTable,
  runBudgetChecks,
} from './check-budgets.mjs';

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');

function makeCollector() {
  const errors = [];
  return {
    errors,
    fail: (rule, detail) => errors.push(`[${rule}] ${detail}`),
  };
}

function withTempFixture(files, fn) {
  const dir = mkdtempSync(join(tmpdir(), 'clavis-arch-test-'));
  try {
    for (const [rel, content] of Object.entries(files)) {
      const full = join(dir, rel);
      mkdirSync(join(full, '..'), { recursive: true });
      writeFileSync(full, content, 'utf8');
    }
    return fn(dir);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

test('runArchChecks passes with zero violations on the live repository', () => {
  const result = runArchChecks();
  assert.deepEqual(result.errors, []);
  assert.equal(result.ruleCount, ACTIVE_ARCH_RULES.length);
  assert.ok(result.tsModuleCount > 200);
  assert.ok(result.scriptCount >= 10);

  // Verify ACTIVE_ARCH_RULES stays in exact 1:1 sync with all fail('<rule>', ...) calls
  const archDir = join(REPO_ROOT, 'scripts/arch');
  const discovered = new Set();
  for (const file of readdirSync(archDir)) {
    if (!file.endsWith('.mjs')) continue;
    const text = readFileSync(join(archDir, file), 'utf8');
    for (const m of text.matchAll(/fail\(\s*['"]([a-z0-9:-]+)['"]/g)) {
      discovered.add(m[1]);
    }
  }
  assert.deepEqual([...ACTIVE_ARCH_RULES], [...discovered].sort());
});

test('hygiene:no-exit-in-try-finally detects process.exit inside try/catch with finally and allows non-finally try', () => {
  const badTry = `
    try {
      if (bad) process.exit(1);
    } finally {
      cleanup();
    }
  `;
  assert.deepEqual(findProcessExitInTryFinally(badTry), [3]);

  const badCatch = `
    import { exit as terminate } from 'node:process';
    try {
      work();
    } catch {
      terminate(1);
    } finally {
      cleanup();
    }
  `;
  assert.deepEqual(findProcessExitInTryFinally(badCatch), [6]);

  const okNoFinally = `
    try {
      parseArgs();
    } catch {
      process.exit(1);
    }
  `;
  assert.deepEqual(findProcessExitInTryFinally(okNoFinally), []);
});

test('ssot:theme-key detects storage key drift between theme.tsx and theme-init.js', () => {
  withTempFixture(
    {
      'apps/web/public/theme-init.js': `(() => { window.localStorage.getItem('clavis:wrong'); })();`,
    },
    (root) => {
      const { errors, fail } = makeCollector();
      const fileTexts = new Map([
        ['apps/web/src/lib/theme.tsx', `export const THEME_STORAGE_KEY = 'clavis:theme';`],
      ]);
      checkThemeKeySsot(root, fileTexts, fail);
      assert.equal(errors.length, 1);
      assert.match(errors[0], /\[ssot:theme-key\]/);
    },
  );
});

test('ssot:no-duplicate-shared-helpers flags re-declarations while allowing re-exports and local string vars', () => {
  withTempFixture(
    {
      'apps/worker/src/bad.ts': `
        export function escapeHtml(s: string) { return s; }
        const formatBytes = (n: number) => String(n);
      `,
      'apps/web/src/ok.ts': `
        export { escapeHtml } from '@clavis/shared';
        export function render() {
          const errorMessage = 'Something went wrong';
          return errorMessage;
        }
      `,
    },
    (root) => {
      const modules = new Map([
        ['apps/worker/src/bad.ts', parseModuleAst(join(root, 'apps/worker/src/bad.ts'), root)],
        ['apps/web/src/ok.ts', parseModuleAst(join(root, 'apps/web/src/ok.ts'), root)],
      ]);
      const { errors, fail } = makeCollector();
      checkDuplicateSharedHelpers(modules, fail);
      assert.equal(errors.length, 1);
      assert.match(errors[0], /\[ssot:no-duplicate-shared-helpers\].*escapeHtml.*formatBytes/);
    },
  );
});

test('boundary:worker-do-fetch forbids clavis.internal and direct DO stub .fetch() outside lib/do.ts', () => {
  withTempFixture(
    {
      'apps/worker/src/routes/bad.ts': `
        export async function handler(env: any) {
          const account = getAccountStub(env);
          await account.fetch('https://clavis.internal/foo');
          return getVaultStub(env).fetch('https://example.com');
        }
      `,
      'apps/worker/src/lib/do.ts': `
        const ORIGIN = 'https://clavis.internal';
        export function doRawFetch(stub: any, p: string) { return stub.fetch(ORIGIN + p); }
      `,
    },
    (root) => {
      const modules = new Map([
        ['apps/worker/src/routes/bad.ts', parseModuleAst(join(root, 'apps/worker/src/routes/bad.ts'), root)],
        ['apps/worker/src/lib/do.ts', parseModuleAst(join(root, 'apps/worker/src/lib/do.ts'), root)],
      ]);
      const { errors, fail } = makeCollector();
      checkBoundaries({ modules, graphAll: new Map(), graphRuntime: new Map() }, fail);
      assert.equal(errors.length, 2);
      assert.match(errors[0], /\[boundary:worker-do-fetch\].*clavis\.internal/);
      assert.match(errors[1], /\[boundary:worker-do-fetch\].*account\.fetch\(\.\.\.\).*getVaultStub\(\.\.\.\)\.fetch\(\.\.\.\)/);
    },
  );
});

test('ssot:i18n-parity detects missing keys, extra keys, and placeholder mismatches', () => {
  const locales = extractSupportedLocales(`export const SUPPORTED_LOCALES = ['en', 'ja'] as const;`);
  assert.deepEqual(locales, ['en', 'ja']);

  const base = extractCatalogEntries(`
    export const EN = {
      'greeting': 'Hello {{name}}',
      'count': '{{n}} items',
    } as const;
  `).entries;
  const bad = extractCatalogEntries(`
    export const JA = {
      'greeting': 'こんにちは {{user}}',
      'extra.key': 'extra',
    };
  `).entries;

  const { errors, fail } = makeCollector();
  compareCatalogParity('web/common', 'en', base, 'ja', bad, fail);
  assert.equal(errors.length, 3);
  assert.ok(errors.some((e) => e.includes('missing 1 key')));
  assert.ok(errors.some((e) => e.includes('extra 1 key') || e.includes('has 1 extra key')));
  assert.ok(errors.some((e) => e.includes('placeholder mismatch for "greeting"')));
});

test('ssot:wrangler-bindings catches r2/send_email/site drift and untyped Env bindings', () => {
  withTempFixture(
    {
      'wrangler.jsonc': JSON.stringify({
        compatibility_date: '2026-08-04',
        durable_objects: { bindings: [{ name: 'ACCOUNT', class_name: 'AccountDO' }] },
        migrations: [{ tag: 'v1', new_sqlite_classes: ['AccountDO'] }],
        r2_buckets: [{ binding: 'MAIL_BUCKET', bucket_name: 'clavis-mail' }],
        send_email: [{ name: 'SEND_EMAIL' }],
      }),
      'apps/worker/wrangler.test.jsonc': JSON.stringify({
        compatibility_date: '2026-08-04',
        durable_objects: { bindings: [{ name: 'ACCOUNT', class_name: 'AccountDO' }] },
        migrations: [{ tag: 'v1', new_sqlite_classes: ['AccountDO'] }],
        r2_buckets: [{ binding: 'OTHER_BUCKET', bucket_name: 'test' }],
        send_email: [],
      }),
      'site/wrangler.jsonc': JSON.stringify({
        compatibility_date: '2025-01-01',
      }),
    },
    (root) => {
      const fileTexts = new Map([
        ['apps/worker/src/index.ts', 'export { AccountDO };'],
        ['apps/worker/src/env.ts', 'export interface Env { ACCOUNT: DurableObjectNamespace; }'],
      ]);
      const { errors, fail } = makeCollector();
      checkWranglerParity(root, fileTexts, fail);
      assert.ok(errors.some((e) => e.includes('r2_buckets binding drift')));
      assert.ok(errors.some((e) => e.includes('send_email binding drift')));
      assert.ok(errors.some((e) => e.includes('site/wrangler.jsonc')));
      assert.ok(errors.some((e) => e.includes('"MAIL_BUCKET" is not typed on Env')));
      assert.ok(errors.some((e) => e.includes('"SEND_EMAIL" is not typed on Env')));
    },
  );
});

test('ssot:npm-publish-guard, ssot:cloudflare-api-origin, ux:palette-only, and hygiene:tsconfig-and-deps catch violations', () => {
  const cfOrigin = 'https://' + 'api.cloudflare.com/client/v4';
  withTempFixture(
    {
      'packages/pub/package.json': JSON.stringify({
        name: 'pub-pkg',
        dependencies: { '@clavis/shared': 'workspace:*', 'unused-lib': '^1.0.0' },
      }),
      'packages/pub/src/index.ts': `export const url = '${cfOrigin}/zones';`,
      'packages/shared/tsconfig.json': JSON.stringify({
        compilerOptions: { types: ['node'] },
      }),
    },
    (root) => {
      const { errors, fail } = makeCollector();
      checkNpmPublishGuard(root, ['packages/pub'], fail);
      assert.ok(errors.some((e) => e.includes('[ssot:npm-publish-guard]')));

      const mod = parseModuleAst(join(root, 'packages/pub/src/index.ts'), root);
      const modules = new Map([['packages/pub/src/index.ts', mod]]);
      checkCloudflareApiOrigin(modules, new Map(), fail);
      assert.ok(errors.some((e) => e.includes('[ssot:cloudflare-api-origin]')));

      checkWorkspaceTsconfigAndDeps({ root, workspaces: ['packages/pub'], modules }, fail);
      assert.ok(errors.some((e) => e.includes('without "node"')));
      assert.ok(errors.some((e) => e.includes('unused runtime dependency "unused-lib"')));
    },
  );

  assert.deepEqual(
    findOffPaletteClasses(['prose-invert text-rose-400 bg-emerald-500/20 text-sage-400']),
    ['emerald-500', 'rose-400'],
  );
});

test('ssot:api-prefix full scope flags hardcoded /api/v1 in packages/varlock-plugin and apps/cli', () => {
  withTempFixture(
    {
      'package.json': JSON.stringify({ version: '1.0.0' }),
      'packages/varlock-plugin/package.json': JSON.stringify({ version: '1.0.0' }),
      'packages/varlock-plugin/src/client.ts': `export const PATH = '/api/v1/gateway/lease';`,
      'apps/cli/package.json': JSON.stringify({ version: '1.0.0' }),
      'apps/cli/src/client.ts': `export const HEALTH = '/api/v1/health';`,
      'apps/extension/public/manifest.json': JSON.stringify({ version: '1.0.0' }),
      'apps/web/public/theme-init.js': `localStorage.getItem('clavis:theme');`,
      'wrangler.jsonc': JSON.stringify({ compatibility_date: '2026-08-04', durable_objects: { bindings: [] }, migrations: [] }),
      'apps/worker/wrangler.test.jsonc': JSON.stringify({ compatibility_date: '2026-08-04', durable_objects: { bindings: [] }, migrations: [] }),
    },
    (root) => {
      const modules = new Map([
        ['packages/varlock-plugin/src/client.ts', parseModuleAst(join(root, 'packages/varlock-plugin/src/client.ts'), root)],
        ['apps/cli/src/client.ts', parseModuleAst(join(root, 'apps/cli/src/client.ts'), root)],
      ]);
      const fileTexts = new Map([
        ['packages/shared/src/types.ts', `export const CLAVIS_VERSION = '1.0.0';`],
        ['apps/web/src/lib/theme.tsx', `export const THEME_STORAGE_KEY = 'clavis:theme';`],
        ['apps/worker/src/index.ts', ''],
        ['apps/worker/src/env.ts', 'export interface Env {}'],
      ]);
      const { errors, fail } = makeCollector();
      checkSsot(
        {
          root,
          workspaces: ['packages/varlock-plugin', 'apps/cli'],
          modules,
          scriptModules: new Map(),
          fileTexts,
        },
        fail,
      );
      assert.ok(errors.some((e) => e.includes('[ssot:api-prefix]') && e.includes('packages/varlock-plugin/src/client.ts')));
      assert.ok(errors.some((e) => e.includes('[ssot:api-prefix]') && e.includes('apps/cli/src/client.ts')));
    },
  );
});

test('boundary:ext-ui-isolation and boundary:ext-content-security block background-realtime.ts imports', () => {
  withTempFixture(
    {
      'apps/extension/src/background-realtime.ts': `export function connectRealtime() {}`,
      'apps/extension/src/background.ts': `import { connectRealtime } from './background-realtime'; export const init = connectRealtime;`,
      'apps/extension/src/popup/App.tsx': `import { connectRealtime } from '../background-realtime'; export const x = connectRealtime;`,
      'apps/extension/src/options/App.tsx': `import { connectRealtime } from '../background-realtime'; export const y = connectRealtime;`,
      'apps/extension/src/components/Banner.tsx': `import { connectRealtime } from '../background-realtime'; export const z = connectRealtime;`,
      'apps/extension/src/content.ts': `import { connectRealtime } from './background-realtime'; export const c = connectRealtime;`,
    },
    (root) => {
      const files = [
        'apps/extension/src/background-realtime.ts',
        'apps/extension/src/background.ts',
        'apps/extension/src/popup/App.tsx',
        'apps/extension/src/options/App.tsx',
        'apps/extension/src/components/Banner.tsx',
        'apps/extension/src/content.ts',
      ];
      const modules = new Map();
      const graphAll = new Map();
      const graphRuntime = new Map();
      for (const rel of files) {
        const mod = parseModuleAst(join(root, rel), root);
        modules.set(rel, mod);
        graphAll.set(rel, mod.edges.filter((e) => e.target).map((e) => e.target));
        graphRuntime.set(
          rel,
          mod.edges.filter((e) => e.target && !e.typeOnly).map((e) => e.target),
        );
      }
      const { errors, fail } = makeCollector();
      checkBoundaries({ modules, graphAll, graphRuntime }, fail);
      assert.equal(errors.length, 4);
      assert.ok(
        errors.some((e) => e.includes('[boundary:ext-ui-isolation]') && e.includes('popup/App.tsx')),
      );
      assert.ok(
        errors.some((e) => e.includes('[boundary:ext-ui-isolation]') && e.includes('options/App.tsx')),
      );
      assert.ok(
        errors.some(
          (e) => e.includes('[boundary:ext-ui-isolation]') && e.includes('components/Banner.tsx'),
        ),
      );
      assert.ok(
        errors.some(
          (e) =>
            e.includes('[boundary:ext-content-security]') &&
            e.includes('apps/extension/src/background-realtime.ts'),
        ),
      );
    },
  );
});

test('sec:no-unsafe-dom detects unsafe DOM/code-execution patterns and ignores comments, strings, types, and custom methods', () => {
  const unsafeCode = `
    export function Bad({ html }: { html: string }) {
      const a = eval('1+1');
      const b = (0, eval)('2+2');
      const c = window.eval('3+3');
      const fn = new Function('return 42');
      const fn2 = Function('return 7');
      document.write('<p>hi</p>');
      window.document.writeln('bye');
      const obj = { dangerouslySetInnerHTML: { __html: html } };
      return <div dangerouslySetInnerHTML={{ __html: html }}>{a}{b}{c}{fn()}{fn2()}{String(obj)}</div>;
    }
  `;
  const hits = findUnsafeDomUsages(unsafeCode, 'bad.tsx');
  const kinds = hits.map((h) => h.kind);
  assert.ok(kinds.includes('eval(...)'));
  assert.ok(kinds.includes('indirect eval(...)'));
  assert.ok(kinds.includes('window.eval(...)'));
  assert.ok(kinds.includes('new Function(...)'));
  assert.ok(kinds.includes('Function(...)'));
  assert.ok(kinds.includes('document.write(...)'));
  assert.ok(kinds.includes('window.document.writeln(...)'));
  assert.equal(kinds.filter((k) => k === 'dangerouslySetInnerHTML').length, 2);

  const safeCode = `
    // Never use dangerouslySetInnerHTML, eval('x'), new Function('x'), or document.write('x')
    export type Callback = Function;
    export function Safe(evaluator: { eval: (s: string) => number }, stream: { write: (s: string) => void }) {
      const note = "document.write() and dangerouslySetInnerHTML are forbidden";
      stream.write(note);
      return <div>{evaluator.eval('1+1')}</div>;
    }
  `;
  assert.deepEqual(findUnsafeDomUsages(safeCode, 'safe.tsx'), []);

  withTempFixture(
    {
      'apps/web/src/bad.tsx': `export const x = () => <div dangerouslySetInnerHTML={{ __html: 'a' }} />;`,
      'packages/shared/src/bad.ts': `export const run = (s: string) => new Function(s);`,
      'apps/web/src/ok.tsx': safeCode,
    },
    (root) => {
      const modules = new Map([
        ['apps/web/src/bad.tsx', parseModuleAst(join(root, 'apps/web/src/bad.tsx'), root)],
        ['packages/shared/src/bad.ts', parseModuleAst(join(root, 'packages/shared/src/bad.ts'), root)],
        ['apps/web/src/ok.tsx', parseModuleAst(join(root, 'apps/web/src/ok.tsx'), root)],
      ]);
      const { errors, fail } = makeCollector();
      checkNoUnsafeDom(modules, fail);
      assert.equal(errors.length, 2);
      assert.ok(errors.some((e) => e.includes('[sec:no-unsafe-dom]') && e.includes('apps/web/src/bad.tsx')));
      assert.ok(errors.some((e) => e.includes('[sec:no-unsafe-dom]') && e.includes('packages/shared/src/bad.ts')));
    },
  );
});

test('sec:no-boolean-trust-bridge forbids ownerPassphraseVerified in apps/worker/src/**', () => {
  const badProp = `export interface Req { ownerPassphraseVerified: boolean; }\nconst body = { ownerPassphraseVerified: true };`;
  assert.deepEqual(findBooleanTrustBridge(badProp), [1, 2]);

  const badString = `export const key = 'ownerPassphraseVerified';`;
  assert.deepEqual(findBooleanTrustBridge(badString), [1]);

  const okCommentOnly = `// Replaced raw ownerPassphraseVerified boolean with signed HMAC proof\nexport const ok = true;`;
  assert.deepEqual(findBooleanTrustBridge(okCommentOnly), []);

  withTempFixture(
    {
      'apps/worker/src/routes/vault.ts': `export const payload = { ownerPassphraseVerified: true };`,
      'apps/worker/src/lib/ok.ts': `export const proof = 'signed-proof';`,
      'apps/web/src/unrelated.ts': `export const ownerPassphraseVerified = false;`,
    },
    (root) => {
      const modules = new Map([
        ['apps/worker/src/routes/vault.ts', parseModuleAst(join(root, 'apps/worker/src/routes/vault.ts'), root)],
        ['apps/worker/src/lib/ok.ts', parseModuleAst(join(root, 'apps/worker/src/lib/ok.ts'), root)],
        ['apps/web/src/unrelated.ts', parseModuleAst(join(root, 'apps/web/src/unrelated.ts'), root)],
      ]);
      const { errors, fail } = makeCollector();
      checkNoBooleanTrustBridge(modules, fail);
      assert.equal(errors.length, 1);
      assert.match(errors[0], /\[sec:no-boolean-trust-bridge\].*apps\/worker\/src\/routes\/vault\.ts/);
    },
  );
});

test('sec:no-plaintext-vapid requires EnvelopeWrapManager import, instantiation, and wrapCombined()', () => {
  const validVapid = `
    import { EnvelopeWrapManager } from '../../lib/kek-wrap';
    export async function save(store: any, key: Uint8Array) {
      const wrap = new EnvelopeWrapManager({ sql: store.db });
      return wrap.wrapCombined(key, new Uint8Array(), store.env);
    }
  `;
  withTempFixture({ 'apps/worker/src/durable/account/vapid-keys.ts': validVapid }, (root) => {
    const { errors, fail } = makeCollector();
    checkNoPlaintextVapid({ root, modules: new Map() }, fail);
    assert.deepEqual(errors, []);
  });

  const missingImport = `export function savePlain(store: any, priv: string) { store.set('vapid', priv); }`;
  withTempFixture({ 'apps/worker/src/durable/account/vapid-keys.ts': missingImport }, (root) => {
    const { errors, fail } = makeCollector();
    checkNoPlaintextVapid({ root, modules: new Map() }, fail);
    assert.equal(errors.length, 1);
    assert.match(errors[0], /\[sec:no-plaintext-vapid\].*import EnvelopeWrapManager/);
  });

  const typeOnlyImport = `
    import type { EnvelopeWrapManager } from '../../lib/kek-wrap';
    export type W = EnvelopeWrapManager;
  `;
  withTempFixture({ 'apps/worker/src/durable/account/vapid-keys.ts': typeOnlyImport }, (root) => {
    const { errors, fail } = makeCollector();
    checkNoPlaintextVapid({ root, modules: new Map() }, fail);
    assert.equal(errors.length, 1);
    assert.match(errors[0], /\[sec:no-plaintext-vapid\]/);
  });

  const unusedImport = `
    import { EnvelopeWrapManager } from '../../lib/kek-wrap';
    export const unused = EnvelopeWrapManager;
  `;
  withTempFixture({ 'apps/worker/src/durable/account/vapid-keys.ts': unusedImport }, (root) => {
    const { errors, fail } = makeCollector();
    checkNoPlaintextVapid({ root, modules: new Map() }, fail);
    assert.equal(errors.length, 1);
    assert.match(errors[0], /\[sec:no-plaintext-vapid\].*instantiate EnvelopeWrapManager/);
  });
});

test('sec:api-no-store enforces Cache-Control no-store, Cross-Origin-Resource-Policy, and Sec-Fetch-Site checks', () => {
  const validMiddleware = `
    export async function securityHeaders(c: any, next: any) {
      await next();
      c.header('Cross-Origin-Resource-Policy', isPublic ? 'cross-origin' : 'same-origin');
      c.header('Cache-Control', 'no-store, private');
    }
    export async function csrfMiddleware(c: any, next: any) {
      const sfs = c.req.header('sec-fetch-site')?.toLowerCase();
      if (sfs === 'cross-site') return c.text('forbidden', 403);
      await next();
    }
  `;
  withTempFixture({ 'apps/worker/src/middleware.ts': validMiddleware }, (root) => {
    const { errors, fail } = makeCollector();
    checkApiSecurityMiddleware({ root, modules: new Map() }, fail);
    assert.deepEqual(errors, []);
  });

  const commentedOut = `
    export async function middleware(c: any, next: any) {
      // c.header('Cache-Control', 'no-store');
      // c.header('Cross-Origin-Resource-Policy', 'same-origin');
      // if (c.req.header('sec-fetch-site') === 'cross-site') return;
      await next();
    }
  `;
  withTempFixture({ 'apps/worker/src/middleware.ts': commentedOut }, (root) => {
    const { errors, fail } = makeCollector();
    checkApiSecurityMiddleware({ root, modules: new Map() }, fail);
    assert.equal(errors.length, 3);
    assert.ok(errors.some((e) => e.includes('Cache-Control: no-store')));
    assert.ok(errors.some((e) => e.includes('Cross-Origin-Resource-Policy')));
    assert.ok(errors.some((e) => e.includes('Sec-Fetch-Site')));
  });
});

test('ssot:no-css-attr-hacks blocks [class~= / [class*= hacks and >450 LOC while ignoring comments', () => {
  assert.deepEqual(
    findCssAttrHacks(`/* Never use [class~="bg-white"] or [class*="text-slate"] */\n:root { color: red; }\n`),
    [],
  );
  const badHacks = findCssAttrHacks(`
    :root[data-theme='light'] [class~="bg-slate-900"] { background: white; }
    :root[data-theme='light'] [class*="text-white"] { color: black; }
  `);
  assert.equal(badHacks.length, 2);

  withTempFixture(
    {
      'apps/web/src/styles.css': `:root[data-theme='light'] [class*="bg-white"] { color: #000; }\n` + '\n'.repeat(MAX_WEB_STYLES_LOC + 5),
    },
    (root) => {
      const { errors, fail } = makeCollector();
      checkWebStylesGuard({ root }, fail);
      assert.equal(errors.length, 2);
      assert.ok(errors.some((e) => e.includes('[ssot:no-css-attr-hacks]') && e.includes('[class*=')));
      assert.ok(errors.some((e) => e.includes('[ssot:no-css-attr-hacks]') && e.includes(`max ${MAX_WEB_STYLES_LOC}`)));
    },
  );
});

test('ssot:shared-side-effects requires sideEffects:false, ./host export, and zero tldts in host.ts', () => {
  withTempFixture(
    {
      'packages/shared/package.json': JSON.stringify({
        name: '@clavis/shared',
        sideEffects: false,
        exports: { '.': './src/index.ts', './host': './src/host.ts' },
      }),
      'packages/shared/src/host.ts': `export const ok = true;`,
    },
    (root) => {
      const modules = new Map([
        ['packages/shared/src/host.ts', parseModuleAst(join(root, 'packages/shared/src/host.ts'), root)],
      ]);
      const { errors, fail } = makeCollector();
      checkSharedSideEffects({ root, modules }, fail);
      assert.deepEqual(errors, []);
    },
  );

  withTempFixture(
    {
      'packages/shared/package.json': JSON.stringify({
        name: '@clavis/shared',
        sideEffects: true,
        exports: { '.': './src/index.ts' },
      }),
    },
    (root) => {
      const { errors, fail } = makeCollector();
      checkSharedSideEffects({ root, modules: new Map() }, fail);
      assert.equal(errors.length, 2);
      assert.ok(errors.some((e) => e.includes('"sideEffects": false')));
      assert.ok(errors.some((e) => e.includes('export "./host"')));
    },
  );

  withTempFixture(
    {
      'packages/shared/package.json': JSON.stringify({
        name: '@clavis/shared',
        sideEffects: false,
        exports: { '.': './src/index.ts', './host': './src/host.ts' },
      }),
      'packages/shared/src/host.ts': `import { parse } from 'tldts'; export const p = parse;`,
    },
    (root) => {
      const modules = new Map([
        ['packages/shared/src/host.ts', parseModuleAst(join(root, 'packages/shared/src/host.ts'), root)],
      ]);
      const { errors, fail } = makeCollector();
      checkSharedSideEffects({ root, modules }, fail);
      assert.equal(errors.length, 1);
      assert.match(errors[0], /\[ssot:shared-side-effects\].*zero-tldts/);
    },
  );
});

function makeValidDistFixture(overrides = {}) {
  return {
    'packages/varlock-plugin/dist/index.js': 'export const ok = 1;\n',
    'packages/varlock-plugin/dist/plugin.cjs': 'module.exports = { ok: 1 };\n',
    'apps/cli/dist/bin.js': 'import "./index.js";\n',
    'apps/cli/dist/index.js': 'export const cli = true;\n',
    'apps/extension/dist/content.js': '(() => { console.log("Continue with Clavis"); })();\n',
    'apps/extension/dist/assets/popup-abc.js': 'export const popup = true;\n',
    'apps/extension/dist/assets/options-def.js': 'export const options = true;\n',
    'apps/web/dist/index.html': [
      '<!doctype html><html><head>',
      '<script type="module" crossorigin src="/assets/index-aaa.js"></script>',
      '<link rel="modulepreload" crossorigin href="/assets/react-vendor-bbb.js">',
      '<link rel="modulepreload" crossorigin href="/assets/locale-en-ccc.js">',
      '<link rel="stylesheet" crossorigin href="/assets/index-ddd.css">',
      '</head><body></body></html>',
    ].join('\n'),
    'apps/web/dist/assets/index-aaa.js': [
      'import "./react-vendor-bbb.js";',
      'import "./locale-en-ccc.js";',
      // Dynamic lazy loader map & dynamic import must NOT trigger static preload failure
      'const __vite__mapDeps = ["assets/tldts-vendor-zzz.js", "assets/crypto-vendor-yyy.js", "assets/locale-zh-CN-xxx.js"];',
      'export const loadLazy = () => import("./tldts-vendor-zzz.js");',
    ].join('\n'),
    'apps/web/dist/assets/react-vendor-bbb.js': 'export const React = {};\n',
    'apps/web/dist/assets/locale-en-ccc.js': 'export const EN = { ok: "OK" };\n',
    'apps/web/dist/assets/index-ddd.css': ':root { --color-fg-primary: #fff; }\n',
    ...overrides,
  };
}

test('check-budgets passes on valid dist fixture and renders clean summary table', () => {
  withTempFixture(makeValidDistFixture(), (root) => {
    const result = runBudgetChecks(root);
    assert.deepEqual(result.failures, []);
    assert.equal(result.rows.length, 8);
    assert.ok(result.rows.every((r) => r.ok));
    const table = formatBudgetTable(result);
    assert.match(table, /Artifact \/ Check/);
    assert.match(table, /PASS/);
    assert.doesNotMatch(table, /FAIL/);
  });

  // Confirm root package.json & CI workflow wire check:budgets right after build
  const rootPkg = JSON.parse(readFileSync(join(REPO_ROOT, 'package.json'), 'utf8'));
  assert.equal(rootPkg.scripts['check:budgets'], 'node scripts/check-budgets.mjs');
  const ciYaml = readFileSync(join(REPO_ROOT, '.github/workflows/ci.yml'), 'utf8');
  assert.match(ciYaml, /- run:\s*pnpm build\s*\n\s*- run:\s*pnpm check:budgets/);
});

test('check-budgets catches size breaches, tldts PSL leaks, non-English content catalogs, and forbidden static web preloads', () => {
  assert.ok(detectTldtsPslMarkers('const x = "s3-website";').includes('s3-website'));
  assert.deepEqual(detectNonEnglishExtensionCatalogs('const s = "\\u4f60\\u7684\\u7f51\\u7edc\\u94a5\\u5319\\u4e32";'), ['zh-CN']);

  // 1. Size breaches + PSL leaks + non-English locale catalog leak
  withTempFixture(
    makeValidDistFixture({
      'packages/varlock-plugin/dist/index.js': 'a'.repeat(BUDGETS.varlockIndexMaxBytes + 1) + 'blogspot',
      'packages/varlock-plugin/dist/plugin.cjs': 'b'.repeat(BUDGETS.varlockPluginMaxBytes + 1) + 'isIcann',
      'apps/cli/dist/index.js': 'c'.repeat(BUDGETS.cliTotalJsMaxBytes + 1) + 'dyndns-wiki',
      'apps/extension/dist/content.js': 'd'.repeat(BUDGETS.extContentMaxBytes + 1) + 's3-website ウェブのための鍵束 Continuar con Clavis',
      'apps/extension/dist/assets/popup-abc.js': 'const leak = "publicSuffix";',
      'apps/web/dist/assets/index-ddd.css': 'x'.repeat(BUDGETS.webCssRawMaxBytes + 1),
    }),
    (root) => {
      const result = runBudgetChecks(root);
      assert.ok(result.failures.some((f) => f.includes('varlock-plugin/dist/index.js') && f.includes('exceeds')));
      assert.ok(result.failures.some((f) => f.includes('varlock-plugin/dist/index.js') && f.includes('PSL')));
      assert.ok(result.failures.some((f) => f.includes('varlock-plugin/dist/plugin.cjs') && f.includes('exceeds')));
      assert.ok(result.failures.some((f) => f.includes('apps/cli/dist/*.js') && f.includes('exceeds')));
      assert.ok(result.failures.some((f) => f.includes('apps/cli/dist/*.js') && f.includes('PSL')));
      assert.ok(result.failures.some((f) => f.includes('content.js') && f.includes('exceeds')));
      assert.ok(result.failures.some((f) => f.includes('content.js') && f.includes('non-English') && f.includes('ja') && f.includes('es')));
      assert.ok(result.failures.some((f) => f.includes('apps/extension/dist/assets/*.js') && f.includes('PSL')));
      assert.ok(result.failures.some((f) => f.includes('apps/web/dist/assets/*.css') && f.includes('CSS raw')));
    },
  );

  // 2. Forbidden static preloads in index.html & static imports in entry JS + eager JS size breach
  withTempFixture(
    makeValidDistFixture({
      'apps/web/dist/index.html': [
        '<!doctype html><html><head>',
        '<script type="module" src="/assets/index-aaa.js"></script>',
        '<link rel="modulepreload" href="/assets/tldts-vendor-zzz.js">',
        '<link rel="modulepreload" href="/assets/locale-zh-CN-xxx.js">',
        '</head><body></body></html>',
      ].join('\n'),
      'apps/web/dist/assets/index-aaa.js': [
        'import "./crypto-vendor-yyy.js";',
        'import "./locale-ko-kkk.js";',
        `export const big = "${'z'.repeat(BUDGETS.webEagerJsRawMaxBytes + 10)}";`,
      ].join('\n'),
      'apps/web/dist/assets/tldts-vendor-zzz.js': 'export const t = 1;\n',
      'apps/web/dist/assets/crypto-vendor-yyy.js': 'export const c = 1;\n',
      'apps/web/dist/assets/locale-zh-CN-xxx.js': 'export const z = 1;\n',
      'apps/web/dist/assets/locale-ko-kkk.js': 'export const k = 1;\n',
    }),
    (root) => {
      const result = runBudgetChecks(root);
      assert.ok(result.failures.some((f) => f.includes('Eager JS raw')));
      const preloadFail = result.failures.find((f) => f.includes('apps/web eager static preloads'));
      assert.ok(preloadFail, 'Expected forbidden static preload failure');
      assert.match(preloadFail, /tldts-vendor-zzz\.js/);
      assert.match(preloadFail, /locale-zh-CN-xxx\.js/);
      assert.match(preloadFail, /crypto-vendor-yyy\.js/);
      assert.match(preloadFail, /locale-ko-kkk\.js/);
    },
  );

  // 3. Gzip-only breaches (raw under limit, incompressible payload exceeds gzip budget)
  const incompressibleCss = `/* ${randomBytes(24 * 1024).toString('base64')} */\n`;
  const incompressibleJs = `export const blob = "${randomBytes(140 * 1024).toString('base64')}";\n`;
  assert.ok(Buffer.byteLength(incompressibleCss) < BUDGETS.webCssRawMaxBytes);
  assert.ok(Buffer.byteLength(incompressibleJs) < BUDGETS.webEagerJsRawMaxBytes);
  withTempFixture(
    makeValidDistFixture({
      'apps/web/dist/assets/index-ddd.css': incompressibleCss,
      'apps/web/dist/assets/react-vendor-bbb.js': incompressibleJs,
    }),
    (root) => {
      const result = runBudgetChecks(root);
      assert.ok(result.failures.some((f) => f.includes('CSS gzip')));
      assert.ok(result.failures.some((f) => f.includes('Eager JS gzip')));
      assert.ok(!result.failures.some((f) => f.includes('CSS raw')));
      assert.ok(!result.failures.some((f) => f.includes('Eager JS raw')));
    },
  );
});

test('sec:pq-subpath-isolation enforces ./pq + ./audit-chain exports, blocks @noble/post-quantum outside pq.ts, and blocks barrel re-exports', () => {
  // Positive: valid subpath exports, @noble/post-quantum only inside pq.ts, clean barrel
  withTempFixture(
    {
      'packages/shared/package.json': JSON.stringify({
        name: '@clavis/shared',
        exports: { '.': './src/index.ts', './pq': './src/pq.ts', './audit-chain': './src/audit-chain.ts' },
      }),
      'packages/shared/src/index.ts': `export * from './types';\nexport * from './audit-chain';\n`,
      'packages/shared/src/pq.ts': `import { ml_kem768 } from '@noble/post-quantum/ml-kem.js';\nexport const kem = ml_kem768;\n`,
      'apps/web/src/ok.ts': `export const load = () => import('@clavis/shared/pq');\n`,
    },
    (root) => {
      const modules = new Map([
        ['packages/shared/src/index.ts', parseModuleAst(join(root, 'packages/shared/src/index.ts'), root)],
        ['packages/shared/src/pq.ts', parseModuleAst(join(root, 'packages/shared/src/pq.ts'), root)],
        ['apps/web/src/ok.ts', parseModuleAst(join(root, 'apps/web/src/ok.ts'), root)],
      ]);
      const { errors, fail } = makeCollector();
      checkPqSubpathIsolation({ root, modules }, fail);
      assert.deepEqual(errors, []);
    },
  );

  // Negative: missing exports, direct @noble/post-quantum import in web + worker, and barrel re-export of ./pq
  withTempFixture(
    {
      'packages/shared/package.json': JSON.stringify({
        name: '@clavis/shared',
        exports: { '.': './src/index.ts' },
      }),
      'packages/shared/src/index.ts': `export * from './pq';\n`,
      'apps/web/src/leak.ts': `import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';\nexport const dsa = ml_dsa65;\n`,
      'apps/worker/src/leak2.ts': `export const lazy = () => import('@noble/post-quantum');\n`,
    },
    (root) => {
      const modules = new Map([
        ['packages/shared/src/index.ts', parseModuleAst(join(root, 'packages/shared/src/index.ts'), root)],
        ['apps/web/src/leak.ts', parseModuleAst(join(root, 'apps/web/src/leak.ts'), root)],
        ['apps/worker/src/leak2.ts', parseModuleAst(join(root, 'apps/worker/src/leak2.ts'), root)],
      ]);
      const { errors, fail } = makeCollector();
      checkPqSubpathIsolation({ root, modules }, fail);
      assert.equal(errors.length, 5);
      assert.ok(errors.some((e) => e.includes('[sec:pq-subpath-isolation]') && e.includes('"./pq"')));
      assert.ok(errors.some((e) => e.includes('[sec:pq-subpath-isolation]') && e.includes('"./audit-chain"')));
      assert.ok(errors.some((e) => e.includes('apps/web/src/leak.ts') && e.includes('@noble/post-quantum/ml-dsa.js')));
      assert.ok(errors.some((e) => e.includes('apps/worker/src/leak2.ts') && e.includes('@noble/post-quantum')));
      assert.ok(errors.some((e) => e.includes('packages/shared/src/index.ts') && e.includes('./pq')));
    },
  );
});

test('sec:host-cookie-prefix enforces __Host- constant and usage across http.ts and middleware.ts', () => {
  // Positive (middleware delegates via getSessionCookie from ./lib/http)
  withTempFixture(
    {
      'packages/shared/src/constants.ts': `export const HOST_SESSION_COOKIE = '__Host-clavis_session';\n`,
      'apps/worker/src/lib/http.ts': `
        import { HOST_SESSION_COOKIE } from '@clavis/shared';
        export const getSessionCookie = (c: any) => getCookie(c, HOST_SESSION_COOKIE);
      `,
      'apps/worker/src/middleware.ts': `
        import { getSessionCookie } from './lib/http';
        export const resolveAuth = (c: any) => getSessionCookie(c);
      `,
    },
    (root) => {
      const { errors, fail } = makeCollector();
      checkHostCookiePrefix({ root, modules: new Map() }, fail);
      assert.deepEqual(errors, []);
    },
  );

  // Positive (middleware directly imports and uses HOST_SESSION_COOKIE)
  withTempFixture(
    {
      'packages/shared/src/constants.ts': `export const HOST_SESSION_COOKIE = '__Host-clavis_session';\n`,
      'apps/worker/src/lib/http.ts': `
        import { HOST_SESSION_COOKIE as HOST_COOKIE } from '@clavis/shared';
        export const setSessionCookie = (c: any, v: string) => setCookie(c, HOST_COOKIE, v);
      `,
      'apps/worker/src/middleware.ts': `
        import { HOST_SESSION_COOKIE } from '@clavis/shared';
        export const resolveAuth = (c: any) => getCookie(c, HOST_SESSION_COOKIE);
      `,
    },
    (root) => {
      const { errors, fail } = makeCollector();
      checkHostCookiePrefix({ root, modules: new Map() }, fail);
      assert.deepEqual(errors, []);
    },
  );

  // Negative: wrong prefix, unused import in http.ts, and raw cookie bypass in middleware.ts
  withTempFixture(
    {
      'packages/shared/src/constants.ts': `export const HOST_SESSION_COOKIE = 'clavis_session';\n`,
      'apps/worker/src/lib/http.ts': `
        import { HOST_SESSION_COOKIE, SESSION_COOKIE } from '@clavis/shared';
        export const unused = HOST_SESSION_COOKIE;
        export const getSessionCookie = (c: any) => getCookie(c, SESSION_COOKIE);
      `,
      'apps/worker/src/middleware.ts': `
        import { SESSION_COOKIE } from '@clavis/shared';
        // getSessionCookie(c)
        export const resolveAuth = (c: any) => getCookie(c, SESSION_COOKIE);
      `,
    },
    (root) => {
      const { errors, fail } = makeCollector();
      checkHostCookiePrefix({ root, modules: new Map() }, fail);
      assert.equal(errors.length, 3);
      assert.ok(errors.some((e) => e.includes('[sec:host-cookie-prefix]') && e.includes('constants.ts')));
      assert.ok(errors.some((e) => e.includes('[sec:host-cookie-prefix]') && e.includes('http.ts')));
      assert.ok(errors.some((e) => e.includes('[sec:host-cookie-prefix]') && e.includes('middleware.ts')));
    },
  );
});

test('sec:audit-hash-chain requires computeAuditEntryHash calls in both ledgers and signHybridAuditPayload from @clavis/shared/pq', () => {
  // Positive
  withTempFixture(
    {
      'apps/worker/src/durable/account/audit-ledger.ts': `
        import { computeAuditEntryHash } from '@clavis/shared/audit-chain';
        export const record = (e: any) => computeAuditEntryHash(e);
      `,
      'apps/worker/src/durable/gateway/quotas-audit.ts': `
        import { computeAuditEntryHash as hashEntry } from '@clavis/shared/audit-chain';
        export const insert = (e: any) => hashEntry(e);
      `,
      'apps/worker/src/durable/account/audit-signing.ts': `
        import { signHybridAuditPayload } from '@clavis/shared/pq';
        export const sign = (p: any, k: any) => signHybridAuditPayload(p, k);
      `,
    },
    (root) => {
      const { errors, fail } = makeCollector();
      checkAuditHashChain({ root, modules: new Map() }, fail);
      assert.deepEqual(errors, []);
    },
  );

  // Negative: type-only / uncalled / wrong import path
  withTempFixture(
    {
      'apps/worker/src/durable/account/audit-ledger.ts': `
        import type { computeAuditEntryHash } from '@clavis/shared/audit-chain';
        export type H = typeof computeAuditEntryHash;
      `,
      'apps/worker/src/durable/gateway/quotas-audit.ts': `
        import { computeAuditEntryHash } from '@clavis/shared/audit-chain';
        export const ref = computeAuditEntryHash;
      `,
      'apps/worker/src/durable/account/audit-signing.ts': `
        import { signHybridAuditPayload } from '@clavis/shared';
        export const sign = (p: any, k: any) => signHybridAuditPayload(p, k);
      `,
    },
    (root) => {
      const { errors, fail } = makeCollector();
      checkAuditHashChain({ root, modules: new Map() }, fail);
      assert.equal(errors.length, 3);
      assert.ok(errors.some((e) => e.includes('[sec:audit-hash-chain]') && e.includes('audit-ledger.ts')));
      assert.ok(errors.some((e) => e.includes('[sec:audit-hash-chain]') && e.includes('quotas-audit.ts')));
      assert.ok(errors.some((e) => e.includes('[sec:audit-hash-chain]') && e.includes('audit-signing.ts')));
    },
  );
});

test('sec:kek-hkdf-v2 requires HKDF + SHA-512 deriveKey and wrapped:v2: prefix in wrapCombined()', () => {
  // Positive
  withTempFixture(
    {
      'apps/worker/src/lib/kek-wrap.ts': `
        export const WRAPPED_V2_PREFIX = 'wrapped:v2:';
        export class EnvelopeWrapManager {
          async derive(ikm: CryptoKey) {
            return crypto.subtle.deriveKey(
              { name: 'HKDF', hash: 'SHA-512', salt: new Uint8Array(), info: new Uint8Array() },
              ikm,
              { name: 'AES-GCM', length: 256 },
              false,
              ['encrypt', 'decrypt'],
            );
          }
          async wrapCombined() {
            return WRAPPED_V2_PREFIX + 'iv.ct';
          }
        }
      `,
    },
    (root) => {
      const { errors, fail } = makeCollector();
      checkKekHkdfV2({ root, modules: new Map() }, fail);
      assert.deepEqual(errors, []);
    },
  );

  // Negative: SHA-256 regression and v1-only wrapCombined() despite stale WRAPPED_V2_PREFIX const
  withTempFixture(
    {
      'apps/worker/src/lib/kek-wrap.ts': `
        export const WRAPPED_PREFIX = 'wrapped:v1:';
        export const WRAPPED_V2_PREFIX = 'wrapped:v2:';
        export class EnvelopeWrapManager {
          async derive(ikm: CryptoKey) {
            // crypto.subtle.deriveKey({ name: 'HKDF', hash: 'SHA-512' }, ikm)
            return crypto.subtle.deriveKey(
              { name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(), info: new Uint8Array() },
              ikm,
              { name: 'AES-GCM', length: 256 },
              false,
              ['encrypt', 'decrypt'],
            );
          }
          async wrapCombined() {
            return WRAPPED_PREFIX + 'iv.ct';
          }
        }
      `,
    },
    (root) => {
      const { errors, fail } = makeCollector();
      checkKekHkdfV2({ root, modules: new Map() }, fail);
      assert.equal(errors.length, 2);
      assert.ok(errors.some((e) => e.includes('[sec:kek-hkdf-v2]') && e.includes('SHA-512')));
      assert.ok(errors.some((e) => e.includes('[sec:kek-hkdf-v2]') && e.includes('wrapped:v2:')));
    },
  );
});

test('check-cf-security enforces L1 monotonic DO HTTP glue ratchet and allowlists doUpgrade/lib/do.ts', () => {
  const scriptPath = join(REPO_ROOT, 'scripts/check-cf-security.mjs');

  // Positive: real repository passes with 0 errors and 0 warnings
  const realRun = spawnSync(process.execPath, [scriptPath], { encoding: 'utf8' });
  assert.equal(realRun.status, 0, realRun.stdout + realRun.stderr);
  assert.match(realRun.stdout, /check-cf-security: 0 error\(s\), 0 warning\(s\)/);

  // Positive: allowlisted doUpgrade() and lib/do.ts definitions pass with 0 errors
  withTempFixture(
    {
      'apps/worker/src/lib/do.ts': `
        export async function doJson(stub: { fetch: typeof fetch }, path: string) {
          return stub.fetch(path);
        }
      `,
      'apps/worker/src/routes/realtime.ts': `
        export function ws(stub: unknown, headers: Headers) {
          return doUpgrade(stub, '/ws', headers);
        }
      `,
    },
    (root) => {
      const res = spawnSync(process.execPath, [scriptPath, '--root', root], { encoding: 'utf8' });
      assert.equal(res.status, 0, res.stdout + res.stderr);
      assert.match(res.stdout, /0 error\(s\), 0 warning\(s\)/);
    },
  );

  // Negative: new DO HTTP glue in zeroed/new file, multiline generic exceeding ratchet cap, and raw stub.fetch()
  withTempFixture(
    {
      'apps/worker/src/routes/mcp.ts': `
        export async function call(env: unknown) {
          return doJson(getGatewayStub(env), '/credentials');
        }
      `,
      'apps/worker/src/routes/identities.ts': `
        export async function zeroed(env: unknown) {
          return doPatch(getAccountStub(env), '/identities/1', {});
        }
      `,
      'apps/worker/src/lib/effects.ts': `
        export async function excess(env: unknown) {
          await doPost(getAccountStub(env), '/identities', {});
          await doDelete(getAccountStub(env), '/identities/1');
          await doPost(getIdentityStub(env, '1'), '/init', {});
          return doPost<{
            ok: boolean;
          }>(getAccountStub(env), '/extra', {});
        }
      `,
      'apps/worker/src/routes/raw.ts': `
        export async function raw(env: unknown) {
          return getAccountStub(env).fetch('https://clavis.internal/state');
        }
      `,
    },
    (root) => {
      const res = spawnSync(process.execPath, [scriptPath, '--root', root], { encoding: 'utf8' });
      assert.equal(res.status, 1, 'expected check-cf-security to fail closed on DO HTTP glue regressions');
      assert.match(res.stdout, /ERROR \[cf-do-http-glue-ratchet\] apps\/worker\/src\/routes\/mcp\.ts/);
      assert.match(res.stdout, /ERROR \[cf-do-http-glue-ratchet\] apps\/worker\/src\/routes\/identities\.ts/);
      assert.match(res.stdout, /ERROR \[cf-do-http-glue-ratchet\] apps\/worker\/src\/lib\/effects\.ts/);
      assert.match(res.stdout, /ERROR \[cf-do-http-glue-ratchet\] apps\/worker\/src\/routes\/raw\.ts/);
      assert.match(res.stdout, /4 error\(s\), 0 warning\(s\)/);
    },
  );
});
