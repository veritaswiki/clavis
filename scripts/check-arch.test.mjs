import assert from 'node:assert/strict';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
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
  checkCloudflareApiOrigin,
  checkDuplicateSharedHelpers,
  checkNpmPublishGuard,
  checkSsot,
  checkThemeKeySsot,
  checkWranglerParity,
} from './arch/ssot.mjs';
import { runArchChecks } from './check-arch.mjs';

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
  assert.ok(result.tsModuleCount > 200);
  assert.ok(result.scriptCount >= 10);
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
