import assert from 'node:assert/strict';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import {
  PQC_LEAK_MARKERS,
  collectWebEagerJs,
  detectPqcMarkers,
  runBudgetChecks,
} from './check-budgets.mjs';

function withTempFixture(files, fn) {
  const dir = mkdtempSync(join(tmpdir(), 'clavis-budgets-test-'));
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

function makeCleanDistFixture(overrides = {}) {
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
      // Dynamic lazy loading of pq-*.js must remain allowed
      'const __vite__mapDeps = ["assets/pq-lazy123.js"];',
      'export const loadPq = () => import("./pq-lazy123.js");',
    ].join('\n'),
    'apps/web/dist/assets/react-vendor-bbb.js': 'export const React = {};\n',
    'apps/web/dist/assets/locale-en-ccc.js': 'export const EN = { ok: "OK" };\n',
    'apps/web/dist/assets/pq-lazy123.js': 'export const kem = "clv2:pq-hybrid-mlkem768";\n',
    'apps/web/dist/assets/index-ddd.css': ':root { --color-fg-primary: #fff; }\n',
    ...overrides,
  };
}

test('detectPqcMarkers matches every configured PQC leak marker and returns empty for clean bundles', () => {
  assert.deepEqual(detectPqcMarkers('export const ok = "AES-256-GCM";'), []);
  for (const marker of PQC_LEAK_MARKERS) {
    assert.deepEqual(detectPqcMarkers(`const x = "${marker}";`), [marker]);
  }
  const multi = detectPqcMarkers('ml_kem768 + ml_dsa65 + clv2:audit-checkpoint:v1:');
  assert.deepEqual(multi, ['ml_kem768', 'ml_dsa65', 'clv2:audit-checkpoint:v1:']);
});

test('runBudgetChecks passes when pq-*.js is strictly lazy-loaded and non-PQC bundles are clean', () => {
  withTempFixture(makeCleanDistFixture(), (root) => {
    const result = runBudgetChecks(root);
    assert.deepEqual(result.failures, []);
    assert.equal(result.rows.length, 8);
    assert.ok(result.rows.every((r) => r.ok));
  });
});

test('runBudgetChecks flags PQC leaks in varlock-plugin, CLI, extension content, extension assets, and eager web JS', () => {
  withTempFixture(
    makeCleanDistFixture({
      'packages/varlock-plugin/dist/index.js': 'export const x = "ml_kem768";\n',
      'packages/varlock-plugin/dist/plugin.cjs': 'module.exports = { x: "ml_dsa65" };\n',
      'apps/cli/dist/index.js': 'export const v = "clv2:pq-hybrid-mlkem768";\n',
      'apps/extension/dist/content.js': '(() => "clv2:audit-checkpoint:v1:")();\n',
      'apps/extension/dist/assets/popup-abc.js': 'export const err = "SampleNTT: unaligned block";\n',
      'apps/web/dist/assets/react-vendor-bbb.js': 'export const leak = "RejNTTPoly: unaligned block";\n',
    }),
    (root) => {
      const result = runBudgetChecks(root);
      assert.ok(result.failures.some((f) => f.includes('varlock-plugin/dist/index.js') && f.includes('PQC') && f.includes('ml_kem768')));
      assert.ok(result.failures.some((f) => f.includes('varlock-plugin/dist/plugin.cjs') && f.includes('PQC') && f.includes('ml_dsa65')));
      assert.ok(result.failures.some((f) => f.includes('apps/cli/dist/*.js') && f.includes('PQC') && f.includes('clv2:pq-hybrid-mlkem768')));
      assert.ok(result.failures.some((f) => f.includes('content.js') && f.includes('PQC') && f.includes('clv2:audit-checkpoint:v1:')));
      assert.ok(result.failures.some((f) => f.includes('apps/extension/dist/assets/*.js') && f.includes('PQC') && f.includes('SampleNTT')));
      assert.ok(result.failures.some((f) => f.includes('apps/web eager static preloads') && f.includes('Leaked PQC') && f.includes('RejNTTPoly')));
    },
  );
});

test('collectWebEagerJs and runBudgetChecks reject eager pq-*.js modulepreload and static import', () => {
  withTempFixture(
    makeCleanDistFixture({
      'apps/web/dist/index.html': [
        '<!doctype html><html><head>',
        '<script type="module" src="/assets/index-aaa.js"></script>',
        '<link rel="modulepreload" href="/assets/pq-preloaded.js">',
        '</head><body></body></html>',
      ].join('\n'),
      'apps/web/dist/assets/index-aaa.js': 'import "./pq-imported.js";\nexport const app = 1;\n',
      'apps/web/dist/assets/pq-preloaded.js': 'export const a = "ml_kem768";\n',
      'apps/web/dist/assets/pq-imported.js': 'export const b = "ml_dsa65";\n',
    }),
    (root) => {
      const eager = collectWebEagerJs(join(root, 'apps/web/dist'));
      assert.ok(eager.forbiddenRefs.some((r) => r.includes('pq-preloaded.js') && r.includes('modulepreload')));
      assert.ok(eager.forbiddenRefs.some((r) => r.includes('pq-imported.js') && r.includes('static import')));
      assert.ok(eager.pqcLeaks.some((l) => l.includes('pq-preloaded.js:ml_kem768')));
      assert.ok(eager.pqcLeaks.some((l) => l.includes('pq-imported.js:ml_dsa65')));

      const result = runBudgetChecks(root);
      const preloadErrs = result.failures.filter((f) => f.includes('apps/web eager static preloads'));
      assert.equal(preloadErrs.length, 2);
      assert.ok(preloadErrs.some((f) => f.includes('pq-preloaded.js') && f.includes('pq-imported.js')));
      assert.ok(preloadErrs.some((f) => f.includes('Leaked PQC marker(s)')));
    },
  );
});
