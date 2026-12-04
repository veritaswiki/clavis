#!/usr/bin/env node
/**
 * Clavis Architecture Verifier (`pnpm check:arch`)
 *
 * Thin CLI orchestrator delegating to cohesive AST/static rule modules under
 * `scripts/arch/` using Node built-ins + the TypeScript compiler API.
 */
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { checkBoundaries } from './arch/boundaries.mjs';
import { WORKSPACES, buildWorkspaceContext } from './arch/graph.mjs';
import { checkHygiene } from './arch/hygiene.mjs';
import { checkI18nParity } from './arch/i18n.mjs';
import { checkPrivacy } from './arch/privacy.mjs';
import { checkSecurity } from './arch/security.mjs';
import { checkSsot } from './arch/ssot.mjs';

const DEFAULT_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');

export const ACTIVE_ARCH_RULES = Object.freeze([
  'boundary:cross-app',
  'boundary:ext-content-security',
  'boundary:ext-ui-isolation',
  'boundary:shared-pure',
  'boundary:web-layer',
  'boundary:worker-do',
  'boundary:worker-do-fetch',
  'boundary:worker-route-coupling',
  'cycle:runtime',
  'cycle:type',
  'hygiene:no-exit-in-try-finally',
  'hygiene:test',
  'hygiene:tsconfig-and-deps',
  'hygiene:typecheck',
  'privacy:no-pii',
  'sec:api-no-store',
  'sec:audit-hash-chain',
  'sec:host-cookie-prefix',
  'sec:kek-hkdf-v2',
  'sec:no-boolean-trust-bridge',
  'sec:no-plaintext-vapid',
  'sec:no-unsafe-dom',
  'sec:pq-subpath-isolation',
  'size:ratchet',
  'size:scripts-ratchet',
  'size:stale-ratchet',
  'ssot:api-prefix',
  'ssot:cloudflare-api-origin',
  'ssot:ext-alarm',
  'ssot:ext-shadow-tokens',
  'ssot:i18n-parity',
  'ssot:no-css-attr-hacks',
  'ssot:no-duplicate-shared-helpers',
  'ssot:npm-publish-guard',
  'ssot:shared-side-effects',
  'ssot:theme-css',
  'ssot:theme-key',
  'ssot:version',
  'ssot:wrangler',
  'ssot:wrangler-bindings',
  'ssot:wrangler-exports',
  'ux:no-native-dialog',
  'ux:no-transition-all',
  'ux:palette-only',
]);

export function runArchChecks(root = DEFAULT_ROOT) {
  const errors = [];
  const fail = (rule, detail) => {
    errors.push(`[${rule}] ${detail}`);
  };

  const ctx = buildWorkspaceContext(root, WORKSPACES);
  checkBoundaries(ctx, fail);
  const { expectedVersion } = checkSsot(ctx, fail);
  checkI18nParity(ctx, fail);
  checkHygiene(ctx, fail);
  checkSecurity(ctx, fail);
  const { scannedFiles } = checkPrivacy(ctx, fail);

  return {
    errors,
    ruleCount: ACTIVE_ARCH_RULES.length,
    tsModuleCount: ctx.tsFiles.length,
    scriptCount: ctx.scriptFiles.length,
    workspaceCount: ctx.workspaces.length,
    privacyFileCount: scannedFiles,
    expectedVersion,
  };
}

const isMain =
  Boolean(process.argv[1]) &&
  resolve(process.argv[1]) === fileURLToPath(import.meta.url);

if (isMain) {
  const result = runArchChecks(DEFAULT_ROOT);
  if (result.errors.length > 0) {
    console.error(`\nArchitecture check failed with ${result.errors.length} violation(s):\n`);
    for (const err of result.errors) {
      console.error(`  ✗ ${err}`);
    }
    console.error('');
    process.exit(1);
  }
  console.log(
    `✓ Architecture check passed (${result.ruleCount} rules, ${result.tsModuleCount} TS/TSX modules across ${result.workspaceCount} workspaces, ${result.scriptCount} scripts, ${result.privacyFileCount} files scanned for Zero-PII, 0 violations, version ${result.expectedVersion})`,
  );
}
