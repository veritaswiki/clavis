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
import { checkSsot } from './arch/ssot.mjs';

const DEFAULT_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');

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
  const { scannedFiles } = checkPrivacy(ctx, fail);

  return {
    errors,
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
    `✓ Architecture check passed (${result.tsModuleCount} TS/TSX modules across ${result.workspaceCount} workspaces, ${result.scriptCount} scripts, ${result.privacyFileCount} files scanned for Zero-PII, 0 violations, version ${result.expectedVersion})`,
  );
}
