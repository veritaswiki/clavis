#!/usr/bin/env node
import { spawnSync } from 'node:child_process';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { isWorkersCi } from './deploy/secrets-plan.mjs';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const pnpmCmd = process.platform === 'win32' ? 'pnpm.cmd' : 'pnpm';

export function resolveBuildSteps(env = process.env) {
  if (isWorkersCi(env)) {
    return ['build:web'];
  }
  return ['build:web', 'build:extension', 'build:cli', 'build:varlock-plugin', 'build:worker'];
}

function main() {
  const steps = resolveBuildSteps(process.env);
  if (isWorkersCi(process.env)) {
    console.log('WORKERS_CI detected: building @clavis/web assets for Cloudflare Workers deploy.');
  }
  for (const script of steps) {
    const res = spawnSync(pnpmCmd, ['run', script], {
      cwd: ROOT,
      stdio: 'inherit',
      env: process.env,
    });
    if (res.status !== 0) {
      process.exit(res.status ?? 1);
    }
  }
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main();
}
