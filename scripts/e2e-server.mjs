#!/usr/bin/env node
/**
 * Starts an isolated local Wrangler dev server for Playwright E2E runs with a
 * fresh Miniflare state directory and deterministic test secrets.
 */
import { spawn } from 'node:child_process';
import { existsSync, mkdirSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const STATE_DIR = join(ROOT, '.wrangler/e2e-state');
const ENV_FILE = join(ROOT, '.wrangler/e2e.vars');
const WEB_INDEX = join(ROOT, 'apps/web/dist/index.html');

export const E2E_PORT = Number(process.env.E2E_PORT ?? '8799');
export const E2E_GATEWAY_KEK =
  process.env.E2E_GATEWAY_KEK ?? 'e2e-gateway-kek-32-chars-minimum-01';

if (!existsSync(WEB_INDEX)) {
  console.error('Missing apps/web/dist/index.html. Run `pnpm build:web` before `pnpm test:e2e`.');
  process.exit(1);
}

rmSync(STATE_DIR, { recursive: true, force: true });
mkdirSync(join(ROOT, '.wrangler'), { recursive: true });
writeFileSync(
  ENV_FILE,
  [
    'ENVIRONMENT=test',
    `GATEWAY_KEK=${E2E_GATEWAY_KEK}`,
    '',
  ].join('\n'),
  'utf8',
);

const child = spawn(
  'pnpm',
  [
    'exec',
    'wrangler',
    'dev',
    '--ip',
    '127.0.0.1',
    '--port',
    String(E2E_PORT),
    '--persist-to',
    STATE_DIR,
    '--env-file',
    ENV_FILE,
    '--var',
    'ENVIRONMENT:test',
    '--var',
    `GATEWAY_KEK:${E2E_GATEWAY_KEK}`,
    '--show-interactive-dev-session=false',
  ],
  {
    cwd: ROOT,
    stdio: 'inherit',
    env: {
      ...process.env,
      CI: '1',
      NO_PROXY: 'localhost,127.0.0.1',
    },
  },
);

const shutdown = (signal) => {
  if (!child.killed) child.kill(signal);
};

process.on('SIGINT', () => shutdown('SIGINT'));
process.on('SIGTERM', () => shutdown('SIGTERM'));
child.on('exit', (code) => {
  rmSync(ENV_FILE, { force: true });
  process.exit(code ?? 0);
});
