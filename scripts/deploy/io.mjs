import { spawn, spawnSync } from 'node:child_process';
import { appendFileSync, existsSync, rmSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { stdout as outputStream } from 'node:process';
import { formatGitHubStepSummary } from './format.mjs';

/**
 * Typed abort signal used inside deploy steps so `try / finally` cleanup blocks
 * (such as ephemeral `.wrangler.deploy.jsonc` removal and readline closing)
 * ALWAYS run before the CLI process exits.
 */
export class DeployAbortError extends Error {
  constructor(message, exitCode = 1) {
    super(message);
    this.name = 'DeployAbortError';
    this.exitCode = exitCode;
  }
}

const useColor = outputStream.isTTY && !process.env.NO_COLOR;

export const c = {
  bold: (s) => (useColor ? `\x1b[1m${s}\x1b[0m` : s),
  dim: (s) => (useColor ? `\x1b[2m${s}\x1b[0m` : s),
  green: (s) => (useColor ? `\x1b[32m${s}\x1b[0m` : s),
  yellow: (s) => (useColor ? `\x1b[33m${s}\x1b[0m` : s),
  red: (s) => (useColor ? `\x1b[31m${s}\x1b[0m` : s),
  cyan: (s) => (useColor ? `\x1b[36m${s}\x1b[0m` : s),
};

export const ok = (msg) => console.log(`${c.green('✓')} ${msg}`);
export const info = (msg) => console.log(`${c.cyan('•')} ${msg}`);
export const warn = (msg) => console.log(`${c.yellow('!')} ${msg}`);
export const fail = (msg) => console.error(`${c.red('✗')} ${msg}`);
export const heading = (msg) => console.log(`\n${c.bold(msg)}`);

export function writeGitHubStepSummary(payload) {
  const summaryPath = process.env.GITHUB_STEP_SUMMARY?.trim();
  if (!summaryPath) return;
  try {
    appendFileSync(summaryPath, formatGitHubStepSummary(payload), 'utf8');
  } catch (err) {
    warn(`Could not write GITHUB_STEP_SUMMARY: ${err instanceof Error ? err.message : String(err)}`);
  }
}

export function runCapture(root, cmd, args, options = {}) {
  return spawnSync(cmd, args, {
    cwd: root,
    encoding: 'utf8',
    env: options.env ?? process.env,
    input: options.input,
    stdio: ['pipe', 'pipe', 'pipe'],
  });
}

export function runStreaming(root, cmd, args, options = {}) {
  return new Promise((resolvePromise) => {
    const child = spawn(cmd, args, {
      cwd: root,
      env: options.env ?? process.env,
      stdio: options.capture ? ['inherit', 'pipe', 'pipe'] : 'inherit',
    });
    let combined = '';
    if (options.capture) {
      child.stdout?.on('data', (chunk) => {
        const text = chunk.toString();
        combined += text;
        outputStream.write(text);
      });
      child.stderr?.on('data', (chunk) => {
        const text = chunk.toString();
        combined += text;
        process.stderr.write(text);
      });
    }
    child.on('close', (code) => {
      resolvePromise({ status: code ?? 1, output: combined });
    });
    child.on('error', (err) => {
      resolvePromise({ status: 1, output: combined, error: err });
    });
  });
}

export function resolveWranglerInvoker(root) {
  const localBin = join(
    root,
    'node_modules',
    '.bin',
    process.platform === 'win32' ? 'wrangler.cmd' : 'wrangler',
  );
  if (existsSync(localBin)) {
    return { cmd: localBin, prefix: [] };
  }
  return { cmd: 'pnpm', prefix: ['exec', 'wrangler'] };
}

/**
 * Write an ephemeral Wrangler config file, run `task`, and guarantee removal
 * in `finally` unless `keepConfig` is true — even when `task` throws `DeployAbortError`.
 */
export async function withEphemeralWranglerConfig(
  configPath,
  deployConfig,
  { keepConfig = false } = {},
  task,
) {
  writeFileSync(configPath, `${JSON.stringify(deployConfig, null, 2)}\n`, 'utf8');
  try {
    return await task();
  } finally {
    if (!keepConfig && existsSync(configPath)) {
      rmSync(configPath, { force: true });
    }
  }
}
