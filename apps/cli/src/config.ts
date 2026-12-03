import { chmodSync, existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { dirname, join } from 'node:path';
import { normalizeServiceOrigin } from '@clavis/shared/host';
import type { ClavisCliConfig, CliIO } from './types';

export const normalizeBaseUrl = normalizeServiceOrigin;

export function defaultConfigPath(env: NodeJS.ProcessEnv = process.env): string {
  const base = env.XDG_CONFIG_HOME || join(homedir(), '.config');
  return join(base, 'clavis', 'config.json');
}

export function loadCliConfig(io: CliIO): ClavisCliConfig | null {
  const env = io.env ?? process.env;
  if (env.CLAVIS_URL && env.CLAVIS_TOKEN) {
    return {
      baseUrl: normalizeBaseUrl(env.CLAVIS_URL),
      token: env.CLAVIS_TOKEN.trim(),
    };
  }
  const path = io.configPath ?? defaultConfigPath(env);
  if (!existsSync(path)) return null;
  try {
    const raw = JSON.parse(readFileSync(path, 'utf8')) as Partial<ClavisCliConfig>;
    if (!raw.baseUrl || !raw.token) return null;
    return { baseUrl: normalizeBaseUrl(raw.baseUrl), token: raw.token.trim() };
  } catch {
    return null;
  }
}

export function saveCliConfig(config: ClavisCliConfig, io: CliIO): string {
  const path = io.configPath ?? defaultConfigPath(io.env ?? process.env);
  const dir = dirname(path);
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  try {
    // M4: Always tighten permissions on existing parent config directory
    chmodSync(dir, 0o700);
  } catch {
    // ignore on platforms without POSIX chmod
  }
  const payload = JSON.stringify(
    { baseUrl: normalizeBaseUrl(config.baseUrl), token: config.token.trim() },
    null,
    2,
  );
  writeFileSync(path, `${payload}\n`, { mode: 0o600 });
  try {
    chmodSync(path, 0o600);
  } catch {
    // ignore on platforms without POSIX chmod
  }
  return path;
}
