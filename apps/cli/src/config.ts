import { chmodSync, existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { dirname, join } from 'node:path';
import { normalizeServiceOrigin } from '@clavis/shared/host';
import {
  SECURITY_CRITICAL_ENVELOPE_KEYS,
  hasForbiddenProtoKey,
  mergeForwardCompatRecord,
} from '@clavis/shared/localfirst-compat';
import type { ClavisCliConfig, CliIO } from './types';

export const normalizeBaseUrl = normalizeServiceOrigin;

const INVALID_TOKEN_CHAR_RE = /[\s\u0000-\u001F\u007F]/;

export function validateCliToken(raw: string): string {
  if (typeof raw !== 'string') {
    throw new Error('Clavis token must be a non-empty string');
  }
  const token = raw.trim();
  if (!token) {
    throw new Error('Clavis token must be a non-empty string');
  }
  if (INVALID_TOKEN_CHAR_RE.test(token)) {
    throw new Error('Clavis token must not contain whitespace or control characters');
  }
  return token;
}

export function defaultConfigPath(env: NodeJS.ProcessEnv = process.env): string {
  const base = env.XDG_CONFIG_HOME || join(homedir(), '.config');
  return join(base, 'clavis', 'config.json');
}

export function loadCliConfig(io: CliIO): ClavisCliConfig | null {
  const env = io.env ?? process.env;
  if (env.CLAVIS_URL && env.CLAVIS_TOKEN) {
    return {
      baseUrl: normalizeBaseUrl(env.CLAVIS_URL),
      token: validateCliToken(env.CLAVIS_TOKEN),
    };
  }
  const path = io.configPath ?? defaultConfigPath(env);
  if (!existsSync(path)) return null;
  try {
    const parsed: unknown = JSON.parse(readFileSync(path, 'utf8'));
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return null;
    if (hasForbiddenProtoKey(parsed)) return null;
    const record = parsed as Record<string, unknown>;
    // Fail closed if an unsupported security-critical override was injected in config.json
    for (const key of Object.keys(record)) {
      if (SECURITY_CRITICAL_ENVELOPE_KEYS.has(key)) return null;
    }
    if (typeof record.baseUrl !== 'string' || typeof record.token !== 'string') return null;
    if (!record.baseUrl || !record.token) return null;
    return { baseUrl: normalizeBaseUrl(record.baseUrl), token: validateCliToken(record.token) };
  } catch {
    return null;
  }
}

export function saveCliConfig(config: ClavisCliConfig, io: CliIO): string {
  const normalizedBaseUrl = normalizeBaseUrl(config.baseUrl);
  const validatedToken = validateCliToken(config.token);
  const path = io.configPath ?? defaultConfigPath(io.env ?? process.env);
  const dir = dirname(path);
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  try {
    // M4: Always tighten permissions on existing parent config directory
    chmodSync(dir, 0o700);
  } catch {
    // ignore on platforms without POSIX chmod
  }
  // Preserve unknown optional non-security fields written by newer CLI versions
  let existingRecord: Record<string, unknown> | null = null;
  if (existsSync(path)) {
    try {
      const parsed: unknown = JSON.parse(readFileSync(path, 'utf8'));
      if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
        existingRecord = parsed as Record<string, unknown>;
      }
    } catch {
      existingRecord = null;
    }
  }
  let merged: Record<string, unknown>;
  try {
    merged = mergeForwardCompatRecord(existingRecord, {
      baseUrl: normalizedBaseUrl,
      token: validatedToken,
    });
  } catch {
    // If existing file had invalid/blocked extensions, fail closed by writing only validated core config
    merged = { baseUrl: normalizedBaseUrl, token: validatedToken };
  }
  const payload = JSON.stringify(merged, null, 2);
  writeFileSync(path, `${payload}\n`, { mode: 0o600 });
  try {
    chmodSync(path, 0o600);
  } catch {
    // ignore on platforms without POSIX chmod
  }
  return path;
}
