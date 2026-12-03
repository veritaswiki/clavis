import { existsSync, readFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { join } from 'node:path';

export const DEFAULT_LEASE_TTL_SECONDS = 900;
export const MIN_LEASE_TTL_SECONDS = 60;
export const MAX_LEASE_TTL_SECONDS = 3600;
export const DEFAULT_APPROVAL_TIMEOUT_MS = 120_000;
export const DEFAULT_POLL_INTERVAL_MS = 1_500;

export interface ClavisStoredConfig {
  baseUrl: string;
  token: string;
}

const IPV4_RE = /^(?:\d{1,3}\.){3}\d{1,3}$/;
const IPV6_BRACKETED_RE = /^\[[0-9a-f:.]+\]$/i;
const HOSTNAME_RE =
  /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const AGENT_TOKEN_RE = /^clv_ag_[A-Za-z0-9_-]{3,}$/;
const DURATION_RE = /^(\d+(?:\.\d+)?)\s*(ms|s|m|h|d)$/i;

function isIpv4(hostname: string): boolean {
  if (!IPV4_RE.test(hostname)) return false;
  return hostname.split('.').every((part) => {
    const num = Number(part);
    return Number.isInteger(num) && num >= 0 && num <= 255;
  });
}

export function isLocalhostHost(hostname: string): boolean {
  const host = hostname.toLowerCase();
  return (
    host === 'localhost' ||
    host.endsWith('.localhost') ||
    host === '[::1]' ||
    host === '::1' ||
    (isIpv4(host) && host.startsWith('127.'))
  );
}

/**
 * Strictly normalize and validate a Clavis Worker base URL.
 *
 * Security invariants:
 * - Only `https://` is accepted for remote hosts; `http://` is permitted solely
 *   for localhost / loopback addresses in local dev or tests.
 * - Embedded credentials (`user:pass@host`), paths, queries, and fragments are rejected.
 */
export function normalizeClavisUrl(raw: string): string {
  const trimmed = raw.trim();
  if (!trimmed) {
    throw new Error('Clavis URL must be a non-empty origin (e.g. https://clavis.example.com)');
  }
  if (trimmed.length > 2048 || /[\s\u0000-\u001f\u007f]/.test(trimmed)) {
    throw new Error('Clavis URL contains invalid whitespace or control characters');
  }

  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new Error(`Invalid Clavis URL: "${trimmed}" (expected https://clavis.example.com)`);
  }

  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    throw new Error(`Unsupported Clavis URL scheme "${parsed.protocol}"; use https://`);
  }
  if (parsed.username || parsed.password) {
    throw new Error('Clavis URL must not contain embedded credentials');
  }
  if (parsed.pathname !== '/' || parsed.search || parsed.hash) {
    throw new Error(
      'Clavis URL must be an origin without path, query, or fragment (e.g. https://clavis.example.com)',
    );
  }

  const hostname = parsed.hostname.toLowerCase().replace(/\.$/, '');
  if (!hostname) {
    throw new Error('Clavis URL is missing a hostname');
  }
  const ip = isIpv4(hostname) || IPV6_BRACKETED_RE.test(hostname);
  if (!ip && !HOSTNAME_RE.test(hostname)) {
    throw new Error(`Invalid Clavis hostname: "${hostname}"`);
  }

  const local = isLocalhostHost(hostname);
  if (parsed.protocol === 'http:' && !local) {
    throw new Error(
      `Refusing insecure http:// Clavis URL for remote host "${hostname}"; use https:// instead`,
    );
  }
  if (!local && !ip && !hostname.includes('.')) {
    throw new Error(`Clavis URL hostname "${hostname}" must be a fully-qualified domain name`);
  }

  return `${parsed.protocol}//${hostname}${parsed.port ? `:${parsed.port}` : ''}`;
}

/**
 * Validate a Clavis Agent token (`clv_ag_...`).
 * Scoped capability tokens (`clv_cap_...`) are rejected with an actionable hint
 * because Clavis forbids `jit.lease` on capability tokens.
 */
export function validateClavisToken(raw: string): string {
  const token = raw.trim();
  if (!token) {
    throw new Error('Clavis token must be a non-empty string');
  }
  if (/\s/.test(token)) {
    throw new Error('Clavis token must not contain whitespace');
  }
  if (token.startsWith('clv_cap_')) {
    throw new Error(
      'Clavis scoped capability tokens (clv_cap_...) cannot request JIT leases; use an Agent token (clv_ag_...)',
    );
  }
  if (!AGENT_TOKEN_RE.test(token)) {
    throw new Error(
      'Invalid Clavis agent token format (expected prefix "clv_ag_" followed by token characters)',
    );
  }
  return token;
}

export function expandHomePath(filePath: string, homeDir: string = homedir()): string {
  if (filePath === '~') return homeDir;
  if (filePath.startsWith('~/')) return join(homeDir, filePath.slice(2));
  return filePath;
}

export function defaultClavisConfigPath(
  env: NodeJS.ProcessEnv = process.env,
  homeDir: string = homedir(),
): string {
  const base = env.XDG_CONFIG_HOME || join(homeDir, '.config');
  return join(base, 'clavis', 'config.json');
}

export function readClavisConfigFile(
  configPath?: string,
  env: NodeJS.ProcessEnv = process.env,
  homeDir: string = homedir(),
): ClavisStoredConfig | null {
  const target = configPath ? expandHomePath(configPath, homeDir) : defaultClavisConfigPath(env, homeDir);
  if (!existsSync(target)) return null;
  try {
    const raw = JSON.parse(readFileSync(target, 'utf8')) as Partial<ClavisStoredConfig>;
    if (typeof raw.baseUrl !== 'string' || typeof raw.token !== 'string') return null;
    if (!raw.baseUrl.trim() || !raw.token.trim()) return null;
    return {
      baseUrl: normalizeClavisUrl(raw.baseUrl),
      token: raw.token.trim(),
    };
  } catch {
    return null;
  }
}

export function parseLeaseTtlSeconds(raw: unknown): number {
  let seconds: number;
  if (typeof raw === 'number') {
    seconds = raw;
  } else if (typeof raw === 'string') {
    const trimmed = raw.trim();
    if (/^\d+$/.test(trimmed)) {
      seconds = Number(trimmed);
    } else {
      const ms = parseDurationMs(trimmed, 'ttl');
      seconds = Math.round(ms / 1000);
    }
  } else {
    throw new Error(`Invalid ttl value (${typeof raw}); expected integer seconds between ${MIN_LEASE_TTL_SECONDS} and ${MAX_LEASE_TTL_SECONDS}`);
  }
  if (!Number.isInteger(seconds) || seconds < MIN_LEASE_TTL_SECONDS || seconds > MAX_LEASE_TTL_SECONDS) {
    throw new Error(
      `ttl must be an integer between ${MIN_LEASE_TTL_SECONDS} and ${MAX_LEASE_TTL_SECONDS} seconds (got ${seconds})`,
    );
  }
  return seconds;
}

export function parseBooleanOption(raw: unknown, optionName: string): boolean {
  if (typeof raw === 'boolean') return raw;
  if (typeof raw === 'string') {
    const lowered = raw.trim().toLowerCase();
    if (lowered === 'true' || lowered === '1' || lowered === 'yes') return true;
    if (lowered === 'false' || lowered === '0' || lowered === 'no' || lowered === '') return false;
  }
  throw new Error(`${optionName} must be a boolean (true or false)`);
}

export function parseDurationMs(raw: unknown, optionName: string): number {
  if (typeof raw === 'number') {
    if (!Number.isFinite(raw) || raw <= 0) {
      throw new Error(`${optionName} must be a positive number`);
    }
    return Math.round(raw);
  }
  if (typeof raw === 'string') {
    const trimmed = raw.trim();
    if (/^\d+$/.test(trimmed)) {
      const secs = Number(trimmed);
      if (secs <= 0) throw new Error(`${optionName} must be positive`);
      return secs * 1000;
    }
    const match = DURATION_RE.exec(trimmed);
    if (match) {
      const amount = Number(match[1]);
      const unit = match[2]!.toLowerCase();
      const mult =
        unit === 'ms' ? 1 : unit === 's' ? 1_000 : unit === 'm' ? 60_000 : unit === 'h' ? 3_600_000 : 86_400_000;
      const ms = Math.round(amount * mult);
      if (ms > 0) return ms;
    }
  }
  throw new Error(
    `Invalid ${optionName} duration "${String(raw)}"; expected e.g. "30s", "5m", "1h", or positive milliseconds`,
  );
}
