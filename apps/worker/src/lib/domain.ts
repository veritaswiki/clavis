import {
  isWorkersDevHost,
  normalizeCustomDomain,
  normalizeMailDomain,
  suggestMailDomainFromAppDomain,
  type AliasStatus,
  type CustomDomainSource,
} from '@clavis/shared';
import type { Env } from '../env';

/** Validate whether an alias status transition is permitted. */
export function canTransition(from: AliasStatus, to: AliasStatus): boolean {
  if (from === to) return true;
  if (from === 'revoked') return false;
  if (to === 'revoked') return true;
  return (from === 'active' && to === 'paused') || (from === 'paused' && to === 'active');
}

/** Extract the lowercased domain portion of an email address, or null if malformed. */
export function extractEmailDomain(email: string): string | null {
  const at = email.lastIndexOf('@');
  if (at <= 0 || at === email.length - 1) return null;
  return email.slice(at + 1).trim().toLowerCase() || null;
}

/** Strip or replace RFC 5322 control / CR / LF characters in email header values. */
export function sanitizeHeaderValue(value: string, mode: 'space' | 'strip' = 'space'): string {
  return mode === 'strip'
    ? value.replace(/[\r\n\u0000-\u001f\u007f]/g, '').trim()
    : value.replace(/[\r\n\u0000-\u001f\u007f]+/g, ' ').trim();
}

/** Read and validate a deploy-time custom app domain from Worker vars. */
export function resolveEnvCustomDomain(
  env: Pick<Env, 'APP_DOMAIN' | 'CUSTOM_DOMAIN'>,
): string | null {
  const raw = env.APP_DOMAIN?.trim() || env.CUSTOM_DOMAIN?.trim() || '';
  if (!raw) return null;
  return normalizeCustomDomain(raw);
}

/** Read and validate a deploy-time mail routing domain from Worker vars. */
export function resolveEnvMailDomain(env: Pick<Env, 'MAIL_DOMAIN'>): string | null {
  const raw = env.MAIL_DOMAIN?.trim() || '';
  if (!raw) return null;
  return normalizeMailDomain(raw);
}

export interface StoredCustomDomainState {
  customDomain: string | null;
  customDomainClearedEnv?: string | null;
}

export interface ResolvedCustomDomain {
  customDomain: string | null;
  source: CustomDomainSource | null;
  envDomain: string | null;
}

/**
 * Resolve the effective custom app domain by combining AccountDO settings
 * with optional deploy-time `APP_DOMAIN` / `CUSTOM_DOMAIN` Worker vars.
 *
 * Precedence:
 * 1. Explicit non-null domain stored in AccountDO (`source: 'settings'`)
 * 2. Deploy-time `APP_DOMAIN` / `CUSTOM_DOMAIN` (`source: 'env'`), unless
 *    explicitly cleared in Settings for that same env value.
 */
export function resolveEffectiveCustomDomain(
  env: Pick<Env, 'APP_DOMAIN' | 'CUSTOM_DOMAIN'>,
  stored: StoredCustomDomainState,
): ResolvedCustomDomain {
  const envDomain = resolveEnvCustomDomain(env);
  const storedDomain = stored.customDomain ? normalizeCustomDomain(stored.customDomain) : null;
  if (storedDomain) {
    return { customDomain: storedDomain, source: 'settings', envDomain };
  }
  const clearedEnv = stored.customDomainClearedEnv ?? null;
  if (envDomain && clearedEnv !== envDomain && clearedEnv !== '*') {
    return { customDomain: envDomain, source: 'env', envDomain };
  }
  return { customDomain: null, source: null, envDomain };
}

/** Resolve the effective mail routing domain (AccountDO setting, or deploy-time MAIL_DOMAIN fallback). */
export function resolveEffectiveMailDomain(
  env: Pick<Env, 'MAIL_DOMAIN'>,
  storedMailDomain: string | null,
): string | null {
  if (storedMailDomain) return storedMailDomain;
  return resolveEnvMailDomain(env);
}

/**
 * Derive a default suggested mail/owner root domain (eTLD+1) for streamlined `/setup`.
 * Precedence:
 * 1. Stored mail domain or explicit deploy-time `MAIL_DOMAIN`
 * 2. Effective custom app domain (`APP_DOMAIN` / `CUSTOM_DOMAIN` / saved custom domain)
 * 3. Current request hostname (excluding `workers.dev`, `pages.dev`, `localhost`, and IPs)
 */
export function resolveSuggestedMailDomain(
  env: Pick<Env, 'APP_DOMAIN' | 'CUSTOM_DOMAIN' | 'MAIL_DOMAIN'>,
  stored: StoredCustomDomainState & { domain?: string | null },
  requestUrl?: string,
): string | null {
  const effectiveMail = resolveEffectiveMailDomain(env, stored.domain ?? null);
  if (effectiveMail) return effectiveMail;

  const customDomain = resolveEffectiveCustomDomain(env, stored).customDomain;
  if (customDomain) {
    const derived = suggestMailDomainFromAppDomain(customDomain);
    if (derived) return derived;
  }

  if (requestUrl) {
    try {
      const host = new URL(requestUrl).hostname.toLowerCase().replace(/\.$/, '');
      if (host && host !== 'pages.dev' && !host.endsWith('.pages.dev')) {
        return suggestMailDomainFromAppDomain(host);
      }
    } catch {
      return null;
    }
  }
  return null;
}

export interface RequestAppContext {
  currentOrigin: string;
  currentHost: string;
  expectedOrigin: string;
  expectedRpId: string;
  onWorkersDev: boolean;
  activeOnCurrentHost: boolean;
}

/**
 * Derive request origin and WebAuthn RP context from the actual incoming request URL.
 *
 * - When accessed via the bound custom domain, `activeOnCurrentHost` is true and
 *   WebAuthn RP ID / expected origin bind cleanly to that custom domain.
 * - When accessed via `*.workers.dev` (or localhost), it continues using the
 *   current request origin so the owner is never locked out during domain cutover.
 */
export function resolveRequestAppContext(
  requestUrl: string,
  customDomain: string | null,
): RequestAppContext {
  const url = new URL(requestUrl);
  const currentHost = url.hostname.toLowerCase().replace(/\.$/, '');
  const currentOrigin = url.origin;
  const activeOnCurrentHost = Boolean(customDomain && currentHost === customDomain);
  return {
    currentOrigin,
    currentHost,
    expectedOrigin: currentOrigin,
    expectedRpId: currentHost,
    onWorkersDev: isWorkersDevHost(currentHost),
    activeOnCurrentHost,
  };
}
