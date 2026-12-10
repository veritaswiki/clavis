import type { Context } from 'hono';
import {
  parseSiteOrigin,
  type AddyAliasDTO,
  type IdentityDTO,
  type SimpleLoginAliasDTO,
} from '@clavis/shared';
import type { AppEnv, Env } from '../env';
import { getAccountStub } from './account';
import { DOError, doRpc } from './do';
import { resolveEffectiveMailDomain } from './domain';
import { provisionIdentity } from './effects';
import { ApiError, extractBearerToken } from './http';
import { generateAliasLocalPart } from './ids';

export type AliasCompatProtocol = 'simplelogin' | 'addy';

type AccountStub = ReturnType<typeof getAccountStub>;

interface DoErrorFields {
  ok: boolean;
  status?: number;
  code?: string;
  error?: string;
}

export function accountRpc<T>(
  env: Env,
  op: string,
  fn: (stub: AccountStub) => Promise<T>,
): Promise<T> {
  return doRpc(`account.${op}`, () => fn(getAccountStub(env)));
}

export function assertDoOk(res: DoErrorFields, code: string, message: string): void {
  if (!res.ok) {
    throw new DOError(res.status ?? 400, res.code ?? code, res.error ?? message);
  }
}

export function unwrapDoValue<V>(
  res: DoErrorFields,
  value: V | null | undefined,
  code: string,
  message: string,
): V {
  if (!res.ok || value == null) {
    throw new DOError(res.status ?? 400, res.code ?? code, res.error ?? message);
  }
  return value;
}

export function requireParamId(id: string | undefined, code: string, message: string): string {
  if (!id || id.length > 80) {
    throw new ApiError(400, code, message);
  }
  return id;
}

export function trimmedText(value: unknown, maxLen?: number): string | null {
  if (typeof value !== 'string') return null;
  const trimmed = value.trim();
  if (!trimmed) return null;
  return maxLen !== undefined ? trimmed.slice(0, maxLen) : trimmed;
}

export function sanitizeAliasPrefix(prefix: string | null | undefined): string {
  if (typeof prefix !== 'string') return '';
  return prefix
    .toLowerCase()
    .replace(/[^a-z0-9._-]/g, '')
    .replace(/^\.+|\.+$/g, '')
    .slice(0, 24);
}

export function resolveAliasGenToken(
  protocol: AliasCompatProtocol,
  authHeader: string | undefined,
  slHeader: string | undefined,
): string | null {
  const bearer = extractBearerToken(authHeader);
  const slToken = slHeader?.trim() || null;
  return protocol === 'simplelogin' ? slToken || bearer : bearer || slToken;
}

export async function requireAliasGenKey(
  c: Context<AppEnv>,
  protocol: AliasCompatProtocol,
): Promise<{ id: string; label: string }> {
  const token = resolveAliasGenToken(
    protocol,
    c.req.header('authorization'),
    c.req.header('authentication'),
  );
  if (!token) {
    throw new ApiError(401, 'unauthorized', 'A scoped Clavis alias_gen API key is required');
  }
  const res = await accountRpc(c.env, 'validateAliasKey', (s) => s.validateAliasKeyRpc(token));
  if (!res.valid || !res.id || res.scope !== 'alias_gen') {
    throw new ApiError(401, 'unauthorized', 'Alias API key is invalid, revoked, or expired');
  }
  return { id: res.id, label: res.label ?? 'Alias client' };
}

export async function createOrReuseCompatIdentity(
  env: Env,
  input: {
    siteHint: string;
    labelHint: string | null;
    customPrefix?: string | null;
    actor: string;
    ip: string;
  },
): Promise<IdentityDTO> {
  const state = await accountRpc(env, 'getAccountState', (s) => s.getAccountStateRpc());
  const domain = resolveEffectiveMailDomain(env, state.domain);
  if (!domain) {
    throw new ApiError(
      400,
      'domain_not_configured',
      'Configure your Clavis email domain before creating aliases',
    );
  }

  const parsed = parseSiteOrigin(input.siteHint);
  const site = parsed.ok
    ? parsed.value
    : {
        origin: `https://alias-${crypto.randomUUID().slice(0, 8)}.${domain}`,
        site: domain,
        registrableDomain: domain,
        label: input.labelHint || 'Mobile alias',
      };

  if (parsed.ok) {
    const existing = await accountRpc(env, 'lookupIdentity', (s) =>
      s.lookupIdentityRpc(site.origin, site.registrableDomain),
    );
    if (
      existing.ok &&
      existing.match === 'exact' &&
      existing.identity &&
      existing.identity.status === 'active'
    ) {
      return existing.identity;
    }
  }

  const sanitizedPrefix = sanitizeAliasPrefix(input.customPrefix);
  const baseSlug = sanitizedPrefix || site.site;
  let lastOrigin = site.origin;

  return provisionIdentity(env, {
    retryOnIdentityExists: true,
    audit: { actor: input.actor, ip: input.ip, detail: { via: 'alias_compat' } },
    buildAttempt: (attempt, lastConflict) => {
      if (lastConflict === 'identity_exists') {
        lastOrigin = `https://alias-${crypto.randomUUID().slice(0, 8)}.${site.registrableDomain}`;
      }
      const localPart =
        sanitizedPrefix && attempt === 0
          ? `${sanitizedPrefix}.${generateAliasLocalPart(site.site).split('.').pop()}`
          : generateAliasLocalPart(baseSlug);
      return {
        id: crypto.randomUUID(),
        label: (input.labelHint || site.label || 'Alias').slice(0, 60),
        site: site.site,
        origin: lastOrigin,
        registrableDomain: site.registrableDomain,
        alias: `${localPart}@${domain}`,
        aliasLocalPart: localPart,
      };
    },
  });
}

export function toSimpleLoginAlias(identity: IdentityDTO): SimpleLoginAliasDTO {
  const parsedMs = Date.parse(identity.createdAt);
  const createdMs = Number.isFinite(parsedMs) ? parsedMs : Date.now();
  return {
    id: identity.id,
    email: identity.alias,
    enabled: identity.status === 'active',
    note: identity.label,
    creation_timestamp: Math.floor(createdMs / 1000),
    creation_date: identity.createdAt,
    nb_forward: identity.messageCount,
    nb_block: 0,
    nb_reply: 0,
    pinned: false,
    support_pgp: false,
  };
}

export function toAddyAlias(identity: IdentityDTO): AddyAliasDTO {
  const atIndex = identity.alias.indexOf('@');
  const localPart = atIndex >= 0 ? identity.alias.slice(0, atIndex) : identity.alias;
  const domain = atIndex >= 0 ? identity.alias.slice(atIndex + 1) : '';
  return {
    id: identity.id,
    email: identity.alias,
    domain,
    local_part: localPart,
    description: identity.label,
    active: identity.status === 'active',
    emails_forwarded: identity.messageCount,
    emails_blocked: 0,
    emails_replied: 0,
    emails_sent: 0,
    created_at: identity.createdAt,
    updated_at: identity.updatedAt,
  };
}

export function extractHostFromNote(note: string | null | undefined): string | null {
  if (typeof note !== 'string' || !note) return null;
  const match = /\b([a-z0-9-]+(?:\.[a-z0-9-]+)+)\b/i.exec(note.slice(0, 512));
  return match ? match[1] : null;
}
