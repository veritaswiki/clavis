import type { NormaSpacePermission, OidcFederatedClaimsDTO } from '@clavis/shared';

/**
 * Fail-closed OIDC optional federated claim projection (`norma` / `cardo`).
 * Default clients never receive ecosystem federation scopes or claims unless
 * explicitly configured by the owner and explicitly requested via `scope`.
 */

export const DEFAULT_OIDC_SCOPES = ['openid', 'email', 'profile'] as const;
export const FEDERATED_OIDC_SCOPES = ['norma', 'cardo'] as const;
export const SUPPORTED_OIDC_SCOPES = [
  ...DEFAULT_OIDC_SCOPES,
  ...FEDERATED_OIDC_SCOPES,
] as const;

export const NORMA_SPACE_PERMISSIONS: readonly NormaSpacePermission[] = [
  'read',
  'write',
  'transition',
  'admin',
] as const;

const ALLOWED_CLAIM_KEYS = new Set(['normaSpaces', 'normaPerms', 'cardoRoles']);
const NORMA_PERM_SET = new Set<string>(NORMA_SPACE_PERMISSIONS);
const SPACE_SLUG_RE = /^[a-z0-9][a-z0-9_-]{0,63}$/;
const ROLE_SLUG_RE = /^[a-z0-9][a-z0-9_-]{0,31}$/;
const MAX_NORMA_SPACES = 32;
const MAX_CARDO_ROLES = 16;

export type ClaimsValidationResult =
  | { ok: true; claims: OidcFederatedClaimsDTO | null }
  | { ok: false; code: string; message: string };

function parseSlugArray(
  raw: unknown,
  field: string,
  pattern: RegExp,
  maxItems: number,
): { ok: true; values?: string[] } | { ok: false; message: string } {
  if (raw === undefined) return { ok: true };
  if (!Array.isArray(raw)) {
    return { ok: false, message: `${field} must be an array of strings` };
  }
  if (raw.length > maxItems) {
    return { ok: false, message: `${field} exceeds maximum of ${maxItems} entries` };
  }
  const deduped: string[] = [];
  for (const item of raw) {
    if (typeof item !== 'string' || !pattern.test(item)) {
      return {
        ok: false,
        message: `${field} contains an invalid identifier (wildcards and unsafe characters are forbidden)`,
      };
    }
    if (!deduped.includes(item)) deduped.push(item);
  }
  return { ok: true, values: deduped.length > 0 ? deduped : undefined };
}

function parseNormaPerms(
  raw: unknown,
): { ok: true; values?: NormaSpacePermission[] } | { ok: false; message: string } {
  if (raw === undefined) return { ok: true };
  if (!Array.isArray(raw)) {
    return { ok: false, message: 'normaPerms must be an array of permissions' };
  }
  const deduped: NormaSpacePermission[] = [];
  for (const item of raw) {
    if (typeof item !== 'string' || !NORMA_PERM_SET.has(item)) {
      return {
        ok: false,
        message: `Unsupported normaPerms value (allowed: ${NORMA_SPACE_PERMISSIONS.join(', ')})`,
      };
    }
    const perm = item as NormaSpacePermission;
    if (!deduped.includes(perm)) deduped.push(perm);
  }
  return { ok: true, values: deduped.length > 0 ? deduped : undefined };
}

function parseClaimsObject(raw: unknown): ClaimsValidationResult {
  if (raw === undefined || raw === null) return { ok: true, claims: null };
  if (typeof raw !== 'object' || Array.isArray(raw)) {
    return { ok: false, code: 'invalid_federated_claims', message: 'federatedClaims must be an object' };
  }
  const obj = raw as Record<string, unknown>;
  for (const key of Object.keys(obj)) {
    if (!ALLOWED_CLAIM_KEYS.has(key)) {
      return {
        ok: false,
        code: 'invalid_federated_claims',
        message: `Unsupported federatedClaims key: ${key}`,
      };
    }
  }
  const spaces = parseSlugArray(obj.normaSpaces, 'normaSpaces', SPACE_SLUG_RE, MAX_NORMA_SPACES);
  if (!spaces.ok) return { ok: false, code: 'invalid_federated_claims', message: spaces.message };

  const perms = parseNormaPerms(obj.normaPerms);
  if (!perms.ok) return { ok: false, code: 'invalid_federated_claims', message: perms.message };

  const roles = parseSlugArray(obj.cardoRoles, 'cardoRoles', ROLE_SLUG_RE, MAX_CARDO_ROLES);
  if (!roles.ok) return { ok: false, code: 'invalid_federated_claims', message: roles.message };

  if (perms.values && !spaces.values) {
    return {
      ok: false,
      code: 'invalid_federated_claims',
      message: 'normaPerms requires at least one explicit normaSpaces entry',
    };
  }

  const normalized: OidcFederatedClaimsDTO = {};
  if (spaces.values) normalized.normaSpaces = spaces.values;
  if (perms.values) normalized.normaPerms = perms.values;
  if (roles.values) normalized.cardoRoles = roles.values;

  return {
    ok: true,
    claims: Object.keys(normalized).length > 0 ? normalized : null,
  };
}

export function validateClientFederatedClaims(
  raw: unknown,
  allowedScopes: readonly string[],
): ClaimsValidationResult {
  const parsed = parseClaimsObject(raw);
  if (!parsed.ok || !parsed.claims) return parsed;

  if ((parsed.claims.normaSpaces || parsed.claims.normaPerms) && !allowedScopes.includes('norma')) {
    return {
      ok: false,
      code: 'invalid_scope',
      message: 'norma scope must be explicitly enabled in allowedScopes to configure Norma claims',
    };
  }
  if (parsed.claims.cardoRoles && !allowedScopes.includes('cardo')) {
    return {
      ok: false,
      code: 'invalid_scope',
      message: 'cardo scope must be explicitly enabled in allowedScopes to configure Cardo claims',
    };
  }
  return parsed;
}

export function parseStoredFederatedClaims(
  json: string | null | undefined,
): OidcFederatedClaimsDTO | null {
  if (!json) return null;
  try {
    const parsed = parseClaimsObject(JSON.parse(json));
    return parsed.ok ? parsed.claims : null;
  } catch {
    return null;
  }
}

/**
 * Computes fail-closed scope-pruned federated claims for an authorization/token.
 * If an optional owner narrowing override is provided, any claim value outside
 * the client's scope-permitted set is rejected with `claim_escalation_denied`.
 */
export function projectFederatedClaims(
  scopes: readonly string[],
  clientClaims: OidcFederatedClaimsDTO | null,
  requestedOverride?: unknown,
): ClaimsValidationResult {
  const scopeSet = new Set(scopes);
  const permitted: OidcFederatedClaimsDTO = {};

  if (scopeSet.has('norma') && clientClaims?.normaSpaces?.length) {
    permitted.normaSpaces = [...clientClaims.normaSpaces];
    if (clientClaims.normaPerms?.length) {
      permitted.normaPerms = [...clientClaims.normaPerms];
    }
  }
  if (scopeSet.has('cardo') && clientClaims?.cardoRoles?.length) {
    permitted.cardoRoles = [...clientClaims.cardoRoles];
  }

  if (requestedOverride === undefined || requestedOverride === null) {
    return {
      ok: true,
      claims: Object.keys(permitted).length > 0 ? permitted : null,
    };
  }

  const parsedOverride = parseClaimsObject(requestedOverride);
  if (!parsedOverride.ok) return parsedOverride;
  if (!parsedOverride.claims) return { ok: true, claims: null };

  const narrowed: OidcFederatedClaimsDTO = {};
  const override = parsedOverride.claims;

  if (override.normaSpaces) {
    const allowed = new Set(permitted.normaSpaces ?? []);
    if (!scopeSet.has('norma') || override.normaSpaces.some((s) => !allowed.has(s))) {
      return {
        ok: false,
        code: 'claim_escalation_denied',
        message: 'Requested normaSpaces exceed client-authorized scope or spaces',
      };
    }
    narrowed.normaSpaces = override.normaSpaces;
  }

  if (override.normaPerms) {
    const allowed = new Set(permitted.normaPerms ?? []);
    if (!scopeSet.has('norma') || override.normaPerms.some((p) => !allowed.has(p))) {
      return {
        ok: false,
        code: 'claim_escalation_denied',
        message: 'Requested normaPerms exceed client-authorized permissions',
      };
    }
    narrowed.normaPerms = override.normaPerms;
  }

  if (override.cardoRoles) {
    const allowed = new Set(permitted.cardoRoles ?? []);
    if (!scopeSet.has('cardo') || override.cardoRoles.some((r) => !allowed.has(r))) {
      return {
        ok: false,
        code: 'claim_escalation_denied',
        message: 'Requested cardoRoles exceed client-authorized scope or roles',
      };
    }
    narrowed.cardoRoles = override.cardoRoles;
  }

  return {
    ok: true,
    claims: Object.keys(narrowed).length > 0 ? narrowed : null,
  };
}

/**
 * Defense-in-depth projection onto JWT (`id_token`) and `/oauth/userinfo` payloads.
 */
export function applyFederatedClaimsToPayload(
  target: Record<string, unknown>,
  scopes: readonly string[],
  projected: OidcFederatedClaimsDTO | null,
): void {
  if (!projected) return;
  const scopeSet = new Set(scopes);
  if (scopeSet.has('norma') && projected.normaSpaces?.length) {
    target.norma_spaces = projected.normaSpaces;
    if (projected.normaPerms?.length) {
      target.norma_perms = projected.normaPerms;
    }
  }
  if (scopeSet.has('cardo') && projected.cardoRoles?.length) {
    target.cardo_roles = projected.cardoRoles;
  }
}
