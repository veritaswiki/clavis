import type { MemorySpacePermission, OidcFederatedClaimsDTO } from '@clavis/shared';

export const DEFAULT_OIDC_SCOPES = ['openid', 'email', 'profile'] as const;
export const FEDERATED_OIDC_SCOPES = ['memory', 'cardo'] as const;
export const SUPPORTED_OIDC_SCOPES = [
  ...DEFAULT_OIDC_SCOPES,
  ...FEDERATED_OIDC_SCOPES,
] as const;

export const MEMORY_SPACE_PERMISSIONS: readonly MemorySpacePermission[] = [
  'read',
  'write',
  'transition',
  'admin',
] as const;

const ALLOWED_CLAIM_KEYS = new Set(['memorySpaces', 'memoryPerms', 'cardoRoles']);
const MEMORY_PERM_SET = new Set<string>(MEMORY_SPACE_PERMISSIONS);
const SPACE_SLUG_RE = /^[a-z0-9][a-z0-9_-]{0,63}$/;
const ROLE_SLUG_RE = /^[a-z0-9][a-z0-9_-]{0,31}$/;
const MAX_MEMORY_SPACES = 32;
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

function parseMemoryPerms(
  raw: unknown,
): { ok: true; values?: MemorySpacePermission[] } | { ok: false; message: string } {
  if (raw === undefined) return { ok: true };
  if (!Array.isArray(raw)) {
    return { ok: false, message: 'memoryPerms must be an array of permissions' };
  }
  const deduped: MemorySpacePermission[] = [];
  for (const item of raw) {
    if (typeof item !== 'string' || !MEMORY_PERM_SET.has(item)) {
      return {
        ok: false,
        message: `Unsupported memoryPerms value (allowed: ${MEMORY_SPACE_PERMISSIONS.join(', ')})`,
      };
    }
    const perm = item as MemorySpacePermission;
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
  const spaces = parseSlugArray(obj.memorySpaces, 'memorySpaces', SPACE_SLUG_RE, MAX_MEMORY_SPACES);
  if (!spaces.ok) return { ok: false, code: 'invalid_federated_claims', message: spaces.message };

  const perms = parseMemoryPerms(obj.memoryPerms);
  if (!perms.ok) return { ok: false, code: 'invalid_federated_claims', message: perms.message };

  const roles = parseSlugArray(obj.cardoRoles, 'cardoRoles', ROLE_SLUG_RE, MAX_CARDO_ROLES);
  if (!roles.ok) return { ok: false, code: 'invalid_federated_claims', message: roles.message };

  if (perms.values && !spaces.values) {
    return {
      ok: false,
      code: 'invalid_federated_claims',
      message: 'memoryPerms requires at least one explicit memorySpaces entry',
    };
  }

  const normalized: OidcFederatedClaimsDTO = {};
  if (spaces.values) normalized.memorySpaces = spaces.values;
  if (perms.values) normalized.memoryPerms = perms.values;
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

  if ((parsed.claims.memorySpaces || parsed.claims.memoryPerms) && !allowedScopes.includes('memory')) {
    return {
      ok: false,
      code: 'invalid_scope',
      message: 'memory scope must be explicitly enabled in allowedScopes to configure memory space claims',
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

export function projectFederatedClaims(
  scopes: readonly string[],
  clientClaims: OidcFederatedClaimsDTO | null,
  requestedOverride?: unknown,
): ClaimsValidationResult {
  const scopeSet = new Set(scopes);
  const permitted: OidcFederatedClaimsDTO = {};

  if (scopeSet.has('memory') && clientClaims?.memorySpaces?.length) {
    permitted.memorySpaces = [...clientClaims.memorySpaces];
    if (clientClaims.memoryPerms?.length) {
      permitted.memoryPerms = [...clientClaims.memoryPerms];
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

  if (override.memorySpaces) {
    const allowed = new Set(permitted.memorySpaces ?? []);
    if (!scopeSet.has('memory') || override.memorySpaces.some((s) => !allowed.has(s))) {
      return {
        ok: false,
        code: 'claim_escalation_denied',
        message: 'Requested memorySpaces exceed client-authorized scope or spaces',
      };
    }
    narrowed.memorySpaces = override.memorySpaces;
  }

  if (override.memoryPerms) {
    const allowed = new Set(permitted.memoryPerms ?? []);
    if (!scopeSet.has('memory') || override.memoryPerms.some((p) => !allowed.has(p))) {
      return {
        ok: false,
        code: 'claim_escalation_denied',
        message: 'Requested memoryPerms exceed client-authorized permissions',
      };
    }
    narrowed.memoryPerms = override.memoryPerms;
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

export function applyFederatedClaimsToPayload(
  target: Record<string, unknown>,
  scopes: readonly string[],
  projected: OidcFederatedClaimsDTO | null,
): void {
  if (!projected) return;
  const scopeSet = new Set(scopes);
  if (scopeSet.has('memory') && projected.memorySpaces?.length) {
    target.memory_spaces = projected.memorySpaces;
    if (projected.memoryPerms?.length) {
      target.memory_perms = projected.memoryPerms;
    }
  }
  if (scopeSet.has('cardo') && projected.cardoRoles?.length) {
    target.cardo_roles = projected.cardoRoles;
  }
}
