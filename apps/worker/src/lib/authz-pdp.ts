import type { MiddlewareHandler } from 'hono';
import { nonEmptyEvery, nonEmptySome } from '@clavis/shared';
import {
  ClavisAuthZError,
  makeAuthZPolicyLayer,
  type AuthZDecision,
  type AuthZRequest,
} from '@clavis/shared/effect';
import type { AppEnv, AuthContext } from '../env';
import { apiError, unauthorized } from './http';

/**
 * Formal AuthN Principal vs AuthZ Policy Decision Point (PDP) boundary (#10)
 * backed by `@clavis/shared/effect` (`ClavisAuthZPolicy`) and vacuous-truth
 * guards (`nonEmptyEvery` / `nonEmptySome`).
 */

export type ClavisRole = 'owner' | 'extension' | 'agent' | 'anonymous';

export interface AuthNPrincipal {
  readonly principalId: string;
  readonly kind: AuthContext['kind'];
  readonly scope: AuthContext['scope'];
  readonly roles: readonly ClavisRole[];
  readonly tokenId: string;
}

export function principalFromAuthContext(auth: AuthContext | undefined | null): AuthNPrincipal | null {
  if (!auth || !auth.tokenId) return null;
  const roles: ClavisRole[] = auth.scope === 'web' ? ['owner'] : ['extension'];
  return {
    principalId: `${auth.kind}:${auth.tokenId}`,
    kind: auth.kind,
    scope: auth.scope,
    roles,
    tokenId: auth.tokenId,
  };
}

export interface PolicyRule {
  readonly action: string;
  readonly resourcePrefix: string;
  readonly requiredRoles: readonly ClavisRole[];
  /** When true, principal must hold EVERY role in `requiredRoles`; otherwise ANY role. */
  readonly requireAllRoles?: boolean;
}

export const DEFAULT_WORKER_AUTHZ_RULES: readonly PolicyRule[] = Object.freeze([
  { action: 'security:read', resourcePrefix: 'security', requiredRoles: ['owner'] },
  { action: 'security:write', resourcePrefix: 'security', requiredRoles: ['owner'] },
  { action: 'flags:read', resourcePrefix: 'flags', requiredRoles: ['owner'] },
  { action: 'flags:write', resourcePrefix: 'flags', requiredRoles: ['owner'] },
  { action: 'audit:read', resourcePrefix: 'audit', requiredRoles: ['owner'] },
  { action: 'audit:verify', resourcePrefix: 'audit', requiredRoles: ['owner'] },
  { action: 'vault:read', resourcePrefix: 'vault', requiredRoles: ['owner', 'extension'] },
  { action: 'vault:write', resourcePrefix: 'vault', requiredRoles: ['owner', 'extension'] },
  { action: 'identities:read', resourcePrefix: 'identities', requiredRoles: ['owner', 'extension'] },
  { action: 'identities:write', resourcePrefix: 'identities', requiredRoles: ['owner', 'extension'] },
  { action: 'gateway:admin', resourcePrefix: 'gateway', requiredRoles: ['owner'] },
]);

/**
 * Pure Policy Decision Point (PDP) evaluator with explicit vacuous-truth guards:
 * - Empty `roles` or empty `requiredRoles` ALWAYS denies (never vacuously passes).
 * - Returns structured machine-readable deny reasons.
 */
export function evaluateWorkerAuthZ(
  request: AuthZRequest,
  rules: readonly PolicyRule[] = DEFAULT_WORKER_AUTHZ_RULES,
): AuthZDecision {
  if (!request.principalId || request.principalId.trim().length === 0) {
    return { allowed: false, reason: 'unauthenticated' };
  }
  if (request.roles.length === 0) {
    return { allowed: false, reason: 'empty_roles' };
  }

  const matchingRules = rules.filter(
    (rule) =>
      rule.action === request.action &&
      (request.resource === rule.resourcePrefix ||
        request.resource.startsWith(`${rule.resourcePrefix}:`) ||
        request.resource.startsWith(`${rule.resourcePrefix}/`)),
  );

  if (matchingRules.length === 0) {
    return { allowed: false, reason: 'no_matching_policy_rule' };
  }

  const roleSet = new Set(request.roles);
  const permitted = nonEmptySome(matchingRules, (rule) => {
    if (rule.requiredRoles.length === 0) return false;
    return rule.requireAllRoles
      ? nonEmptyEvery(rule.requiredRoles, (r) => roleSet.has(r))
      : nonEmptySome(rule.requiredRoles, (r) => roleSet.has(r));
  });

  if (!permitted) {
    return {
      allowed: false,
      reason: request.roles.includes('extension') ? 'web_scope_required' : 'missing_required_role',
    };
  }

  return { allowed: true, reason: 'policy_granted' };
}

/** Build an Effect-TS `ClavisAuthZPolicy` Layer backed by `evaluateWorkerAuthZ`. */
export function makeWorkerAuthZLayer(rules: readonly PolicyRule[] = DEFAULT_WORKER_AUTHZ_RULES) {
  return makeAuthZPolicyLayer((req) => evaluateWorkerAuthZ(req, rules));
}

/** Assert authorization synchronously and throw a typed `ClavisAuthZError` on deny. */
export function assertWorkerAuthZ(
  request: AuthZRequest,
  rules: readonly PolicyRule[] = DEFAULT_WORKER_AUTHZ_RULES,
): void {
  const decision = evaluateWorkerAuthZ(request, rules);
  if (!decision.allowed) {
    throw new ClavisAuthZError({
      message: `Access denied for "${request.action}" on "${request.resource}": ${decision.reason}`,
      action: request.action,
      resource: request.resource,
      reason: decision.reason,
    });
  }
}

/**
 * Hono AuthZ middleware enforcing `evaluateWorkerAuthZ` after AuthN (`requireAuth`).
 * Returns structured 403 deny reasons without conflating AuthN and AuthZ.
 */
export function requireAuthZ(
  action: string,
  resource: string,
  rules: readonly PolicyRule[] = DEFAULT_WORKER_AUTHZ_RULES,
): MiddlewareHandler<AppEnv> {
  return async (c, next) => {
    const principal = principalFromAuthContext(c.get('auth'));
    if (!principal) {
      return unauthorized(c);
    }
    const decision = evaluateWorkerAuthZ(
      {
        principalId: principal.principalId,
        roles: principal.roles,
        action,
        resource,
      },
      rules,
    );
    if (!decision.allowed) {
      return apiError(c, 403, 'forbidden', `Access denied (${decision.reason})`, {
        action,
        resource,
        reason: decision.reason,
      });
    }
    await next();
  };
}
