import {
  DEFAULT_JIT_LEASE_TTL_SECONDS,
  type ApiPermissionTier,
  type ConnectorFamily,
  type MailPermissionTier,
  type PermissionRuleDTO,
  type SemanticPermissionTier,
} from './types';

export function httpMethodToToolName(method: string): 'http.get' | 'http.post' | 'http.write' {
  const upper = method.trim().toUpperCase();
  if (upper === 'GET' || upper === 'HEAD' || upper === 'OPTIONS') return 'http.get';
  if (upper === 'POST') return 'http.post';
  return 'http.write';
}

export type ToolOperationKind = 'read' | 'draft' | 'manage' | 'write' | 'lease';

export function classifyToolOperation(toolName: string, httpMethod?: string): ToolOperationKind {
  if (toolName === 'jit.lease') return 'lease';
  if (httpMethod !== undefined) {
    const upper = httpMethod.trim().toUpperCase();
    if (upper !== 'GET' && upper !== 'HEAD' && upper !== 'OPTIONS' && upper !== 'INTERNAL') {
      return 'write';
    }
  }
  if (toolName === 'credential.probe' || toolName === 'mail.read') return 'read';
  if (toolName === 'mail.draft') return 'draft';
  if (toolName === 'mail.manage') return 'manage';
  if (toolName === 'mail.send') return 'write';
  const method = (httpMethod ?? 'GET').toUpperCase();
  if (method === 'GET' || method === 'HEAD' || method === 'OPTIONS') return 'read';
  return 'write';
}

export function resolveEffectiveRule(
  rules: readonly PermissionRuleDTO[],
  input: {
    agentId: string;
    credentialId: string | null;
    groupName: string;
    connectorFamily: ConnectorFamily;
    defaultTier: ApiPermissionTier;
  },
): {
  tier: SemanticPermissionTier;
  allowJitLease: boolean;
  maxLeaseTtlSeconds: number;
  matchedBy: 'credential' | 'group' | 'wildcard' | 'default';
} {
  const agentRules = rules.filter(
    (r) => r.agentId === input.agentId && r.connectorFamily === input.connectorFamily,
  );
  const byCredential = input.credentialId
    ? agentRules.find((r) => r.targetKind === 'credential' && r.targetPattern === input.credentialId)
    : undefined;
  if (byCredential) {
    return {
      tier: byCredential.tier,
      allowJitLease: byCredential.allowJitLease,
      maxLeaseTtlSeconds: byCredential.maxLeaseTtlSeconds,
      matchedBy: 'credential',
    };
  }
  const normalizedGroup = input.groupName.trim().toLowerCase();
  const byGroup = agentRules.find(
    (r) =>
      r.targetKind === 'group' &&
      (r.targetPattern.toLowerCase() === `group:${normalizedGroup}` ||
        r.targetPattern.toLowerCase() === normalizedGroup),
  );
  if (byGroup) {
    return {
      tier: byGroup.tier,
      allowJitLease: byGroup.allowJitLease,
      maxLeaseTtlSeconds: byGroup.maxLeaseTtlSeconds,
      matchedBy: 'group',
    };
  }
  const byWildcard = agentRules.find((r) => r.targetKind === 'wildcard' && r.targetPattern === '*');
  if (byWildcard) {
    return {
      tier: byWildcard.tier,
      allowJitLease: byWildcard.allowJitLease,
      maxLeaseTtlSeconds: byWildcard.maxLeaseTtlSeconds,
      matchedBy: 'wildcard',
    };
  }
  return {
    tier: input.defaultTier,
    allowJitLease: false,
    maxLeaseTtlSeconds: DEFAULT_JIT_LEASE_TTL_SECONDS,
    matchedBy: 'default',
  };
}

export type PermissionDecision =
  | { decision: 'allow' }
  | { decision: 'confirm'; reason: string }
  | { decision: 'deny'; reason: string };

export function evaluatePermissionTier(input: {
  connectorFamily: ConnectorFamily;
  tier: SemanticPermissionTier;
  operation: ToolOperationKind;
  allowJitLease: boolean;
  hasActiveTrustWindow: boolean;
}): PermissionDecision {
  if (input.operation === 'lease') {
    if (!input.allowJitLease || input.tier === 'off' || input.tier === 'read') {
      return {
        decision: 'deny',
        reason:
          input.tier === 'read'
            ? 'JIT leases cannot be issued under Read-only tier; upgrade to Touch ID (Confirm) or Full'
            : 'JIT lease is disabled for this service and agent rule',
      };
    }
    if (input.tier === 'confirm' && !input.hasActiveTrustWindow) {
      return {
        decision: 'confirm',
        reason: 'Touch ID / Face ID confirmation required to issue a temporary JIT lease',
      };
    }
    if (input.tier === 'full' || input.tier === 'read_write' || input.tier === 'confirm') {
      return { decision: 'allow' };
    }
    return { decision: 'deny', reason: `JIT lease is not permitted under tier "${input.tier}"` };
  }

  if (input.connectorFamily === 'mail') {
    const rank: Record<MailPermissionTier, number> = {
      off: 0,
      read: 1,
      draft: 2,
      manage: 3,
      read_write: 4,
    };
    const required: Record<Exclude<ToolOperationKind, 'lease'>, number> = {
      read: 1,
      draft: 2,
      manage: 3,
      write: 4,
    };
    const tierRank = rank[input.tier as MailPermissionTier] ?? 0;
    if (tierRank === 0) {
      return { decision: 'deny', reason: 'Mail connector is turned Off for this AI agent' };
    }
    const need = required[input.operation];
    if (tierRank >= need) return { decision: 'allow' };
    return {
      decision: 'deny',
      reason: `Mail tier "${input.tier}" does not permit "${input.operation}" operations`,
    };
  }

  // API / Infrastructure connector family
  switch (input.tier) {
    case 'off':
      return { decision: 'deny', reason: 'Connector is turned Off for this AI agent' };
    case 'read':
      if (input.operation === 'read') return { decision: 'allow' };
      return {
        decision: 'deny',
        reason: 'This agent only has Read permission for this service',
      };
    case 'confirm':
      if (input.hasActiveTrustWindow) return { decision: 'allow' };
      return {
        decision: 'confirm',
        reason: 'Touch ID / Face ID confirmation required by semantic tier',
      };
    case 'full':
    case 'read_write':
      return { decision: 'allow' };
    default:
      return { decision: 'deny', reason: `Unsupported permission tier "${input.tier}"` };
  }
}
