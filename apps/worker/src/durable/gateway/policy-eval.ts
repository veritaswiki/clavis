import {
  classifyToolOperation,
  evaluatePermissionTier,
  resolveEffectiveRule,
  validateUpstreamTarget,
  type ConnectorFamily,
  type PermissionRuleDTO,
} from '@clavis/shared';
import type {
  AgentPrincipal,
  ApprovalRow,
  CapabilityRow,
  CredentialRow,
  TrustWindowRow,
} from './types';

export interface AuthorizeInput {
  principal: AgentPrincipal;
  credentialId?: string;
  service?: string;
  connectorFamily?: ConnectorFamily;
  toolName: string;
  httpMethod?: string;
  targetUrl?: string | null;
  allowLocalhostHttp?: boolean;
  actionSummary: string;
  scopeDigest?: string | null;
  targetHost?: string | null;
  approvalId?: string | null;
  costEstimateUsd?: number;
  needSecret?: boolean;
}

export interface PolicyRefusal {
  ok: false;
  reason: string;
  status?: number;
  credentialId?: string | null;
  httpMethod?: string | null;
  stoppedForToday?: boolean;
}

export type PolicyCheckResult<T = object> =
  | ({ ok: true } & T)
  | PolicyRefusal;

export function checkCredentialOwnership(
  cred: CredentialRow | null,
  serviceName: string,
  principal: AgentPrincipal,
): PolicyCheckResult {
  if (!cred) {
    return {
      ok: false,
      reason: `Service credential "${serviceName}" not found`,
      status: 404,
      credentialId: null,
    };
  }
  if (cred.status !== 'active') {
    return { ok: false, reason: `Credential "${cred.label}" is ${cred.status}` };
  }
  if (cred.owner_mode === 'human') {
    return {
      ok: false,
      reason: 'Credential is assigned to Human-only ownership; AI access is blocked',
    };
  }
  if (
    cred.owner_mode === 'agent' &&
    (principal.kind !== 'agent' ||
      (cred.assigned_agent_id !== null && cred.assigned_agent_id !== principal.id))
  ) {
    return {
      ok: false,
      reason: 'Credential is assigned exclusively to a specific AI agent',
    };
  }
  return { ok: true };
}

export function checkCapabilityScope(
  capRow: CapabilityRow | null,
  cred: CredentialRow | null,
  connectorFamily: ConnectorFamily,
  toolName: string,
  today: string,
  nowMs: number,
): PolicyCheckResult {
  if (connectorFamily === 'mail') {
    return {
      ok: false,
      reason: 'Scoped Capability Tokens cannot access Clavis Mail',
      status: 403,
      credentialId: null,
    };
  }
  if (toolName === 'jit.lease') {
    return {
      ok: false,
      reason: 'Scoped Capability Tokens grant proxy invocation only, never JIT leases',
    };
  }
  const capExpiresMs = capRow ? Date.parse(capRow.expires_at) : Number.NaN;
  if (!capRow || capRow.revoked_at || !Number.isFinite(capExpiresMs) || capExpiresMs <= nowMs) {
    return { ok: false, reason: 'Capability token is revoked or expired' };
  }
  const allowedCredIds = JSON.parse(capRow.credential_ids_json) as string[];
  const allowedTools = JSON.parse(capRow.allowed_tools_json) as string[];
  if (!cred || !allowedCredIds.includes(cred.id)) {
    return { ok: false, reason: 'Capability token is not scoped to this credential' };
  }
  if (!allowedTools.includes(toolName)) {
    return { ok: false, reason: `Capability token does not allow tool "${toolName}"` };
  }
  const freshCallsToday = capRow.usage_date_utc === today ? capRow.calls_today : 0;
  if (freshCallsToday >= capRow.daily_call_limit) {
    return {
      ok: false,
      reason: 'Capability token daily call limit reached (Stopped for today)',
      status: 429,
      stoppedForToday: true,
    };
  }
  return { ok: true };
}

export function checkCredentialTargetPolicy(
  cred: CredentialRow,
  input: {
    httpMethod?: string;
    targetUrl?: string | null;
    toolName: string;
    allowLocalhostHttp?: boolean;
  },
): PolicyCheckResult<{ targetUrl: string | null; targetHost: string | null }> {
  const allowedDomains = JSON.parse(cred.allowed_domains_json) as string[];
  const allowedPaths = cred.allowed_paths_json
    ? (JSON.parse(cred.allowed_paths_json) as string[])
    : [];
  const deniedPaths = cred.denied_paths_json
    ? (JSON.parse(cred.denied_paths_json) as string[])
    : [];
  const allowedMethods = JSON.parse(cred.allowed_methods_json) as string[];

  if (input.httpMethod && input.httpMethod !== 'INTERNAL') {
    const reqMethod = input.httpMethod.toUpperCase();
    if (!allowedMethods.includes(reqMethod)) {
      return {
        ok: false,
        reason: `HTTP method ${reqMethod} is not permitted for ${cred.service}`,
        status: 403,
        httpMethod: reqMethod,
      };
    }
  }

  const defaultProbeHost = allowedDomains[0]?.replace(/^\*\./, '');
  const effectiveTargetUrl =
    input.targetUrl ??
    (input.toolName === 'credential.probe'
      ? (cred.probe_url ?? (defaultProbeHost ? `https://${defaultProbeHost}/` : null))
      : null);

  if (!effectiveTargetUrl) {
    return { ok: true, targetUrl: null, targetHost: null };
  }

  const targetCheck = validateUpstreamTarget(effectiveTargetUrl, allowedDomains, {
    allowLocalhostHttp: input.allowLocalhostHttp,
    allowedPaths,
    deniedPaths,
  });
  if (!targetCheck.ok) {
    return { ok: false, reason: targetCheck.reason };
  }
  return {
    ok: true,
    targetUrl: targetCheck.url.toString(),
    targetHost: targetCheck.hostname,
  };
}

export function resolveEffectiveTierForPrincipal(
  principal: AgentPrincipal,
  rules: readonly PermissionRuleDTO[],
  cred: CredentialRow | null,
  connectorFamily: ConnectorFamily,
) {
  if (principal.kind === 'agent') {
    return resolveEffectiveRule(rules, {
      agentId: principal.id,
      credentialId: cred?.id ?? null,
      groupName: cred?.group_name ?? 'default',
      connectorFamily,
      defaultTier: principal.defaultTier,
    });
  }
  return {
    tier: principal.defaultTier,
    allowJitLease: false,
    maxLeaseTtlSeconds: 0,
    matchedBy: 'default' as const,
  };
}

export function evaluateAccessDecision(params: {
  connectorFamily: ConnectorFamily;
  tier: ReturnType<typeof resolveEffectiveTierForPrincipal>['tier'];
  allowJitLease: boolean;
  toolName: string;
  httpMethod?: string;
  hasActiveTrustOrApproval: boolean;
}) {
  const operation = classifyToolOperation(params.toolName, params.httpMethod);
  const decision = evaluatePermissionTier({
    connectorFamily: params.connectorFamily,
    tier: params.tier,
    operation,
    allowJitLease: params.allowJitLease,
    hasActiveTrustWindow: params.hasActiveTrustOrApproval,
  });
  return { operation, decision };
}

export function isTrustWindowMatch(rows: readonly TrustWindowRow[], isRead: boolean): boolean {
  return rows.some((r) => r.scope === 'all_tools' || (isRead && r.scope === 'read_only'));
}

export const APPROVAL_CONSUMPTION_WINDOW_MS = 5 * 60 * 1000;

function isApprovalScopeMatch(
  row: Pick<ApprovalRow, 'credential_id' | 'tool_name' | 'scope_digest' | 'scope_summary'>,
  credentialKey: string,
  toolName: string,
  actionSummary: string,
  scopeDigest: string | null,
): boolean {
  if (row.tool_name !== toolName || (row.credential_id ?? 'mail') !== credentialKey) return false;
  return row.scope_digest
    ? Boolean(scopeDigest && row.scope_digest === scopeDigest)
    : row.scope_summary === actionSummary;
}

function isResolvedWithinWindow(resolvedAtIso: string | null, nowMs: number): boolean {
  const resolvedAt = resolvedAtIso ? Date.parse(resolvedAtIso) : Number.NaN;
  return Number.isFinite(resolvedAt) && resolvedAt > 0 && nowMs - resolvedAt <= APPROVAL_CONSUMPTION_WINDOW_MS;
}

export function canConsumeApprovalRow(
  row: ApprovalRow | null,
  credentialKey: string,
  actionSummary: string,
  scopeDigest: string | null,
  nowMs: number,
): boolean {
  return Boolean(
    row &&
      row.status === 'approved' &&
      !row.consumed_at &&
      isApprovalScopeMatch(row, credentialKey, row.tool_name, actionSummary, scopeDigest) &&
      isResolvedWithinWindow(row.resolved_at, nowMs),
  );
}
