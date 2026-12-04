import {
  type AgentClientType,
  type AgentConnectionDTO,
  type AgentConnectionStatus,
  type ApiPermissionTier,
  type ApprovalRequestDTO,
  type ApprovalStatus,
  type AuthInjectionConfig,
  type CapabilityTokenDTO,
  type ConnectorFamily,
  type ConnectorKind,
  type CredentialOwnerMode,
  type CustodyAuditEntryDTO,
  type CustodyOutcome,
  type MailDraftDTO,
  type MailDraftStatus,
  type PermissionRuleDTO,
  type PermissionTargetKind,
  type SecretShareDTO,
  type SemanticPermissionTier,
  type ServiceCredentialDTO,
  type ServiceCredentialSource,
  type ServiceCredentialStatus,
  type ServiceCredentialType,
  type ShareCryptoVersion,
  type ToolQuotaDTO,
  type TrustWindowDTO,
  type WebAuthnCredentialDTO,
} from '@clavis/shared';
import { nowIso } from '../../lib/ids';

/**
 * Pure SQLite row definitions, principal contract, and DTO mappers for GatewayDO.
 */

export interface CredentialRow {
  id: string;
  identity_id: string | null;
  service: string;
  group_name: string;
  connector_kind: ConnectorKind;
  connector_family: ConnectorFamily;
  credential_type: ServiceCredentialType;
  owner_mode: CredentialOwnerMode;
  assigned_agent_id: string | null;
  label: string;
  allowed_domains_json: string;
  allowed_paths_json?: string | null;
  denied_paths_json?: string | null;
  allowed_methods_json: string;
  auth_injection_json: string;
  probe_url: string | null;
  secret_ciphertext: string;
  secret_iv: string;
  secret_fingerprint: string;
  source: ServiceCredentialSource;
  status: ServiceCredentialStatus;
  created_at: string;
  updated_at: string;
  last_used_at: string | null;
}

export interface AgentRow {
  id: string;
  name: string;
  client_type: AgentClientType;
  token_hash: string;
  token_prefix: string;
  expires_at: string;
  killed_at: string | null;
  last_active_at: string | null;
  default_tier: ApiPermissionTier;
  created_at: string;
  updated_at: string;
}

export interface RuleRow {
  id: string;
  agent_id: string;
  target_kind: PermissionTargetKind;
  target_pattern: string;
  connector_family: ConnectorFamily;
  tier: SemanticPermissionTier;
  allow_jit_lease: number;
  max_lease_ttl_seconds: number;
  updated_at: string;
}

export interface QuotaRow {
  id: string;
  credential_id: string;
  tool_name: string;
  daily_call_limit: number;
  daily_cost_limit_usd: number | null;
  updated_at: string;
}

export interface UsageRow {
  date_utc: string;
  credential_id: string;
  tool_name: string;
  calls_used: number;
  cost_used_usd: number;
  stopped_at: string | null;
}

export interface AuditRow {
  id: string;
  outcome: CustodyOutcome;
  refusal_reason: string | null;
  agent_id: string | null;
  agent_name: string;
  credential_id: string | null;
  service: string;
  tool_name: string;
  action_summary: string;
  target_host: string | null;
  http_method: string | null;
  http_status: number | null;
  cost_estimate_usd: number;
  latency_ms: number;
  created_at: string;
  seq?: number | null;
  prev_hash?: string | null;
  entry_hash?: string | null;
}

export interface ApprovalRow {
  id: string;
  agent_id: string;
  agent_name: string;
  credential_id: string | null;
  service: string;
  tool_name: string;
  scope_summary: string;
  scope_digest: string | null;
  challenge: string;
  status: ApprovalStatus;
  trust_window_minutes: number | null;
  verified_with_biometric: number;
  created_at: string;
  expires_at: string;
  resolved_at: string | null;
  consumed_at: string | null;
}

export interface WebAuthnChallengeRow {
  id: string;
  purpose: 'register' | 'delete' | 'login';
  challenge: string;
  target_id: string | null;
  created_at: string;
  expires_at: string;
}

export interface TrustWindowRow {
  id: string;
  agent_id: string;
  credential_id: string;
  scope: 'read_only' | 'all_tools';
  created_at: string;
  expires_at: string;
}

export interface WebAuthnRow {
  id: string;
  credential_id: string;
  label: string;
  public_key_spki: string;
  algorithm: 'ES256';
  transports_json: string;
  sign_count: number;
  created_at: string;
  last_used_at: string | null;
}

export interface ShareRow {
  id: string;
  label: string;
  crypto_version: ShareCryptoVersion;
  envelope: string;
  sender_public_key_jwk: string | null;
  burn_after_reading: number;
  max_views: number;
  views_used: number;
  expires_at: string;
  revoked_at: string | null;
  created_at: string;
}

export interface CapabilityRow {
  id: string;
  label: string;
  token_hash: string;
  token_prefix: string;
  credential_ids_json: string;
  allowed_tools_json: string;
  tier: ApiPermissionTier;
  daily_call_limit: number;
  usage_date_utc: string | null;
  calls_today: number;
  expires_at: string;
  revoked_at: string | null;
  last_used_at: string | null;
  created_at: string;
}

export interface MailDraftRow {
  id: string;
  agent_id: string;
  identity_id: string;
  to_address: string;
  subject: string;
  body: string;
  status: MailDraftStatus | null;
  sent_via: string | null;
  sent_at: string | null;
  send_error: string | null;
  created_at: string;
  updated_at: string | null;
}

export interface AgentPrincipal {
  kind: 'agent' | 'capability';
  id: string;
  name: string;
  status: AgentConnectionStatus;
  defaultTier: ApiPermissionTier;
  expiresAt: string;
  killedAt: string | null;
  // Capability-specific constraints
  credentialIds?: string[];
  allowedTools?: string[];
  dailyCallLimit?: number;
  callsToday?: number;
}

export function todayUtc(): string {
  return new Date().toISOString().slice(0, 10);
}

export function computeAgentStatus(row: AgentRow): AgentConnectionStatus {
  if (row.killed_at) return 'killed';
  if (row.expires_at <= nowIso()) return 'expired';
  if (!row.last_active_at) return 'not_connected';
  return 'connected';
}

export function toCredentialDto(row: CredentialRow): ServiceCredentialDTO {
  return {
    id: row.id,
    identityId: row.identity_id,
    service: row.service,
    groupName: row.group_name,
    connectorKind: row.connector_kind,
    connectorFamily: row.connector_family,
    credentialType: row.credential_type,
    ownerMode: row.owner_mode,
    assignedAgentId: row.assigned_agent_id,
    label: row.label,
    allowedDomains: JSON.parse(row.allowed_domains_json) as string[],
    allowedPaths: row.allowed_paths_json ? (JSON.parse(row.allowed_paths_json) as string[]) : [],
    deniedPaths: row.denied_paths_json ? (JSON.parse(row.denied_paths_json) as string[]) : [],
    allowedMethods: JSON.parse(row.allowed_methods_json) as string[],
    authInjection: JSON.parse(row.auth_injection_json) as AuthInjectionConfig,
    probeUrl: row.probe_url,
    secretFingerprint: row.secret_fingerprint,
    source: row.source,
    status: row.status,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
    lastUsedAt: row.last_used_at,
  };
}

export function toAgentDto(row: AgentRow): AgentConnectionDTO {
  return {
    id: row.id,
    name: row.name,
    clientType: row.client_type,
    tokenPrefix: row.token_prefix,
    status: computeAgentStatus(row),
    expiresAt: row.expires_at,
    killedAt: row.killed_at,
    lastActiveAt: row.last_active_at,
    defaultTier: row.default_tier,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

export function toRuleDto(row: RuleRow): PermissionRuleDTO {
  return {
    id: row.id,
    agentId: row.agent_id,
    targetKind: row.target_kind,
    targetPattern: row.target_pattern,
    connectorFamily: row.connector_family,
    tier: row.tier,
    allowJitLease: row.allow_jit_lease === 1,
    maxLeaseTtlSeconds: row.max_lease_ttl_seconds,
    updatedAt: row.updated_at,
  };
}

export function toQuotaDto(row: QuotaRow): ToolQuotaDTO {
  return {
    id: row.id,
    credentialId: row.credential_id,
    toolName: row.tool_name,
    dailyCallLimit: row.daily_call_limit,
    dailyCostLimitUsd: row.daily_cost_limit_usd,
    updatedAt: row.updated_at,
  };
}

export function toAuditDto(row: AuditRow): CustodyAuditEntryDTO {
  return {
    id: row.id,
    outcome: row.outcome,
    refusalReason: row.refusal_reason,
    agentId: row.agent_id,
    agentName: row.agent_name,
    credentialId: row.credential_id,
    service: row.service,
    toolName: row.tool_name,
    actionSummary: row.action_summary,
    targetHost: row.target_host,
    httpMethod: row.http_method,
    httpStatus: row.http_status,
    costEstimateUsd: row.cost_estimate_usd,
    latencyMs: row.latency_ms,
    createdAt: row.created_at,
  };
}

export function toApprovalDto(row: ApprovalRow): ApprovalRequestDTO {
  return {
    id: row.id,
    agentId: row.agent_id,
    agentName: row.agent_name,
    credentialId: row.credential_id,
    service: row.service,
    toolName: row.tool_name,
    scopeSummary: row.scope_summary,
    challenge: row.challenge,
    status: row.status,
    trustWindowMinutes: row.trust_window_minutes,
    verifiedWithBiometric: row.verified_with_biometric === 1,
    createdAt: row.created_at,
    expiresAt: row.expires_at,
    resolvedAt: row.resolved_at,
  };
}

export function toTrustWindowDto(row: TrustWindowRow): TrustWindowDTO {
  return {
    id: row.id,
    agentId: row.agent_id,
    credentialId: row.credential_id,
    scope: row.scope,
    createdAt: row.created_at,
    expiresAt: row.expires_at,
  };
}

export function toWebAuthnDto(row: WebAuthnRow): WebAuthnCredentialDTO {
  return {
    id: row.id,
    credentialId: row.credential_id,
    label: row.label,
    algorithm: row.algorithm,
    transports: JSON.parse(row.transports_json) as string[],
    signCount: row.sign_count,
    createdAt: row.created_at,
    lastUsedAt: row.last_used_at,
  };
}

export function toShareDto(row: ShareRow): SecretShareDTO {
  return {
    id: row.id,
    label: row.label,
    cryptoVersion: row.crypto_version,
    burnAfterReading: row.burn_after_reading === 1,
    maxViews: row.max_views,
    viewsUsed: row.views_used,
    expiresAt: row.expires_at,
    revokedAt: row.revoked_at,
    createdAt: row.created_at,
  };
}

export function toCapabilityDto(row: CapabilityRow): CapabilityTokenDTO {
  const today = todayUtc();
  return {
    id: row.id,
    label: row.label,
    tokenPrefix: row.token_prefix,
    credentialIds: JSON.parse(row.credential_ids_json) as string[],
    allowedTools: JSON.parse(row.allowed_tools_json) as string[],
    tier: row.tier,
    dailyCallLimit: row.daily_call_limit,
    callsToday: row.usage_date_utc === today ? row.calls_today : 0,
    expiresAt: row.expires_at,
    revokedAt: row.revoked_at,
    lastUsedAt: row.last_used_at,
    createdAt: row.created_at,
  };
}

export function toMailDraftDto(row: MailDraftRow): MailDraftDTO {
  return {
    id: row.id,
    agentId: row.agent_id,
    identityId: row.identity_id,
    toAddress: row.to_address,
    subject: row.subject,
    body: row.body,
    status: row.status ?? 'draft',
    sentVia: row.sent_via ?? null,
    sentAt: row.sent_at ?? null,
    sendError: row.send_error ?? null,
    createdAt: row.created_at,
    updatedAt: row.updated_at ?? row.created_at,
  };
}
