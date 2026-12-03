import { API_PREFIX } from '@clavis/shared/types';
import type {
  AgentClientType,
  AgentConnectionCreatedDTO,
  AgentConnectionDTO,
  ApiPermissionTier,
  ApprovalRequestDTO,
  AuthInjectionConfig,
  CapabilityTokenCreatedDTO,
  CapabilityTokenDTO,
  ConnectorFamily,
  ConnectorKind,
  CredentialOwnerMode,
  CustodyAuditEntryDTO,
  GatewayProbeResultDTO,
  GatewaySummaryDTO,
  MailDraftDTO,
  MailDraftStatus,
  PermissionRuleDTO,
  PermissionTargetKind,
  SecretShareDTO,
  SecretSharePublicDTO,
  SemanticPermissionTier,
  ServiceCredentialDTO,
  ServiceCredentialSource,
  ServiceCredentialStatus,
  ServiceCredentialType,
  ShareCryptoVersion,
  ToolQuotaDTO,
  ToolUsageDTO,
  TrustWindowDTO,
  WebAuthnCredentialDTO,
} from '@clavis/shared/gateway/types';
import { query, requestJson } from './api';

export const gatewayApi = {
  summary: () => requestJson<GatewaySummaryDTO>('/gateway/summary'),

  // Service Credentials (Human + AI Unified Vault)
  listCredentials: () => requestJson<{ items: ServiceCredentialDTO[] }>('/gateway/credentials'),
  createCredential: (input: {
    identityId?: string | null;
    service: string;
    groupName?: string;
    connectorKind?: ConnectorKind;
    connectorFamily?: ConnectorFamily;
    credentialType?: ServiceCredentialType;
    ownerMode: CredentialOwnerMode;
    assignedAgentId?: string | null;
    label: string;
    allowedDomains: string[];
    allowedPaths?: string[];
    deniedPaths?: string[];
    allowedMethods?: string[];
    authInjection?: AuthInjectionConfig;
    probeUrl?: string | null;
    secretValue: string;
    source?: ServiceCredentialSource;
  }) => requestJson<ServiceCredentialDTO>('/gateway/credentials', { method: 'POST', json: input }),
  updateCredential: (
    id: string,
    input: {
      identityId?: string | null;
      groupName?: string;
      ownerMode?: CredentialOwnerMode;
      assignedAgentId?: string | null;
      label?: string;
      allowedDomains?: string[];
      allowedPaths?: string[];
      deniedPaths?: string[];
      allowedMethods?: string[];
      authInjection?: AuthInjectionConfig;
      probeUrl?: string | null;
      secretValue?: string;
      status?: ServiceCredentialStatus;
    },
  ) =>
    requestJson<ServiceCredentialDTO>(`/gateway/credentials/${encodeURIComponent(id)}`, {
      method: 'PATCH',
      json: input,
    }),
  deleteCredential: (id: string) =>
    requestJson<{ ok: boolean }>(`/gateway/credentials/${encodeURIComponent(id)}`, {
      method: 'DELETE',
    }),
  probeCredential: (id: string, url?: string) =>
    requestJson<{ ok: boolean; probe?: GatewayProbeResultDTO; error?: string; auditId: string }>(
      `/gateway/credentials/${encodeURIComponent(id)}/probe`,
      { method: 'POST', json: url ? { url } : {} },
    ),

  // AI & Device Connections
  listAgents: () => requestJson<{ items: AgentConnectionDTO[] }>('/gateway/agents'),
  createAgent: (input: {
    name: string;
    clientType: AgentClientType;
    expiresInDays: number;
    defaultTier: ApiPermissionTier;
  }) => requestJson<AgentConnectionCreatedDTO>('/gateway/agents', { method: 'POST', json: input }),
  killAgent: (id: string, killed: boolean) =>
    requestJson<AgentConnectionDTO>(`/gateway/agents/${encodeURIComponent(id)}/kill`, {
      method: 'POST',
      json: { killed },
    }),
  deleteAgent: (id: string) =>
    requestJson<{ ok: boolean }>(`/gateway/agents/${encodeURIComponent(id)}`, { method: 'DELETE' }),

  // Semantic Permission Matrix
  listRules: (agentId?: string) =>
    requestJson<{ items: PermissionRuleDTO[] }>(`/gateway/rules${query({ agentId })}`),
  upsertRule: (input: {
    agentId: string;
    targetKind: PermissionTargetKind;
    targetPattern: string;
    connectorFamily: ConnectorFamily;
    tier: SemanticPermissionTier;
    allowJitLease?: boolean;
    maxLeaseTtlSeconds?: number;
  }) => requestJson<PermissionRuleDTO>('/gateway/rules', { method: 'PUT', json: input }),
  deleteRule: (id: string) =>
    requestJson<{ ok: boolean }>(`/gateway/rules/${encodeURIComponent(id)}`, { method: 'DELETE' }),

  // Per-Tool Daily Limits Circuit Breaker
  listQuotas: () => requestJson<{ quotas: ToolQuotaDTO[]; usage: ToolUsageDTO[] }>('/gateway/quotas'),
  upsertQuota: (input: {
    credentialId: string;
    toolName: string;
    dailyCallLimit: number;
    dailyCostLimitUsd?: number | null;
  }) => requestJson<ToolQuotaDTO>('/gateway/quotas', { method: 'PUT', json: input }),
  resetQuota: (input: { credentialId: string; toolName: string }) =>
    requestJson<{ ok: boolean }>('/gateway/quotas/reset', { method: 'POST', json: input }),

  // Audit & Cost Ledger
  listAudit: (limit = 100) =>
    requestJson<{ items: CustodyAuditEntryDTO[] }>(`/gateway/audit${query({ limit })}`),

  // WebAuthn / Passkey Biometric Approvals & Trust Windows
  createWebAuthnChallenge: (input: { purpose: 'register' | 'delete'; targetId?: string }) =>
    requestJson<{
      id: string;
      purpose: string;
      challenge: string;
      expiresAt: string;
      userId?: string;
    }>('/gateway/webauthn/challenges', { method: 'POST', json: input }),
  listWebAuthn: () =>
    requestJson<{ items: WebAuthnCredentialDTO[] }>('/gateway/webauthn/credentials'),
  registerWebAuthn: (input: {
    credentialId: string;
    label: string;
    publicKeySpki: string;
    transports?: string[];
    challengeId: string;
    clientDataJSON: string;
  }) =>
    requestJson<WebAuthnCredentialDTO>('/gateway/webauthn/credentials', {
      method: 'POST',
      json: input,
    }),
  deleteWebAuthn: (
    id: string,
    input: {
      challengeId?: string;
      ownerPassphrase?: string;
      assertion?: {
        credentialId: string;
        authenticatorData: string;
        clientDataJSON: string;
        signature: string;
      };
    },
  ) =>
    requestJson<{ ok: boolean }>(`/gateway/webauthn/credentials/${encodeURIComponent(id)}`, {
      method: 'DELETE',
      json: input,
    }),
  listApprovals: (status?: string) =>
    requestJson<{ items: ApprovalRequestDTO[]; trustWindows: TrustWindowDTO[] }>(
      `/gateway/approvals${query({ status })}`,
    ),
  resolveApproval: (
    id: string,
    input: {
      decision: 'approve' | 'refuse';
      trustWindowMinutes?: number;
      trustWindowScope?: 'read_only' | 'all_tools';
      assertion?: {
        credentialId: string;
        authenticatorData: string;
        clientDataJSON: string;
        signature: string;
      };
    },
  ) =>
    requestJson<{ approval: ApprovalRequestDTO; trustWindow: TrustWindowDTO | null }>(
      `/gateway/approvals/${encodeURIComponent(id)}/resolve`,
      { method: 'POST', json: input },
    ),
  revokeTrustWindow: (id: string) =>
    requestJson<{ ok: boolean }>(`/gateway/trust-windows/${encodeURIComponent(id)}`, {
      method: 'DELETE',
    }),

  // E2E Human Shares
  listShares: () => requestJson<{ items: SecretShareDTO[] }>('/gateway/shares'),
  createShare: (input: {
    label: string;
    cryptoVersion: ShareCryptoVersion;
    envelope: string;
    senderPublicKeyJwk?: JsonWebKey | null;
    burnAfterReading?: boolean;
    maxViews?: number;
    expiresInHours?: number;
  }) => requestJson<SecretShareDTO>('/gateway/shares', { method: 'POST', json: input }),
  revokeShare: (id: string) =>
    requestJson<{ ok: boolean }>(`/gateway/shares/${encodeURIComponent(id)}`, { method: 'DELETE' }),
  claimShare: (id: string) =>
    requestJson<SecretSharePublicDTO>(`/shares/${encodeURIComponent(id)}/claim`, { method: 'POST' }),

  // Scoped Capability Tokens (external/team agents)
  listCapabilities: () => requestJson<{ items: CapabilityTokenDTO[] }>('/gateway/capabilities'),
  createCapability: (input: {
    label: string;
    credentialIds: string[];
    allowedTools?: string[];
    tier?: ApiPermissionTier;
    dailyCallLimit?: number;
    expiresInDays?: number;
  }) =>
    requestJson<CapabilityTokenCreatedDTO>('/gateway/capabilities', {
      method: 'POST',
      json: input,
    }),
  revokeCapability: (id: string) =>
    requestJson<{ ok: boolean }>(`/gateway/capabilities/${encodeURIComponent(id)}`, {
      method: 'DELETE',
    }),

  // Mail Drafts (AI mail.draft + Owner editing & zero-plaintext sending)
  listMailDrafts: (status?: MailDraftStatus) =>
    requestJson<{ items: MailDraftDTO[] }>(`/gateway/mail-drafts${query({ status })}`),
  createMailDraft: (input: {
    identityId: string;
    toAddress: string;
    subject: string;
    body: string;
  }) => requestJson<MailDraftDTO>('/gateway/mail-drafts', { method: 'POST', json: input }),
  updateMailDraft: (
    id: string,
    input: {
      identityId?: string;
      toAddress?: string;
      subject?: string;
      body?: string;
      status?: MailDraftStatus;
    },
  ) =>
    requestJson<MailDraftDTO>(`/gateway/mail-drafts/${encodeURIComponent(id)}`, {
      method: 'PATCH',
      json: input,
    }),
  deleteMailDraft: (id: string) =>
    requestJson<{ ok: boolean }>(`/gateway/mail-drafts/${encodeURIComponent(id)}`, {
      method: 'DELETE',
    }),
  sendMailDraft: (
    id: string,
    input: { credentialId?: string; markSentManually?: boolean } = {},
  ) =>
    requestJson<{
      ok: boolean;
      draft: MailDraftDTO;
      provider?: string;
      messageId?: string;
      fallbackFrom?: string;
      fallbackReason?: string;
      error?: string;
      errorCode?: string;
    }>(
      `/gateway/mail-drafts/${encodeURIComponent(id)}/send`,
      { method: 'POST', json: input },
    ),
  mailDraftEmlUrl: (id: string) =>
    `${API_PREFIX}/gateway/mail-drafts/${encodeURIComponent(id)}/eml`,
};

const GATEWAY_SUMMARY_EVENT = 'clavis:gateway-summary';

/** Broadcast a freshly fetched gateway summary so Shell avoids duplicate requests on `/gateway`. */
export function publishGatewaySummary(summary: GatewaySummaryDTO): void {
  if (typeof window === 'undefined' || typeof window.dispatchEvent !== 'function') return;
  window.dispatchEvent(new CustomEvent<GatewaySummaryDTO>(GATEWAY_SUMMARY_EVENT, { detail: summary }));
}

export function subscribeGatewaySummary(
  listener: (summary: GatewaySummaryDTO) => void,
): () => void {
  if (typeof window === 'undefined' || typeof window.addEventListener !== 'function') {
    return () => undefined;
  }
  const handler = (event: Event) => {
    const detail = (event as CustomEvent<GatewaySummaryDTO>).detail;
    if (detail) listener(detail);
  };
  window.addEventListener(GATEWAY_SUMMARY_EVENT, handler);
  return () => window.removeEventListener(GATEWAY_SUMMARY_EVENT, handler);
}
