/**
 * Clavis AI Key-Custody Gateway wire contracts, semantic permission tiers,
 * MCP tool identifiers, and quota/TTL constants.
 */

export type CredentialOwnerMode = 'human' | 'agent' | 'shared';
export type ConnectorFamily = 'api' | 'mail';
export type ConnectorKind = 'http_api' | 'mail' | 'mcp_upstream' | 'env_secret';
export type ServiceCredentialType = 'api_key' | 'mcp_bearer' | 'oauth_client' | 'env_secret';
export type ServiceCredentialStatus = 'active' | 'paused' | 'revoked';
export type ServiceCredentialSource = 'console' | 'extension_capture' | 'cli';

/** Human-readable semantic tiers (zero IAM JSON). */
export type ApiPermissionTier = 'off' | 'read' | 'confirm' | 'full';
export type MailPermissionTier = 'off' | 'read' | 'draft' | 'manage' | 'read_write';
export type SemanticPermissionTier = ApiPermissionTier | MailPermissionTier;

export type AgentConnectionStatus = 'connected' | 'not_connected' | 'expired' | 'killed';
export type AgentClientType = 'mcp' | 'cli' | 'hybrid';

export type PermissionTargetKind = 'credential' | 'group' | 'wildcard';

export const AUTH_INJECTION_MODES = [
  'bearer',
  'header',
  'query',
  'basic',
  'hmac-sha256',
  'hmac-sha512',
  'aws-sigv4',
] as const;

export type AuthInjectionMode = (typeof AUTH_INJECTION_MODES)[number];
export type HmacTimestampFormat = 'unix-seconds' | 'unix-millis' | 'rfc3339';
export type HmacSignatureEncoding = 'hex' | 'base64';
export type HmacKeyEncoding = 'raw' | 'base64' | 'hex';

export interface AuthInjectionConfig {
  mode: AuthInjectionMode;
  headerName?: string;
  prefix?: string;
  queryParam?: string;
  envVarName?: string;
  /** HMAC signing options (`hmac-sha256` / `hmac-sha512`). */
  stringToSign?: string;
  signatureHeader?: string;
  timestampHeader?: string;
  timestampFormat?: HmacTimestampFormat;
  encoding?: HmacSignatureEncoding;
  keyEncoding?: HmacKeyEncoding;
  keyId?: string;
  keyHeader?: string;
  /** AWS Signature Version 4 options (`aws-sigv4` — AWS APIs, Cloudflare R2, MinIO, Backblaze B2). */
  accessKeyId?: string;
  awsRegion?: string;
  awsService?: string;
}

export interface ServiceCredentialDTO {
  id: string;
  /** Optional link to a Human login identity (same service unites Human + AI). */
  identityId: string | null;
  service: string;
  groupName: string;
  connectorKind: ConnectorKind;
  connectorFamily: ConnectorFamily;
  credentialType: ServiceCredentialType;
  ownerMode: CredentialOwnerMode;
  assignedAgentId: string | null;
  label: string;
  allowedDomains: string[];
  /** Optional glob allowlist (`*` single segment, `**` multi-segment). Empty = all paths allowed unless denied. */
  allowedPaths?: string[];
  /** Optional glob denylist (`*` / `**`). Always takes precedence over `allowedPaths`. */
  deniedPaths?: string[];
  allowedMethods: string[];
  authInjection: AuthInjectionConfig;
  probeUrl: string | null;
  /** Safe masked preview only (e.g. `sk-...8a2f`); plaintext never leaves the gateway. */
  secretFingerprint: string;
  source: ServiceCredentialSource;
  status: ServiceCredentialStatus;
  createdAt: string;
  updatedAt: string;
  lastUsedAt: string | null;
}

export interface AgentConnectionDTO {
  id: string;
  name: string;
  clientType: AgentClientType;
  tokenPrefix: string;
  status: AgentConnectionStatus;
  expiresAt: string;
  killedAt: string | null;
  lastActiveAt: string | null;
  defaultTier: ApiPermissionTier;
  createdAt: string;
  updatedAt: string;
}

export interface AgentConnectionCreatedDTO extends AgentConnectionDTO {
  /** Shown once on creation. Scoped strictly to AI Gateway / MCP / CLI. */
  token: string;
}

export interface PermissionRuleDTO {
  id: string;
  agentId: string;
  targetKind: PermissionTargetKind;
  /** Credential UUID, `group:<name>`, or `*`. */
  targetPattern: string;
  connectorFamily: ConnectorFamily;
  tier: SemanticPermissionTier;
  allowJitLease: boolean;
  maxLeaseTtlSeconds: number;
  updatedAt: string;
}

export interface ToolQuotaDTO {
  id: string;
  /** Specific credential UUID or `*` for default per-tool cap. */
  credentialId: string;
  toolName: string;
  dailyCallLimit: number;
  dailyCostLimitUsd: number | null;
  updatedAt: string;
}

export interface ToolUsageDTO {
  dateUtc: string;
  credentialId: string;
  toolName: string;
  callsUsed: number;
  costUsedUsd: number;
  dailyCallLimit: number;
  dailyCostLimitUsd: number | null;
  stoppedForToday: boolean;
  stoppedAt: string | null;
}

export type CustodyOutcome = 'worked' | 'refused' | 'pending_approval';

export interface CustodyAuditEntryDTO {
  id: string;
  outcome: CustodyOutcome;
  refusalReason: string | null;
  agentId: string | null;
  agentName: string;
  credentialId: string | null;
  service: string;
  toolName: string;
  actionSummary: string;
  targetHost: string | null;
  httpMethod: string | null;
  httpStatus: number | null;
  costEstimateUsd: number;
  latencyMs: number;
  createdAt: string;
}

export type ApprovalStatus = 'pending' | 'approved' | 'refused' | 'expired';

export interface ApprovalRequestDTO {
  id: string;
  agentId: string;
  agentName: string;
  credentialId: string | null;
  service: string;
  toolName: string;
  scopeSummary: string;
  challenge: string;
  status: ApprovalStatus;
  trustWindowMinutes: number | null;
  verifiedWithBiometric: boolean;
  createdAt: string;
  expiresAt: string;
  resolvedAt: string | null;
}

export interface TrustWindowDTO {
  id: string;
  agentId: string;
  credentialId: string;
  scope: 'read_only' | 'all_tools';
  createdAt: string;
  expiresAt: string;
}

export interface WebAuthnCredentialDTO {
  id: string;
  credentialId: string;
  label: string;
  algorithm: 'ES256';
  transports: string[];
  signCount: number;
  createdAt: string;
  lastUsedAt: string | null;
}

export const SHARE_CRYPTO_VERSIONS = [
  'clv1:share-aes256gcm',
  'clv1:ecdh-p256-aes256gcm',
  'clv2:pq-hybrid-mlkem768',
] as const;

export type ShareCryptoVersion = (typeof SHARE_CRYPTO_VERSIONS)[number];

export interface SecretShareDTO {
  id: string;
  label: string;
  cryptoVersion: ShareCryptoVersion;
  burnAfterReading: boolean;
  maxViews: number;
  viewsUsed: number;
  expiresAt: string;
  revokedAt: string | null;
  createdAt: string;
}

export interface SecretSharePublicDTO {
  id: string;
  label: string;
  cryptoVersion: ShareCryptoVersion;
  envelope: string;
  senderPublicKeyJwk: JsonWebKey | null;
  burnAfterReading: boolean;
  remainingViews: number;
  expiresAt: string;
}

export interface CapabilityTokenDTO {
  id: string;
  label: string;
  tokenPrefix: string;
  credentialIds: string[];
  allowedTools: string[];
  tier: ApiPermissionTier;
  dailyCallLimit: number;
  callsToday: number;
  expiresAt: string;
  revokedAt: string | null;
  lastUsedAt: string | null;
  createdAt: string;
}

export interface CapabilityTokenCreatedDTO extends CapabilityTokenDTO {
  /** Shown once upon issuance. Grants proxy invocation only; never exposes plaintext key. */
  token: string;
}

export interface GatewayProbeResultDTO {
  credentialId: string;
  service: string;
  reachable: boolean;
  httpStatus: number | null;
  latencyMs: number;
  targetHost: string;
  checkedAt: string;
  error: string | null;
}

export interface JitLeaseDTO {
  leaseId: string;
  credentialId: string;
  service: string;
  envVarName: string;
  /** Delivered only to authenticated CLI over HTTPS for in-memory child process env injection. */
  secretValue: string;
  expiresAt: string;
}

export interface GatewayInvokeResultDTO {
  outcome: CustodyOutcome;
  auditId: string;
  service: string;
  toolName: string;
  httpStatus?: number;
  headers?: Record<string, string>;
  body?: string;
  redactedSecretsCount?: number;
  approval?: ApprovalRequestDTO;
  refusalReason?: string;
  stoppedForToday?: boolean;
  latencyMs: number;
}

export type MailDraftStatus = 'draft' | 'sent' | 'discarded';

export type MailManageAction =
  | 'mark_read'
  | 'archive'
  | 'unarchive'
  | 'delete'
  | 'pause_alias'
  | 'resume_alias';

export interface MailDraftDTO {
  id: string;
  agentId: string;
  identityId: string;
  toAddress: string;
  subject: string;
  body: string;
  status: MailDraftStatus;
  sentVia: string | null;
  sentAt: string | null;
  sendError: string | null;
  createdAt: string;
  updatedAt: string;
}

export interface GatewayStatsDTO {
  credentialCount: number;
  activeAgentCount: number;
  pendingApprovalCount: number;
  stoppedToolsToday: number;
  callsToday: number;
  costTodayUsd: number;
  passkeyCount: number;
}

export interface GatewaySummaryDTO extends GatewayStatsDTO {
  mcpUrl: string;
}

export const API_PERMISSION_TIERS = ['off', 'read', 'confirm', 'full'] as const;
export const MAIL_PERMISSION_TIERS = ['off', 'read', 'draft', 'manage', 'read_write'] as const;

export const GATEWAY_TOOL_NAMES = [
  'http.get',
  'http.post',
  'http.write',
  'credential.probe',
  'jit.lease',
  'mail.read',
  'mail.draft',
  'mail.manage',
] as const;

export type GatewayToolName = (typeof GATEWAY_TOOL_NAMES)[number];

/** Explicit API-only tool allowlist for Scoped Capability Tokens (never includes mail.* or jit.lease). */
export const CAPABILITY_API_TOOLS = [
  'http.get',
  'http.post',
  'http.write',
  'credential.probe',
] as const;

/** Canonical Remote MCP tool names shared by Worker MCP server and CLI client. */
export const MCP_TOOLS = {
  listServices: 'clavis_list_services',
  probeService: 'clavis_probe_service',
  httpRequest: 'clavis_http_request',
  mailRead: 'clavis_mail_read',
  mailDraft: 'clavis_mail_draft',
  mailManage: 'clavis_mail_manage',
  checkApproval: 'clavis_check_approval',
} as const;

export const DEFAULT_JIT_LEASE_TTL_SECONDS = 900;
export const MIN_JIT_LEASE_TTL_SECONDS = 60;
export const MAX_JIT_LEASE_TTL_SECONDS = 3600;
export const DEFAULT_APPROVAL_TIMEOUT_MS = 120_000;
export const DEFAULT_POLL_INTERVAL_MS = 1_500;

export const DEFAULT_TOOL_DAILY_LIMITS: Record<string, number> = {
  'http.get': 1000,
  'http.post': 200,
  'http.write': 100,
  'credential.probe': 300,
  'mail.read': 1000,
  'mail.draft': 50,
  'mail.manage': 100,
  'mail.send': 200,
  'jit.lease': 20,
};
