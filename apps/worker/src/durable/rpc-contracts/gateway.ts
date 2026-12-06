import type {
  ApprovalRequestDTO,
  AuditLedgerChainStatusDTO,
  CustodyOutcome,
  MailDraftDTO,
  MailDraftStatus,
  SecretShareDTO,
  ServiceCredentialDTO,
  ShareCryptoVersion,
} from '@clavis/shared';
import type { AuthorizeInput } from '../gateway/policy-eval';
import type { AgentPrincipal } from '../gateway/types';

export interface AgentAuthRpcResult {
  valid: boolean;
  principal?: AgentPrincipal;
}

export interface AuthorizeRpcResult {
  authorized: boolean;
  outcome?: 'refused' | 'pending_approval';
  status?: number;
  auditId?: string;
  approval?: ApprovalRequestDTO;
  refusalReason?: string;
  stoppedForToday?: boolean;
  deduplicated?: boolean;
  credential?: ServiceCredentialDTO | null;
  secretValue?: string | null;
  maxLeaseTtlSeconds?: number;
  quotaCredKey?: string;
  quota?: { dailyCallLimit: number; dailyCostLimitUsd: number | null };
  targetUrl?: string | null;
  targetHost?: string | null;
}

export interface OwnerUnwrapRpcInput {
  credentialId: string;
  toolName?: 'credential.probe' | 'mail.send';
  httpMethod?: string;
  url?: string;
  allowLocalhostHttp?: boolean;
}

export interface OwnerUnwrapRpcResult {
  authorized: boolean;
  status?: number;
  code?: string;
  error?: string;
  auditId?: string;
  credential?: ServiceCredentialDTO;
  secretValue?: string;
  targetUrl?: string;
  targetHost?: string;
}

export interface RecordExecutionRpcInput {
  outcome: CustodyOutcome;
  refusalReason?: string | null;
  principal: Pick<AgentPrincipal, 'id' | 'name'>;
  credentialId: string | null;
  quotaCredKey: string;
  service: string;
  toolName: string;
  actionSummary: string;
  targetHost: string | null;
  httpMethod: string | null;
  httpStatus: number | null;
  costEstimateUsd: number;
  latencyMs: number;
}

export interface RecordExecutionRpcResult {
  ok: boolean;
  auditId: string;
  stoppedForToday: boolean;
  error?: string;
}

export interface GatewaySecuritySummaryRpc {
  passkeyCount: number;
  gatewayChainedEntries: number;
}

export interface CreateShareRpcInput {
  label: string;
  cryptoVersion: ShareCryptoVersion;
  envelope: string;
  senderPublicKeyJwkJson?: string | null;
  burnAfterReading?: boolean;
  maxViews?: number;
  expiresInHours?: number;
}

export interface CreateShareRpcResult {
  ok: boolean;
  status?: 400;
  code?: string;
  error?: string;
  share?: SecretShareDTO;
}

export interface ClaimShareRpcResult {
  ok: boolean;
  status?: 404 | 410;
  code?: string;
  error?: string;
  id?: string;
  label?: string;
  cryptoVersion?: ShareCryptoVersion;
  envelope?: string;
  senderPublicKeyJwkJson?: string | null;
  burnAfterReading?: boolean;
  remainingViews?: number;
  expiresAt?: string;
}

export interface CreateMailDraftRpcInput {
  agentId?: string;
  identityId: string;
  toAddress: string;
  subject: string;
  body?: string;
}

export interface UpdateMailDraftRpcInput {
  identityId?: string;
  toAddress?: string;
  subject?: string;
  body?: string;
  status?: MailDraftStatus;
}

export interface RecordMailDraftStatusRpcInput {
  ok: boolean;
  sentVia?: string | null;
  error?: string | null;
}

export interface MailDraftRpcResult {
  ok: boolean;
  status?: 400 | 404;
  code?: string;
  error?: string;
  draft?: MailDraftDTO;
}

export interface GatewayDORpc extends Rpc.DurableObjectBranded {
  authenticateTokenRpc(token: string): Promise<AgentAuthRpcResult>;
  authorizeAndUnwrapRpc(input: AuthorizeInput): Promise<AuthorizeRpcResult>;
  ownerUnwrapRpc(input: OwnerUnwrapRpcInput): Promise<OwnerUnwrapRpcResult>;
  listCredentialsRpc(): Promise<{ items: ServiceCredentialDTO[] }>;
  getApprovalRpc(id: string): Promise<ApprovalRequestDTO | null>;
  getSecuritySummaryRpc(): Promise<GatewaySecuritySummaryRpc>;
  verifyAuditLedgerRpc(): Promise<AuditLedgerChainStatusDTO>;
  recordExecutionRpc(input: RecordExecutionRpcInput): Promise<RecordExecutionRpcResult>;
  listSharesRpc(): Promise<{ items: SecretShareDTO[] }>;
  createShareRpc(input: CreateShareRpcInput): Promise<CreateShareRpcResult>;
  revokeShareRpc(id: string): Promise<{ ok: boolean }>;
  claimShareRpc(id: string): Promise<ClaimShareRpcResult>;
  listMailDraftsRpc(status?: string | null): Promise<{ items: MailDraftDTO[] }>;
  getMailDraftRpc(id: string): Promise<MailDraftRpcResult>;
  createMailDraftRpc(input: CreateMailDraftRpcInput): Promise<MailDraftRpcResult>;
  updateMailDraftRpc(id: string, input: UpdateMailDraftRpcInput): Promise<MailDraftRpcResult>;
  deleteMailDraftRpc(id: string): Promise<{ ok: boolean; status?: 404; code?: string; error?: string }>;
  recordMailDraftStatusRpc(id: string, input: RecordMailDraftStatusRpcInput): Promise<MailDraftRpcResult>;
}
