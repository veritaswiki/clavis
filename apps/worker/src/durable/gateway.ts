import { DurableObject } from 'cloudflare:workers';
import type { ApprovalRequestDTO, AuditLedgerChainStatusDTO, MailDraftDTO, SecretShareDTO, ServiceCredentialDTO } from '@clavis/shared';
import type { Env } from '../env';
import {
  internalError,
  internalJson,
  parseRpcJsonObject,
  responseToRpcJson,
  type RpcJsonResult,
} from '../lib/do';
import { DoSql } from '../lib/do-sql';
import { safeJsonRequest } from '../lib/http';
import { GatewayAccessStore } from './gateway/agents-access';
import { ApprovalService } from './gateway/approvals';
import { initGatewaySchema } from './gateway/schema';
import { CustodyAuthorizer } from './gateway/authorizer';
import { GatewayCredentialStore } from './gateway/credentials';
import { MailDraftStore } from './gateway/drafts';
import type { AuthorizeInput } from './gateway/policy-eval';
import { QuotasAuditStore } from './gateway/quotas-audit';
import { SecretBox } from './gateway/secret-box';
import { SecretShareStore } from './gateway/shares';
import type {
  AgentAuthRpcResult,
  AuthorizeRpcResult,
  ClaimShareRpcResult,
  CreateMailDraftRpcInput,
  CreateShareRpcInput,
  CreateShareRpcResult,
  GatewayDORpc,
  GatewaySecuritySummaryRpc,
  MailDraftRpcResult,
  OwnerUnwrapRpcInput,
  OwnerUnwrapRpcResult,
  RecordExecutionRpcInput,
  RecordExecutionRpcResult,
  RecordMailDraftStatusRpcInput,
  UpdateMailDraftRpcInput,
} from './rpc-contracts';

export type { AgentPrincipal } from './gateway/types';

/**
 * GatewayDO is the single-owner AI Key-Custody control plane (v0.1.2).
 *
 * It holds encrypted service credentials (AES-256-GCM at rest with per-DO KEK),
 * AI/device connections with expiry and kill switches, semantic permission rules
 * (credential > group > wildcard inheritance), per-tool Daily Limits circuit
 * breakers, async WebAuthn Touch ID/Face ID approval requests + trust windows,
 * immutable custody audit + cost ledger, E2E human shares, and Scoped Capability
 * Tokens for external/team agents.
 */
export class GatewayDO extends DurableObject<Env> implements GatewayDORpc {
  private readonly sql: DoSql;
  private readonly secrets: SecretBox;
  private readonly quotas: QuotasAuditStore;
  private readonly credentials: GatewayCredentialStore;
  private readonly access: GatewayAccessStore;
  private readonly authorizer: CustodyAuthorizer;
  private readonly approvals: ApprovalService;
  private readonly shares: SecretShareStore;
  private readonly drafts: MailDraftStore;

  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    this.sql = new DoSql(ctx.storage.sql);
    ctx.blockConcurrencyWhile(async () => {
      initGatewaySchema(this.sql);
    });
    this.secrets = new SecretBox(this.sql, env, ctx.storage);
    this.quotas = new QuotasAuditStore(this.sql);
    this.credentials = new GatewayCredentialStore(this.sql, this.secrets);
    this.access = new GatewayAccessStore(this.sql);
    this.authorizer = new CustodyAuthorizer(this.sql, this.secrets, this.quotas, ctx.storage);
    this.approvals = new ApprovalService(this.sql, env, ctx.storage);
    this.shares = new SecretShareStore(this.sql);
    this.drafts = new MailDraftStore(this.sql);
  }

  // Strongly-typed hot-path DO RPC methods (share core logic with fetch()).
  async authenticateTokenRpc(token: string): Promise<AgentAuthRpcResult> {
    return this.access.authenticateTokenResult(token);
  }

  async authorizeAndUnwrapRpc(input: AuthorizeInput): Promise<AuthorizeRpcResult> {
    return this.authorizer.authorizeAndUnwrapResult(input);
  }

  async ownerUnwrapRpc(input: OwnerUnwrapRpcInput): Promise<OwnerUnwrapRpcResult> {
    return this.authorizer.ownerUnwrapResult(input);
  }

  async listCredentialsRpc(): Promise<{ items: ServiceCredentialDTO[] }> {
    return this.credentials.listCredentialsResult();
  }

  async getApprovalRpc(id: string): Promise<ApprovalRequestDTO | null> {
    return this.approvals.getApprovalResult(id);
  }

  async getSecuritySummaryRpc(): Promise<GatewaySecuritySummaryRpc> {
    const passkeyCount =
      this.sql.one<{ count: number }>('SELECT COUNT(*) AS count FROM webauthn_credentials')
        ?.count ?? 0;
    return {
      passkeyCount,
      gatewayChainedEntries: this.quotas.getAuditChainedCount(),
    };
  }

  async verifyAuditLedgerRpc(): Promise<AuditLedgerChainStatusDTO> {
    return this.quotas.verifyAuditLedgerResult();
  }

  async recordExecutionRpc(input: RecordExecutionRpcInput): Promise<RecordExecutionRpcResult> {
    return this.quotas.recordExecutionResult(input);
  }

  async listSharesRpc(): Promise<{ items: SecretShareDTO[] }> {
    return this.shares.listSharesResult();
  }

  async createShareRpc(input: CreateShareRpcInput): Promise<CreateShareRpcResult> {
    return this.shares.createShareResult(input);
  }

  async revokeShareRpc(id: string): Promise<{ ok: boolean }> {
    return this.shares.revokeShareResult(id);
  }

  async claimShareRpc(id: string): Promise<ClaimShareRpcResult> {
    return this.shares.claimShareResult(id);
  }

  async listMailDraftsRpc(status?: string | null): Promise<{ items: MailDraftDTO[] }> {
    return this.drafts.listDraftsResult(status);
  }

  async getMailDraftRpc(id: string): Promise<MailDraftRpcResult> {
    return this.drafts.getDraftResult(id);
  }

  async createMailDraftRpc(input: CreateMailDraftRpcInput): Promise<MailDraftRpcResult> {
    return this.drafts.createDraftResult(input);
  }

  async updateMailDraftRpc(id: string, input: UpdateMailDraftRpcInput): Promise<MailDraftRpcResult> {
    return this.drafts.updateDraftResult(id, input);
  }

  async deleteMailDraftRpc(
    id: string,
  ): Promise<{ ok: boolean; status?: 404; code?: string; error?: string }> {
    return this.drafts.deleteDraftResult(id);
  }

  async recordMailDraftStatusRpc(
    id: string,
    input: RecordMailDraftStatusRpcInput,
  ): Promise<MailDraftRpcResult> {
    return this.drafts.recordSendStatusResult(id, input);
  }

  async issueWebAuthnChallengeRpc(payloadJson: string): Promise<RpcJsonResult> {
    const parsed = parseRpcJsonObject(payloadJson, 'Invalid challenge payload');
    if (!parsed.ok) return parsed.result;
    return responseToRpcJson(this.approvals.issueWebAuthnChallenge(parsed.value));
  }

  async listWebAuthnCredentialsRpc(): Promise<RpcJsonResult> {
    return responseToRpcJson(this.approvals.listWebAuthn());
  }

  async registerWebAuthnCredentialRpc(payloadJson: string): Promise<RpcJsonResult> {
    const parsed = parseRpcJsonObject(payloadJson, 'Invalid passkey registration payload');
    if (!parsed.ok) return parsed.result;
    return responseToRpcJson(await this.approvals.registerWebAuthnCredential(parsed.value));
  }

  async deleteWebAuthnCredentialRpc(id: string, payloadJson?: string | null): Promise<RpcJsonResult> {
    let body: Record<string, unknown> = {};
    if (payloadJson !== undefined && payloadJson !== null && payloadJson !== '') {
      const parsed = parseRpcJsonObject(payloadJson, 'Invalid passkey deletion payload');
      if (!parsed.ok) return parsed.result;
      body = parsed.value;
    }
    return responseToRpcJson(await this.approvals.deleteWebAuthnCredential(id, body));
  }

  async listApprovalsRpc(status?: string | null): Promise<RpcJsonResult> {
    return responseToRpcJson(this.approvals.listApprovals(status ?? null));
  }

  async resolveApprovalRpc(id: string, payloadJson: string): Promise<RpcJsonResult> {
    const parsed = parseRpcJsonObject(payloadJson, 'Invalid approval resolution payload');
    if (!parsed.ok) return parsed.result;
    return responseToRpcJson(await this.approvals.resolveApproval(id, parsed.value));
  }

  async deleteTrustWindowRpc(id: string): Promise<RpcJsonResult> {
    return responseToRpcJson(this.approvals.deleteTrustWindow(id));
  }

  async issueLoginPasskeyOptionsRpc(): Promise<RpcJsonResult> {
    return responseToRpcJson(this.approvals.issueLoginPasskeyOptions());
  }

  async verifyLoginPasskeyAssertionRpc(payloadJson: string): Promise<RpcJsonResult> {
    const parsed = parseRpcJsonObject(payloadJson, 'Invalid passkey assertion payload');
    if (!parsed.ok) return parsed.result;
    return responseToRpcJson(await this.approvals.verifyLoginPasskeyAssertion(parsed.value));
  }

  async getSummaryRpc(): Promise<RpcJsonResult> {
    return responseToRpcJson(this.access.summary());
  }

  async createCredentialRpc(payloadJson: string): Promise<RpcJsonResult> {
    const parsed = parseRpcJsonObject(payloadJson, 'Invalid credential payload');
    if (!parsed.ok) return parsed.result;
    return responseToRpcJson(await this.credentials.createCredential(parsed.value));
  }

  async updateCredentialRpc(id: string, payloadJson: string): Promise<RpcJsonResult> {
    const parsed = parseRpcJsonObject(payloadJson, 'Invalid credential update payload');
    if (!parsed.ok) return parsed.result;
    return responseToRpcJson(await this.credentials.updateCredential(id, parsed.value));
  }

  async deleteCredentialRpc(id: string): Promise<RpcJsonResult> {
    return responseToRpcJson(this.credentials.deleteCredential(id));
  }

  async listAgentsRpc(): Promise<RpcJsonResult> {
    return responseToRpcJson(this.access.listAgents());
  }

  async createAgentRpc(payloadJson: string): Promise<RpcJsonResult> {
    const parsed = parseRpcJsonObject(payloadJson, 'Invalid agent payload');
    if (!parsed.ok) return parsed.result;
    return responseToRpcJson(await this.access.createAgent(parsed.value));
  }

  async updateAgentRpc(id: string, payloadJson: string): Promise<RpcJsonResult> {
    const parsed = parseRpcJsonObject(payloadJson, 'Invalid agent update payload');
    if (!parsed.ok) return parsed.result;
    return responseToRpcJson(this.access.updateAgent(id, parsed.value));
  }

  async toggleAgentKillRpc(id: string, payloadJson: string): Promise<RpcJsonResult> {
    const parsed = parseRpcJsonObject(payloadJson, 'Invalid agent kill payload');
    if (!parsed.ok) return parsed.result;
    return responseToRpcJson(this.access.toggleAgentKill(id, parsed.value));
  }

  async deleteAgentRpc(id: string): Promise<RpcJsonResult> {
    return responseToRpcJson(this.access.deleteAgent(id));
  }

  async listRulesRpc(agentId?: string | null): Promise<RpcJsonResult> {
    return responseToRpcJson(this.access.listRules(agentId ?? null));
  }

  async upsertRuleRpc(payloadJson: string): Promise<RpcJsonResult> {
    const parsed = parseRpcJsonObject(payloadJson, 'Invalid rule payload');
    if (!parsed.ok) return parsed.result;
    return responseToRpcJson(this.access.upsertRule(parsed.value));
  }

  async deleteRuleRpc(id: string): Promise<RpcJsonResult> {
    return responseToRpcJson(this.access.deleteRule(id));
  }

  async listQuotasRpc(): Promise<RpcJsonResult> {
    return responseToRpcJson(this.quotas.listQuotas());
  }

  async upsertQuotaRpc(payloadJson: string): Promise<RpcJsonResult> {
    const parsed = parseRpcJsonObject(payloadJson, 'Invalid quota payload');
    if (!parsed.ok) return parsed.result;
    return responseToRpcJson(this.quotas.upsertQuota(parsed.value));
  }

  async resetQuotaCircuitRpc(payloadJson: string): Promise<RpcJsonResult> {
    const parsed = parseRpcJsonObject(payloadJson, 'Invalid quota reset payload');
    if (!parsed.ok) return parsed.result;
    return responseToRpcJson(this.quotas.resetQuotaCircuit(parsed.value));
  }

  async listAuditRpc(limit?: string | null): Promise<RpcJsonResult> {
    return responseToRpcJson(this.quotas.listAudit(limit ?? null));
  }

  async listCapabilitiesRpc(): Promise<RpcJsonResult> {
    return responseToRpcJson(this.access.listCapabilities());
  }

  async createCapabilityRpc(payloadJson: string): Promise<RpcJsonResult> {
    const parsed = parseRpcJsonObject(payloadJson, 'Invalid capability payload');
    if (!parsed.ok) return parsed.result;
    return responseToRpcJson(await this.access.createCapability(parsed.value));
  }

  async revokeCapabilityRpc(id: string): Promise<RpcJsonResult> {
    return responseToRpcJson(this.access.revokeCapability(id));
  }

  override async fetch(request: Request): Promise<Response> {
    try {
      return await this.route(request);
    } catch (error) {
      console.error('GatewayDO error', error);
      return internalError(500, 'gateway_error', 'Internal gateway error');
    }
  }

  private async route(request: Request): Promise<Response> {
    const url = new URL(request.url);
    const path = url.pathname;
    const method = request.method;

    // Service Credentials
    if (path === '/credentials' && method === 'GET') return this.credentials.listCredentials();
    if (path === '/credentials' && method === 'POST') return this.credentials.createCredential(await request.json());
    const credMatch = path.match(/^\/credentials\/([^/]+)$/);
    if (credMatch) {
      const id = decodeURIComponent(credMatch[1]);
      if (method === 'PATCH') return this.credentials.updateCredential(id, await request.json());
      if (method === 'DELETE') return this.credentials.deleteCredential(id);
    }

    // Agent Connections
    if (path === '/agents' && method === 'GET') return this.access.listAgents();
    if (path === '/agents' && method === 'POST') return this.access.createAgent(await request.json());
    if (path === '/agents/authenticate' && method === 'POST') {
      return this.access.authenticateToken(await request.json());
    }
    const agentMatch = path.match(/^\/agents\/([^/]+)$/);
    if (agentMatch) {
      const id = decodeURIComponent(agentMatch[1]);
      if (method === 'PATCH') return this.access.updateAgent(id, await request.json());
      if (method === 'DELETE') return this.access.deleteAgent(id);
    }
    const agentKillMatch = path.match(/^\/agents\/([^/]+)\/kill$/);
    if (agentKillMatch && method === 'POST') {
      return this.access.toggleAgentKill(decodeURIComponent(agentKillMatch[1]), await request.json());
    }

    // Semantic Permission Rules
    if (path === '/rules' && method === 'GET') return this.access.listRules(url.searchParams.get('agentId'));
    if (path === '/rules' && method === 'PUT') return this.access.upsertRule(await request.json());
    const ruleMatch = path.match(/^\/rules\/([^/]+)$/);
    if (ruleMatch && method === 'DELETE') return this.access.deleteRule(decodeURIComponent(ruleMatch[1]));

    // Daily Tool Quotas & Usage
    if (path === '/quotas' && method === 'GET') return this.quotas.listQuotas();
    if (path === '/quotas' && method === 'PUT') return this.quotas.upsertQuota(await request.json());
    if (path === '/quotas/reset' && method === 'POST') {
      return this.quotas.resetQuotaCircuit(await request.json());
    }

    // 4-Step Pipeline Authorize + Unwrap & Execution Recording
    if (path === '/authorize' && method === 'POST') return this.authorizer.authorizeAndUnwrap(await request.json());
    if (path === '/owner-unwrap' && method === 'POST') return this.authorizer.ownerUnwrap(await request.json());
    if (path === '/record-execution' && method === 'POST') {
      return this.quotas.recordExecution(await request.json());
    }

    // Immutable Custody Audit & Cost Ledger
    if (path === '/audit' && method === 'GET') return this.quotas.listAudit(url.searchParams.get('limit'));
    if (path === '/audit/verify' && method === 'GET') return this.quotas.verifyAuditLedger();
    if (path === '/security/summary' && method === 'GET') {
      const passkeyCount =
        this.sql.one<{ count: number }>('SELECT COUNT(*) AS count FROM webauthn_credentials')
          ?.count ?? 0;
      return internalJson({
        passkeyCount,
        gatewayChainedEntries: this.quotas.getAuditChainedCount(),
      });
    }

    // Biometric WebAuthn Credentials + Challenges + Async Approvals + Trust Windows
    if (path === '/webauthn/challenges' && method === 'POST') {
      return this.approvals.issueWebAuthnChallenge(await request.json());
    }
    if (path === '/webauthn/login-options' && method === 'POST') {
      return this.approvals.issueLoginPasskeyOptions();
    }
    if (path === '/webauthn/verify-login' && method === 'POST') {
      return this.approvals.verifyLoginPasskeyAssertion(await request.json());
    }
    if (path === '/webauthn/credentials' && method === 'GET') return this.approvals.listWebAuthn();
    if (path === '/webauthn/credentials' && method === 'POST') {
      return this.approvals.registerWebAuthnCredential(await request.json());
    }
    const waDel = path.match(/^\/webauthn\/credentials\/([^/]+)$/);
    if (waDel && method === 'DELETE') {
      return this.approvals.deleteWebAuthnCredential(decodeURIComponent(waDel[1]), await safeJsonRequest(request));
    }

    if (path === '/approvals' && method === 'GET') {
      return this.approvals.listApprovals(url.searchParams.get('status'));
    }
    const approvalGet = path.match(/^\/approvals\/([^/]+)$/);
    if (approvalGet && method === 'GET') return this.approvals.getApproval(decodeURIComponent(approvalGet[1]));
    const approvalResolve = path.match(/^\/approvals\/([^/]+)\/resolve$/);
    if (approvalResolve && method === 'POST') {
      return this.approvals.resolveApproval(decodeURIComponent(approvalResolve[1]), await request.json());
    }
    const twDel = path.match(/^\/trust-windows\/([^/]+)$/);
    if (twDel && method === 'DELETE') return this.approvals.deleteTrustWindow(decodeURIComponent(twDel[1]));

    // Human E2E Encrypted Shares
    if (path === '/shares' && method === 'GET') return this.shares.listShares();
    if (path === '/shares' && method === 'POST') return this.shares.createShare(await request.json());
    const shareMatch = path.match(/^\/shares\/([^/]+)$/);
    if (shareMatch && method === 'DELETE') return this.shares.revokeShare(decodeURIComponent(shareMatch[1]));
    const shareClaim = path.match(/^\/shares\/([^/]+)\/claim$/);
    if (shareClaim && method === 'POST') return this.shares.claimShare(decodeURIComponent(shareClaim[1]));

    // Scoped Capability Tokens
    if (path === '/capabilities' && method === 'GET') return this.access.listCapabilities();
    if (path === '/capabilities' && method === 'POST') return this.access.createCapability(await request.json());
    const capDel = path.match(/^\/capabilities\/([^/]+)$/);
    if (capDel && method === 'DELETE') return this.access.revokeCapability(decodeURIComponent(capDel[1]));

    // Summary KPIs
    if (path === '/summary' && method === 'GET') return this.access.summary();

    // Mail Drafts
    if (path === '/mail-drafts' && method === 'GET') {
      return this.drafts.listDrafts(url.searchParams.get('status'));
    }
    if (path === '/mail-drafts' && method === 'POST') {
      return this.drafts.createDraft(await request.json());
    }
    const draftStatusMatch = path.match(/^\/mail-drafts\/([^/]+)\/status$/);
    if (draftStatusMatch && method === 'POST') {
      return this.drafts.recordSendStatus(decodeURIComponent(draftStatusMatch[1]), await request.json());
    }
    const draftMatch = path.match(/^\/mail-drafts\/([^/]+)$/);
    if (draftMatch) {
      const id = decodeURIComponent(draftMatch[1]);
      if (method === 'GET') return this.drafts.getDraft(id);
      if (method === 'PATCH') return this.drafts.updateDraft(id, await request.json());
      if (method === 'DELETE') return this.drafts.deleteDraft(id);
    }

    return internalError(404, 'not_found', 'Unknown gateway operation');
  }
}
