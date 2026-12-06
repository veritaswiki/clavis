import { DurableObject } from 'cloudflare:workers';
import type { ApprovalRequestDTO, AuditLedgerChainStatusDTO, MailDraftDTO, SecretShareDTO, ServiceCredentialDTO } from '@clavis/shared';
import type { Env } from '../env';
import { internalError, internalJson } from '../lib/do';
import { DoSql } from '../lib/do-sql';
import { safeJsonRequest } from '../lib/http';
import { GatewayAccessStore } from './gateway/agents-access';
import { ApprovalService } from './gateway/approvals';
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
      this.initSchema();
    });
    this.secrets = new SecretBox(this.sql, env, ctx.storage);
    this.quotas = new QuotasAuditStore(this.sql);
    this.credentials = new GatewayCredentialStore(this.sql, this.secrets);
    this.access = new GatewayAccessStore(this.sql);
    this.authorizer = new CustodyAuthorizer(this.sql, this.secrets, this.quotas);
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

  private initSchema(): void {
    this.sql.exec(`
      CREATE TABLE IF NOT EXISTS gateway_meta (
        key TEXT PRIMARY KEY,
        value TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS service_credentials (
        id TEXT PRIMARY KEY,
        identity_id TEXT,
        service TEXT NOT NULL,
        group_name TEXT NOT NULL DEFAULT 'default',
        connector_kind TEXT NOT NULL,
        connector_family TEXT NOT NULL,
        credential_type TEXT NOT NULL,
        owner_mode TEXT NOT NULL,
        assigned_agent_id TEXT,
        label TEXT NOT NULL,
        allowed_domains_json TEXT NOT NULL,
        allowed_paths_json TEXT NOT NULL DEFAULT '[]',
        denied_paths_json TEXT NOT NULL DEFAULT '[]',
        allowed_methods_json TEXT NOT NULL,
        auth_injection_json TEXT NOT NULL,
        probe_url TEXT,
        secret_ciphertext TEXT NOT NULL,
        secret_iv TEXT NOT NULL,
        secret_fingerprint TEXT NOT NULL,
        source TEXT NOT NULL DEFAULT 'console',
        status TEXT NOT NULL DEFAULT 'active',
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        last_used_at TEXT
      );
      CREATE INDEX IF NOT EXISTS idx_gw_creds_service ON service_credentials(service);
      CREATE INDEX IF NOT EXISTS idx_gw_creds_group ON service_credentials(group_name);
      CREATE INDEX IF NOT EXISTS idx_gw_creds_identity ON service_credentials(identity_id);
      CREATE INDEX IF NOT EXISTS idx_gw_creds_status_updated ON service_credentials(status, updated_at DESC);

      CREATE TABLE IF NOT EXISTS agent_connections (
        id TEXT PRIMARY KEY,
        name TEXT NOT NULL,
        client_type TEXT NOT NULL DEFAULT 'mcp',
        token_hash TEXT NOT NULL UNIQUE,
        token_prefix TEXT NOT NULL,
        expires_at TEXT NOT NULL,
        killed_at TEXT,
        last_active_at TEXT,
        default_tier TEXT NOT NULL DEFAULT 'off',
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_gw_agents_created ON agent_connections(created_at DESC);

      CREATE TABLE IF NOT EXISTS permission_rules (
        id TEXT PRIMARY KEY,
        agent_id TEXT NOT NULL,
        target_kind TEXT NOT NULL,
        target_pattern TEXT NOT NULL,
        connector_family TEXT NOT NULL,
        tier TEXT NOT NULL,
        allow_jit_lease INTEGER NOT NULL DEFAULT 0,
        max_lease_ttl_seconds INTEGER NOT NULL DEFAULT 900,
        updated_at TEXT NOT NULL,
        UNIQUE(agent_id, target_kind, target_pattern, connector_family)
      );
      CREATE INDEX IF NOT EXISTS idx_gw_rules_agent ON permission_rules(agent_id);
      CREATE INDEX IF NOT EXISTS idx_gw_rules_target ON permission_rules(target_kind, target_pattern);

      CREATE TABLE IF NOT EXISTS tool_quotas (
        id TEXT PRIMARY KEY,
        credential_id TEXT NOT NULL,
        tool_name TEXT NOT NULL,
        daily_call_limit INTEGER NOT NULL,
        daily_cost_limit_usd REAL,
        updated_at TEXT NOT NULL,
        UNIQUE(credential_id, tool_name)
      );

      CREATE TABLE IF NOT EXISTS tool_usage (
        date_utc TEXT NOT NULL,
        credential_id TEXT NOT NULL,
        tool_name TEXT NOT NULL,
        calls_used INTEGER NOT NULL DEFAULT 0,
        cost_used_usd REAL NOT NULL DEFAULT 0,
        stopped_at TEXT,
        PRIMARY KEY (date_utc, credential_id, tool_name)
      );
      CREATE INDEX IF NOT EXISTS idx_gw_tool_usage_cred ON tool_usage(credential_id, date_utc);

      CREATE TABLE IF NOT EXISTS custody_audit (
        id TEXT PRIMARY KEY,
        outcome TEXT NOT NULL,
        refusal_reason TEXT,
        agent_id TEXT,
        agent_name TEXT NOT NULL,
        credential_id TEXT,
        service TEXT NOT NULL,
        tool_name TEXT NOT NULL,
        action_summary TEXT NOT NULL,
        target_host TEXT,
        http_method TEXT,
        http_status INTEGER,
        cost_estimate_usd REAL NOT NULL DEFAULT 0,
        latency_ms INTEGER NOT NULL DEFAULT 0,
        created_at TEXT NOT NULL,
        seq INTEGER,
        prev_hash TEXT,
        entry_hash TEXT
      );
      CREATE INDEX IF NOT EXISTS idx_gw_audit_created ON custody_audit(created_at DESC);

      CREATE TABLE IF NOT EXISTS consumed_auth_proofs (
        jti_hash TEXT PRIMARY KEY,
        expires_at TEXT NOT NULL,
        consumed_at TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_gw_consumed_proofs_expires ON consumed_auth_proofs(expires_at);

      CREATE TABLE IF NOT EXISTS approval_requests (
        id TEXT PRIMARY KEY,
        agent_id TEXT NOT NULL,
        agent_name TEXT NOT NULL,
        credential_id TEXT,
        service TEXT NOT NULL,
        tool_name TEXT NOT NULL,
        scope_summary TEXT NOT NULL,
        scope_digest TEXT,
        challenge TEXT NOT NULL,
        status TEXT NOT NULL DEFAULT 'pending',
        trust_window_minutes INTEGER,
        verified_with_biometric INTEGER NOT NULL DEFAULT 0,
        created_at TEXT NOT NULL,
        expires_at TEXT NOT NULL,
        resolved_at TEXT,
        consumed_at TEXT
      );
      CREATE INDEX IF NOT EXISTS idx_gw_approvals_status ON approval_requests(status, created_at DESC);
      CREATE INDEX IF NOT EXISTS idx_gw_approvals_status_expires ON approval_requests(status, expires_at);
      CREATE INDEX IF NOT EXISTS idx_gw_approvals_agent_status ON approval_requests(agent_id, status, expires_at);
      CREATE INDEX IF NOT EXISTS idx_gw_approvals_cred ON approval_requests(credential_id);

      CREATE TABLE IF NOT EXISTS webauthn_challenges (
        id TEXT PRIMARY KEY,
        purpose TEXT NOT NULL,
        challenge TEXT NOT NULL,
        target_id TEXT,
        created_at TEXT NOT NULL,
        expires_at TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_gw_wa_challenges_expires ON webauthn_challenges(expires_at);
      CREATE INDEX IF NOT EXISTS idx_gw_wa_challenges_purpose_created ON webauthn_challenges(purpose, created_at DESC);

      CREATE TABLE IF NOT EXISTS trust_windows (
        id TEXT PRIMARY KEY,
        agent_id TEXT NOT NULL,
        credential_id TEXT NOT NULL,
        scope TEXT NOT NULL,
        created_at TEXT NOT NULL,
        expires_at TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_gw_trust_agent ON trust_windows(agent_id, credential_id);
      CREATE INDEX IF NOT EXISTS idx_gw_trust_agent_expires ON trust_windows(agent_id, credential_id, expires_at);
      CREATE INDEX IF NOT EXISTS idx_gw_trust_expires ON trust_windows(expires_at DESC);
      CREATE INDEX IF NOT EXISTS idx_gw_trust_cred ON trust_windows(credential_id);

      CREATE TABLE IF NOT EXISTS webauthn_credentials (
        id TEXT PRIMARY KEY,
        credential_id TEXT NOT NULL UNIQUE,
        label TEXT NOT NULL,
        public_key_spki TEXT NOT NULL,
        algorithm TEXT NOT NULL DEFAULT 'ES256',
        transports_json TEXT NOT NULL DEFAULT '["internal"]',
        sign_count INTEGER NOT NULL DEFAULT 0,
        created_at TEXT NOT NULL,
        last_used_at TEXT
      );

      CREATE TABLE IF NOT EXISTS secret_shares (
        id TEXT PRIMARY KEY,
        label TEXT NOT NULL,
        crypto_version TEXT NOT NULL,
        envelope TEXT NOT NULL,
        sender_public_key_jwk TEXT,
        burn_after_reading INTEGER NOT NULL DEFAULT 1,
        max_views INTEGER NOT NULL DEFAULT 1,
        views_used INTEGER NOT NULL DEFAULT 0,
        expires_at TEXT NOT NULL,
        revoked_at TEXT,
        created_at TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_gw_shares_created ON secret_shares(created_at DESC);

      CREATE TABLE IF NOT EXISTS capability_tokens (
        id TEXT PRIMARY KEY,
        label TEXT NOT NULL,
        token_hash TEXT NOT NULL UNIQUE,
        token_prefix TEXT NOT NULL,
        credential_ids_json TEXT NOT NULL,
        allowed_tools_json TEXT NOT NULL,
        tier TEXT NOT NULL,
        daily_call_limit INTEGER NOT NULL DEFAULT 100,
        usage_date_utc TEXT,
        calls_today INTEGER NOT NULL DEFAULT 0,
        expires_at TEXT NOT NULL,
        revoked_at TEXT,
        last_used_at TEXT,
        created_at TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_gw_caps_created ON capability_tokens(created_at DESC);

      CREATE TABLE IF NOT EXISTS mail_drafts (
        id TEXT PRIMARY KEY,
        agent_id TEXT NOT NULL,
        identity_id TEXT NOT NULL,
        to_address TEXT NOT NULL,
        subject TEXT NOT NULL,
        body TEXT NOT NULL,
        status TEXT NOT NULL DEFAULT 'draft',
        sent_via TEXT,
        sent_at TEXT,
        send_error TEXT,
        created_at TEXT NOT NULL,
        updated_at TEXT
      );
    `);
    // Safe migrations for existing local/dev SQLite databases
    for (const stmt of [
      'ALTER TABLE approval_requests ADD COLUMN scope_digest TEXT',
      "ALTER TABLE mail_drafts ADD COLUMN status TEXT NOT NULL DEFAULT 'draft'",
      'ALTER TABLE mail_drafts ADD COLUMN sent_via TEXT',
      'ALTER TABLE mail_drafts ADD COLUMN sent_at TEXT',
      'ALTER TABLE mail_drafts ADD COLUMN send_error TEXT',
      'ALTER TABLE mail_drafts ADD COLUMN updated_at TEXT',
      "ALTER TABLE service_credentials ADD COLUMN allowed_paths_json TEXT NOT NULL DEFAULT '[]'",
      "ALTER TABLE service_credentials ADD COLUMN denied_paths_json TEXT NOT NULL DEFAULT '[]'",
      'ALTER TABLE custody_audit ADD COLUMN seq INTEGER',
      'ALTER TABLE custody_audit ADD COLUMN prev_hash TEXT',
      'ALTER TABLE custody_audit ADD COLUMN entry_hash TEXT',
    ]) {
      try {
        this.sql.exec(stmt);
      } catch {
        // Column already exists
      }
    }
    this.sql.exec('CREATE UNIQUE INDEX IF NOT EXISTS idx_gw_audit_seq ON custody_audit(seq)');
    this.sql.exec(
      'CREATE INDEX IF NOT EXISTS idx_gw_drafts_status_updated ON mail_drafts(status, updated_at DESC, created_at DESC)',
    );
    this.sql.exec(
      'CREATE INDEX IF NOT EXISTS idx_gw_drafts_status_created ON mail_drafts(status, created_at DESC)',
    );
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
