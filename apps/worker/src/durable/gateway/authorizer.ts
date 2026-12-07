import {
  classifyToolOperation,
  validateUpstreamTarget,
  type ConnectorFamily,
} from '@clavis/shared';
import { internalError, internalJson } from '../../lib/do';
import type { DoSql } from '../../lib/do-sql';
import { futureIso, nowIso, randomToken } from '../../lib/ids';
import type { TransactionStorage } from '../../lib/kek-wrap';
import type { AuthorizeRpcResult, OwnerUnwrapRpcResult } from '../rpc-contracts';
import { expireStaleApprovals } from './approvals';
import {
  canConsumeApprovalRow,
  checkCapabilityScope,
  checkCredentialOwnership,
  checkCredentialTargetPolicy,
  evaluateAccessDecision,
  isTrustWindowMatch,
  resolveEffectiveTierForPrincipal,
  type AuthorizeInput,
  type PolicyRefusal,
} from './policy-eval';
import type { QuotasAuditStore } from './quotas-audit';
import type { SecretBox } from './secret-box';
import {
  toApprovalDto,
  toCredentialDto,
  toRuleDto,
  todayUtc,
  type ApprovalRow,
  type CapabilityRow,
  type CredentialRow,
  type RuleRow,
  type TrustWindowRow,
} from './types';

/**
 * Step 1 of the 4-Step Key-Custody Pipeline: load SQLite state, delegate pure
 * policy checks to `policy-eval.ts`, create/deduplicate approvals, reserve
 * Daily Limits slots synchronously (H1), and unwrap encrypted secrets.
 */
export class CustodyAuthorizer {
  constructor(
    private readonly sql: DoSql,
    private readonly secrets: SecretBox,
    private readonly quotas: QuotasAuditStore,
    private readonly storage?: TransactionStorage,
  ) {}

  private runSyncTx<T>(fn: () => T): T {
    return this.storage ? this.storage.transactionSync(fn) : fn();
  }

  /**
   * Owner-initiated credential unwrap path (`credential.probe` or `mail.send`):
   * bypasses AI ownership/tier/quota gates so the owner can probe Human-Only keys
   * or send mail drafts via BYO providers, while enforcing active credential status,
   * strict anti-SSRF validation, and accurate tool-attributed audit logging.
   */
  async ownerUnwrapResult(body: unknown): Promise<OwnerUnwrapRpcResult> {
    const input = (body && typeof body === 'object' ? body : null) as {
      credentialId?: unknown;
      toolName?: unknown;
      httpMethod?: unknown;
      url?: unknown;
      allowLocalhostHttp?: unknown;
    } | null;
    const credentialId = typeof input?.credentialId === 'string' ? input.credentialId.trim() : '';
    if (!credentialId) {
      return {
        authorized: false,
        status: 404,
        code: 'credential_not_found',
        error: 'Service credential not found',
      };
    }
    const toolName = input?.toolName === 'mail.send' ? 'mail.send' : 'credential.probe';
    const httpMethod =
      typeof input?.httpMethod === 'string' && input.httpMethod.trim()
        ? input.httpMethod.trim().toUpperCase()
        : toolName === 'mail.send'
          ? 'POST'
          : 'GET';
    const cred = this.sql.one<CredentialRow>(
      'SELECT * FROM service_credentials WHERE id = ?',
      credentialId,
    );
    if (!cred) {
      return {
        authorized: false,
        status: 404,
        code: 'credential_not_found',
        error: 'Service credential not found',
      };
    }
    const refuseOwner = async (reason: string, actionSummary: string): Promise<OwnerUnwrapRpcResult> => {
      const auditId = await this.quotas.insertAudit({
        outcome: 'refused',
        refusalReason: reason,
        agentId: 'owner-console',
        agentName: 'Owner Console',
        credentialId: cred.id,
        service: cred.service,
        toolName,
        actionSummary,
        targetHost: null,
        httpMethod,
        httpStatus: 403,
        costEstimateUsd: 0,
        latencyMs: 0,
      });
      return { authorized: false, status: 403, error: reason, auditId };
    };
    if (cred.status !== 'active') {
      return refuseOwner(
        `Credential "${cred.label}" is ${cred.status}`,
        `Owner ${toolName} blocked (credential ${cred.status})`,
      );
    }
    const allowedDomains = JSON.parse(cred.allowed_domains_json) as string[];
    const url = typeof input?.url === 'string' ? input.url : undefined;
    const targetUrl =
      url ?? cred.probe_url ?? `https://${allowedDomains[0].replace(/^\*\./, '')}/`;
    const targetCheck = validateUpstreamTarget(targetUrl, allowedDomains, {
      allowLocalhostHttp: input?.allowLocalhostHttp === true,
    });
    if (!targetCheck.ok) {
      return refuseOwner(targetCheck.reason, `Owner ${toolName} blocked (${targetUrl})`);
    }
    const secretValue = await this.secrets.decryptSecret(cred);
    this.sql.exec('UPDATE service_credentials SET last_used_at = ? WHERE id = ?', nowIso(), cred.id);
    return {
      authorized: true,
      credential: toCredentialDto(cred),
      secretValue,
      targetUrl: targetCheck.url.toString(),
      targetHost: targetCheck.hostname,
    };
  }

  async ownerUnwrap(body: unknown): Promise<Response> {
    const result = await this.ownerUnwrapResult(body);
    if (!result.authorized && result.status === 404) {
      return internalError(
        404,
        result.code ?? 'credential_not_found',
        result.error ?? 'Service credential not found',
      );
    }
    return internalJson(result);
  }

  async authorizeAndUnwrap(body: unknown): Promise<Response> {
    return internalJson(await this.authorizeAndUnwrapResult(body));
  }

  async authorizeAndUnwrapResult(body: unknown): Promise<AuthorizeRpcResult> {
    const input = body as AuthorizeInput | null | undefined;
    if (
      !input ||
      typeof input !== 'object' ||
      !input.principal ||
      typeof input.principal !== 'object' ||
      typeof input.principal.id !== 'string' ||
      !input.principal.id ||
      typeof input.toolName !== 'string' ||
      !input.toolName.trim()
    ) {
      return {
        authorized: false,
        outcome: 'refused',
        status: 400,
        refusalReason: 'Invalid authorization request',
      };
    }
    const { principal, toolName } = input;
    const now = nowIso();
    const today = todayUtc();
    const costEst =
      typeof input.costEstimateUsd === 'number' && input.costEstimateUsd >= 0
        ? input.costEstimateUsd
        : 0;

    let cred: CredentialRow | null = null;
    let serviceName = input.service ?? 'unknown';
    let validatedTargetHost: string | null = input.targetHost ?? null;

    const refuse = async (
      reason: string,
      status = 403,
      opts: {
        credentialId?: string | null;
        httpMethod?: string | null;
        stoppedForToday?: boolean;
      } = {},
    ): Promise<AuthorizeRpcResult> => {
      const auditId = await this.quotas.insertAudit({
        outcome: 'refused',
        refusalReason: reason,
        agentId: principal.id,
        agentName: principal.name,
        credentialId: opts.credentialId !== undefined ? opts.credentialId : (cred?.id ?? null),
        service: serviceName,
        toolName,
        actionSummary: input.actionSummary,
        targetHost: validatedTargetHost,
        httpMethod: opts.httpMethod !== undefined ? opts.httpMethod : (input.httpMethod ?? null),
        httpStatus: status,
        costEstimateUsd: 0,
        latencyMs: 0,
      });
      return {
        authorized: false,
        outcome: 'refused',
        status,
        ...(opts.stoppedForToday ? { stoppedForToday: true } : {}),
        auditId,
        refusalReason: reason,
      };
    };

    const refusePolicy = (failure: PolicyRefusal): Promise<AuthorizeRpcResult> =>
      refuse(failure.reason, failure.status ?? 403, {
        credentialId: failure.credentialId,
        httpMethod: failure.httpMethod,
        stoppedForToday: failure.stoppedForToday,
      });

    // 1a. Verify connection is active (kill switch & expiry)
    if (principal.status === 'killed') {
      return refuse('Connection has been shut off by the kill switch', 403, {
        credentialId: input.credentialId ?? null,
      });
    }
    if (principal.status === 'expired') {
      return refuse('Connection access deadline has expired', 403, {
        credentialId: input.credentialId ?? null,
      });
    }

    // 1b. Resolve credential (optional for mail connector)
    cred = this.resolveCredential(input);
    const connectorFamily: ConnectorFamily =
      input.connectorFamily ?? cred?.connector_family ?? 'api';
    serviceName =
      cred?.service ?? input.service ?? (connectorFamily === 'mail' ? 'Clavis Mail' : 'unknown');
    const quotaCredKey = cred?.id ?? 'mail';

    if (connectorFamily !== 'mail') {
      const ownerCheck = checkCredentialOwnership(cred, serviceName, principal);
      if (!ownerCheck.ok) return refusePolicy(ownerCheck);
    }

    // 1c. Capability Token scoping (B2 + H1 fresh SQLite state)
    if (principal.kind === 'capability') {
      const capRow =
        connectorFamily !== 'mail' && toolName !== 'jit.lease'
          ? (this.sql.one<CapabilityRow>('SELECT * FROM capability_tokens WHERE id = ?', principal.id) ??
            null)
          : null;
      const capCheck = checkCapabilityScope(capRow, cred, connectorFamily, toolName, today, Date.now());
      if (!capCheck.ok) return refusePolicy(capCheck);
    }

    // 1c-2. M3: Validate allowedMethods, anti-SSRF & URL path policy BEFORE approvals, quotas, or unwrap
    let validatedTargetUrl: string | null = null;
    if (cred && connectorFamily !== 'mail' && toolName !== 'jit.lease') {
      const targetPolicy = checkCredentialTargetPolicy(cred, {
        httpMethod: input.httpMethod,
        targetUrl: input.targetUrl,
        toolName,
        allowLocalhostHttp: input.allowLocalhostHttp,
      });
      if (!targetPolicy.ok) return refusePolicy(targetPolicy);
      validatedTargetUrl = targetPolicy.targetUrl;
      if (targetPolicy.targetHost !== null) validatedTargetHost = targetPolicy.targetHost;
    }

    // 1d. Semantic Permission Tier evaluation (credential > group > wildcard > default)
    const rules =
      principal.kind === 'agent'
        ? this.sql
            .all<RuleRow>('SELECT * FROM permission_rules WHERE agent_id = ?', principal.id)
            .map(toRuleDto)
        : [];
    const effective = resolveEffectiveTierForPrincipal(principal, rules, cred, connectorFamily);
    const operation = classifyToolOperation(toolName, input.httpMethod);
    const hasTrustWindow = this.hasActiveTrustWindow(principal.id, quotaCredKey, operation === 'read');
    const scopeDigest = input.scopeDigest ?? null;
    const hasValidExplicitApproval =
      !hasTrustWindow && input.approvalId
        ? this.canConsumeExplicitApproval(
            input.approvalId,
            principal.id,
            quotaCredKey,
            toolName,
            input.actionSummary,
            scopeDigest,
          )
        : false;

    const { decision } = evaluateAccessDecision({
      connectorFamily,
      tier: effective.tier,
      allowJitLease: effective.allowJitLease,
      toolName,
      httpMethod: input.httpMethod,
      hasActiveTrustOrApproval: hasTrustWindow || hasValidExplicitApproval,
    });

    if (decision.decision === 'deny') return refuse(decision.reason);
    if (decision.decision === 'confirm') {
      return this.requestOrDeduplicateApproval({
        input,
        cred,
        serviceName,
        quotaCredKey,
        scopeDigest,
        validatedTargetHost,
        reason: decision.reason,
        now,
        refuse,
      });
    }

    let secretValue: string | null = null;
    if (cred && input.needSecret !== false) {
      secretValue = await this.secrets.decryptSecret(cred);
    }

    const commitOutcome = this.runSyncTx(() => {
      if (hasValidExplicitApproval && input.approvalId) {
        const stillValid = this.canConsumeExplicitApproval(
          input.approvalId,
          principal.id,
          quotaCredKey,
          toolName,
          input.actionSummary,
          scopeDigest,
        );
        if (!stillValid) {
          return { ok: false as const, reason: 'approval_consumed' as const };
        }
      }

      const reservation = this.quotas.reserveQuotaSlot(today, quotaCredKey, toolName, costEst, now);
      if (!reservation.allowed) {
        return { ok: false as const, reason: 'quota_exhausted' as const, reservation };
      }

      if (hasValidExplicitApproval && input.approvalId) {
        this.sql.exec(
          'UPDATE approval_requests SET consumed_at = ? WHERE id = ? AND consumed_at IS NULL',
          now,
          input.approvalId,
        );
      }

      if (principal.kind === 'capability') {
        this.sql.exec(
          `UPDATE capability_tokens
           SET calls_today = CASE WHEN usage_date_utc = ? THEN calls_today + 1 ELSE 1 END,
               usage_date_utc = ?,
               last_used_at = ?
           WHERE id = ?`,
          today,
          today,
          now,
          principal.id,
        );
      }
      if (cred) {
        this.sql.exec('UPDATE service_credentials SET last_used_at = ? WHERE id = ?', now, cred.id);
      }

      return { ok: true as const, reservation };
    });

    if (!commitOutcome.ok) {
      if (commitOutcome.reason === 'approval_consumed') {
        return refuse('Approval request is no longer valid or was already consumed', 409);
      }
      return refuse(
        `Daily limit reached for ${toolName} on ${serviceName} (${commitOutcome.reservation.usedCalls}/${commitOutcome.reservation.quota.dailyCallLimit} — Stopped for today)`,
        429,
        { stoppedForToday: true },
      );
    }

    return {
      authorized: true,
      credential: cred ? toCredentialDto(cred) : null,
      secretValue,
      maxLeaseTtlSeconds: effective.maxLeaseTtlSeconds,
      quotaCredKey,
      quota: commitOutcome.reservation.quota,
      stoppedForToday: commitOutcome.reservation.hitLimitNow,
      targetUrl: validatedTargetUrl,
      targetHost: validatedTargetHost,
    };
  }

  private resolveCredential(input: AuthorizeInput): CredentialRow | null {
    if (input.credentialId) {
      return (
        this.sql.one<CredentialRow>(
          'SELECT * FROM service_credentials WHERE id = ?',
          input.credentialId,
        ) ?? null
      );
    }
    if (input.service && input.connectorFamily !== 'mail') {
      return (
        this.sql.one<CredentialRow>(
          'SELECT * FROM service_credentials WHERE lower(service) = lower(?) AND status = ? ORDER BY updated_at DESC LIMIT 1',
          input.service,
          'active',
        ) ?? null
      );
    }
    return null;
  }

  private async requestOrDeduplicateApproval(params: {
    input: AuthorizeInput;
    cred: CredentialRow | null;
    serviceName: string;
    quotaCredKey: string;
    scopeDigest: string | null;
    validatedTargetHost: string | null;
    reason: string;
    now: string;
    refuse: (reason: string, status?: number) => Promise<AuthorizeRpcResult>;
  }): Promise<AuthorizeRpcResult> {
    const { input, cred, serviceName, quotaCredKey, scopeDigest, validatedTargetHost, reason, now } =
      params;
    const { principal, toolName } = input;

    // M6: Expire stale approvals, deduplicate identical pending approval, and cap pending approvals per agent
    expireStaleApprovals(this.sql);
    const existingPending = scopeDigest
      ? this.sql.one<ApprovalRow>(
          `SELECT * FROM approval_requests
           WHERE agent_id = ? AND COALESCE(credential_id, 'mail') = ? AND tool_name = ?
             AND scope_digest = ? AND status = 'pending' AND expires_at > ?
           ORDER BY created_at DESC LIMIT 1`,
          principal.id,
          quotaCredKey,
          toolName,
          scopeDigest,
          now,
        )
      : this.sql.one<ApprovalRow>(
          `SELECT * FROM approval_requests
           WHERE agent_id = ? AND COALESCE(credential_id, 'mail') = ? AND tool_name = ?
             AND scope_summary = ? AND status = 'pending' AND expires_at > ?
           ORDER BY created_at DESC LIMIT 1`,
          principal.id,
          quotaCredKey,
          toolName,
          input.actionSummary,
          now,
        );

    const insertPendingAudit = () =>
      this.quotas.insertAudit({
        outcome: 'pending_approval',
        refusalReason: reason,
        agentId: principal.id,
        agentName: principal.name,
        credentialId: cred?.id ?? null,
        service: serviceName,
        toolName,
        actionSummary: input.actionSummary,
        targetHost: validatedTargetHost,
        httpMethod: input.httpMethod ?? null,
        httpStatus: 202,
        costEstimateUsd: 0,
        latencyMs: 0,
      });

    if (existingPending) {
      return {
        authorized: false,
        outcome: 'pending_approval',
        status: 202,
        auditId: await insertPendingAudit(),
        approval: toApprovalDto(existingPending),
        refusalReason: reason,
        deduplicated: true,
      };
    }

    const pendingCount =
      this.sql.one<{ count: number }>(
        "SELECT COUNT(*) as count FROM approval_requests WHERE agent_id = ? AND status = 'pending' AND expires_at > ?",
        principal.id,
        now,
      )?.count ?? 0;
    if (pendingCount >= 10) {
      return params.refuse('Too many pending approval requests for this agent (limit 10)', 429);
    }

    const approvalId = crypto.randomUUID();
    const challenge = randomToken(24);
    const expiresAt = futureIso(5 * 60);
    this.sql.exec(
      `INSERT INTO approval_requests (
        id, agent_id, agent_name, credential_id, service, tool_name,
        scope_summary, scope_digest, challenge, status, trust_window_minutes,
        verified_with_biometric, created_at, expires_at, resolved_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending', NULL, 0, ?, ?, NULL)`,
      approvalId,
      principal.id,
      principal.name,
      cred?.id ?? null,
      serviceName,
      toolName,
      input.actionSummary,
      scopeDigest,
      challenge,
      now,
      expiresAt,
    );
    const approval = toApprovalDto(
      this.sql.one<ApprovalRow>('SELECT * FROM approval_requests WHERE id = ?', approvalId)!,
    );
    return {
      authorized: false,
      outcome: 'pending_approval',
      status: 202,
      auditId: await insertPendingAudit(),
      approval,
      refusalReason: reason,
    };
  }

  private hasActiveTrustWindow(agentId: string, credentialKey: string, isRead: boolean): boolean {
    const rows = this.sql.all<TrustWindowRow>(
      'SELECT * FROM trust_windows WHERE agent_id = ? AND credential_id = ? AND expires_at > ?',
      agentId,
      credentialKey,
      nowIso(),
    );
    return isTrustWindowMatch(rows, isRead);
  }

  private canConsumeExplicitApproval(
    approvalId: string,
    agentId: string,
    credentialKey: string,
    toolName: string,
    actionSummary: string,
    scopeDigest: string | null,
  ): boolean {
    const row =
      this.sql.one<ApprovalRow>(
        'SELECT * FROM approval_requests WHERE id = ? AND agent_id = ? AND tool_name = ?',
        approvalId,
        agentId,
        toolName,
      ) ?? null;
    return canConsumeApprovalRow(row, credentialKey, actionSummary, scopeDigest, Date.now());
  }
}
