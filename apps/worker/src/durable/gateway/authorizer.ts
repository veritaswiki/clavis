import {
  classifyToolOperation,
  evaluatePermissionTier,
  resolveEffectiveRule,
  validateUpstreamTarget,
  type ConnectorFamily,
  type CustodyOutcome,
} from '@clavis/shared';
import { internalError, internalJson } from '../../lib/do';
import type { DoSql } from '../../lib/do-sql';
import { futureIso, nowIso, randomToken } from '../../lib/ids';
import { expireStaleApprovals } from './approvals';
import type { QuotasAuditStore } from './quotas-audit';
import type { SecretBox } from './secret-box';
import {
  toApprovalDto,
  toCredentialDto,
  toRuleDto,
  todayUtc,
  type AgentPrincipal,
  type ApprovalRow,
  type CapabilityRow,
  type CredentialRow,
  type RuleRow,
  type TrustWindowRow,
  type UsageRow,
} from './types';

/**
 * Step 1 of the 4-Step Key-Custody Pipeline: authorize, check anti-SSRF/methods/tier,
 * consume approvals, reserve Daily Limits slots synchronously (H1), and unwrap secrets.
 */
export class CustodyAuthorizer {
  constructor(
    private readonly sql: DoSql,
    private readonly secrets: SecretBox,
    private readonly quotas: QuotasAuditStore,
  ) {}

  /**
   * Owner-initiated credential unwrap path (`credential.probe` or `mail.send`):
   * bypasses AI ownership/tier/quota gates so the owner can probe Human-Only keys
   * or send mail drafts via BYO providers, while enforcing active credential status,
   * strict anti-SSRF validation, and accurate tool-attributed audit logging.
   */
  async ownerUnwrap(body: unknown): Promise<Response> {
    const input = body as {
      credentialId: string;
      toolName?: 'credential.probe' | 'mail.send';
      httpMethod?: string;
      url?: string;
      allowLocalhostHttp?: boolean;
    };
    const toolName = input.toolName === 'mail.send' ? 'mail.send' : 'credential.probe';
    const httpMethod =
      typeof input.httpMethod === 'string' && input.httpMethod.trim()
        ? input.httpMethod.trim().toUpperCase()
        : toolName === 'mail.send'
          ? 'POST'
          : 'GET';
    const cred = this.sql.one<CredentialRow>(
      'SELECT * FROM service_credentials WHERE id = ?',
      input.credentialId,
    );
    if (!cred) {
      return internalError(404, 'credential_not_found', 'Service credential not found');
    }
    const refuseOwner = (reason: string, actionSummary: string): Response => {
      const auditId = this.quotas.insertAudit({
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
      return internalJson({ authorized: false, status: 403, error: reason, auditId });
    };
    if (cred.status !== 'active') {
      return refuseOwner(
        `Credential "${cred.label}" is ${cred.status}`,
        `Owner ${toolName} blocked (credential ${cred.status})`,
      );
    }
    const allowedDomains = JSON.parse(cred.allowed_domains_json) as string[];
    const targetUrl =
      input.url ?? cred.probe_url ?? `https://${allowedDomains[0].replace(/^\*\./, '')}/`;
    const targetCheck = validateUpstreamTarget(targetUrl, allowedDomains, {
      allowLocalhostHttp: input.allowLocalhostHttp,
    });
    if (!targetCheck.ok) {
      return refuseOwner(targetCheck.reason, `Owner ${toolName} blocked (${targetUrl})`);
    }
    const secretValue = await this.secrets.decryptSecret(cred);
    this.sql.exec('UPDATE service_credentials SET last_used_at = ? WHERE id = ?', nowIso(), cred.id);
    return internalJson({
      authorized: true,
      credential: toCredentialDto(cred),
      secretValue,
      targetUrl: targetCheck.url.toString(),
      targetHost: targetCheck.hostname,
    });
  }

  async authorizeAndUnwrap(body: unknown): Promise<Response> {
    const input = body as {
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
    };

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

    const refuse = (
      reason: string,
      status = 403,
      opts: {
        credentialId?: string | null;
        httpMethod?: string | null;
        stoppedForToday?: boolean;
      } = {},
    ): Response => {
      const auditId = this.quotas.insertAudit({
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
      return internalJson({
        authorized: false,
        outcome: 'refused',
        status,
        ...(opts.stoppedForToday ? { stoppedForToday: true } : {}),
        auditId,
        refusalReason: reason,
      });
    };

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
    if (input.credentialId) {
      cred = this.sql.one<CredentialRow>(
        'SELECT * FROM service_credentials WHERE id = ?',
        input.credentialId,
      );
    } else if (input.service && input.connectorFamily !== 'mail') {
      cred = this.sql.one<CredentialRow>(
        'SELECT * FROM service_credentials WHERE lower(service) = lower(?) AND status = ? ORDER BY updated_at DESC LIMIT 1',
        input.service,
        'active',
      );
    }

    const connectorFamily: ConnectorFamily =
      input.connectorFamily ?? cred?.connector_family ?? 'api';
    serviceName =
      cred?.service ?? input.service ?? (connectorFamily === 'mail' ? 'Clavis Mail' : 'unknown');
    const quotaCredKey = cred?.id ?? 'mail';

    if (connectorFamily !== 'mail') {
      if (!cred) {
        return refuse(`Service credential "${serviceName}" not found`, 404, { credentialId: null });
      }
      if (cred.status !== 'active') return refuse(`Credential "${cred.label}" is ${cred.status}`);
      if (cred.owner_mode === 'human') {
        return refuse('Credential is assigned to Human-only ownership; AI access is blocked');
      }
      if (
        cred.owner_mode === 'agent' &&
        (principal.kind !== 'agent' ||
          (cred.assigned_agent_id !== null && cred.assigned_agent_id !== principal.id))
      ) {
        return refuse('Credential is assigned exclusively to a specific AI agent');
      }
    }

    // 1c. Capability Token scoping (B2 + H1 fresh SQLite state)
    if (principal.kind === 'capability') {
      if (connectorFamily === 'mail') {
        return refuse('Scoped Capability Tokens cannot access Clavis Mail', 403, {
          credentialId: null,
        });
      }
      if (toolName === 'jit.lease') {
        return refuse('Scoped Capability Tokens grant proxy invocation only, never JIT leases');
      }
      const capRow = this.sql.one<CapabilityRow>(
        'SELECT * FROM capability_tokens WHERE id = ?',
        principal.id,
      );
      if (!capRow || capRow.revoked_at || Date.parse(capRow.expires_at) <= Date.now()) {
        return refuse('Capability token is revoked or expired');
      }
      const allowedCredIds = JSON.parse(capRow.credential_ids_json) as string[];
      const allowedTools = JSON.parse(capRow.allowed_tools_json) as string[];
      if (!cred || !allowedCredIds.includes(cred.id)) {
        return refuse('Capability token is not scoped to this credential');
      }
      if (!allowedTools.includes(toolName)) {
        return refuse(`Capability token does not allow tool "${toolName}"`);
      }
      const freshCallsToday = capRow.usage_date_utc === today ? capRow.calls_today : 0;
      if (freshCallsToday >= capRow.daily_call_limit) {
        return refuse('Capability token daily call limit reached (Stopped for today)', 429, {
          stoppedForToday: true,
        });
      }
    }

    // 1c-2. M3: Validate allowedMethods, anti-SSRF & URL path policy BEFORE approvals, quotas, or unwrap
    let validatedTargetUrl: string | null = null;
    if (cred && connectorFamily !== 'mail' && toolName !== 'jit.lease') {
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
          return refuse(`HTTP method ${reqMethod} is not permitted for ${cred.service}`, 403, {
            httpMethod: reqMethod,
          });
        }
      }
      const effectiveTargetUrl =
        input.targetUrl ??
        (toolName === 'credential.probe'
          ? (cred.probe_url ?? `https://${allowedDomains[0].replace(/^\*\./, '')}/`)
          : null);
      if (effectiveTargetUrl) {
        const targetCheck = validateUpstreamTarget(effectiveTargetUrl, allowedDomains, {
          allowLocalhostHttp: input.allowLocalhostHttp,
          allowedPaths,
          deniedPaths,
        });
        if (!targetCheck.ok) return refuse(targetCheck.reason);
        validatedTargetUrl = targetCheck.url.toString();
        validatedTargetHost = targetCheck.hostname;
      }
    }

    // 1d. Semantic Permission Tier evaluation (credential > group > wildcard > default)
    const operation = classifyToolOperation(toolName, input.httpMethod);
    const rules =
      principal.kind === 'agent'
        ? this.sql
            .all<RuleRow>('SELECT * FROM permission_rules WHERE agent_id = ?', principal.id)
            .map(toRuleDto)
        : [];
    const effective =
      principal.kind === 'agent'
        ? resolveEffectiveRule(rules, {
            agentId: principal.id,
            credentialId: cred?.id ?? null,
            groupName: cred?.group_name ?? 'default',
            connectorFamily,
            defaultTier: principal.defaultTier,
          })
        : {
            tier: principal.defaultTier,
            allowJitLease: false,
            maxLeaseTtlSeconds: 0,
            matchedBy: 'default' as const,
          };

    const hasActiveTrustWindow = this.hasActiveTrustWindow(
      principal.id,
      quotaCredKey,
      operation === 'read',
    );
    const scopeDigest = input.scopeDigest ?? null;
    const hasValidExplicitApproval =
      !hasActiveTrustWindow && input.approvalId
        ? this.canConsumeExplicitApproval(
            input.approvalId,
            principal.id,
            quotaCredKey,
            toolName,
            input.actionSummary,
            scopeDigest,
          )
        : false;

    const decision = evaluatePermissionTier({
      connectorFamily,
      tier: effective.tier,
      operation,
      allowJitLease: effective.allowJitLease,
      hasActiveTrustWindow: hasActiveTrustWindow || hasValidExplicitApproval,
    });

    if (decision.decision === 'deny') return refuse(decision.reason);

    if (decision.decision === 'confirm') {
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

      if (existingPending) {
        const auditId = this.quotas.insertAudit({
          outcome: 'pending_approval',
          refusalReason: decision.reason,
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
        return internalJson({
          authorized: false,
          outcome: 'pending_approval',
          status: 202,
          auditId,
          approval: toApprovalDto(existingPending),
          refusalReason: decision.reason,
          deduplicated: true,
        });
      }

      const pendingCount =
        this.sql.one<{ count: number }>(
          "SELECT COUNT(*) as count FROM approval_requests WHERE agent_id = ? AND status = 'pending' AND expires_at > ?",
          principal.id,
          now,
        )?.count ?? 0;
      if (pendingCount >= 10) {
        return refuse('Too many pending approval requests for this agent (limit 10)', 429);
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
      const auditId = this.quotas.insertAudit({
        outcome: 'pending_approval',
        refusalReason: decision.reason,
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
      return internalJson({
        authorized: false,
        outcome: 'pending_approval',
        status: 202,
        auditId,
        approval,
        refusalReason: decision.reason,
      });
    }

    // 1e. Per-tool Daily Limits circuit breaker — ATOMIC check & slot reservation (H1)
    const quota = this.quotas.resolveQuota(quotaCredKey, toolName);
    const usage = this.sql.one<UsageRow>(
      'SELECT * FROM tool_usage WHERE date_utc = ? AND credential_id = ? AND tool_name = ?',
      today,
      quotaCredKey,
      toolName,
    );
    const usedCalls = usage?.calls_used ?? 0;
    const usedCost = usage?.cost_used_usd ?? 0;

    if (
      Boolean(usage?.stopped_at) ||
      usedCalls >= quota.dailyCallLimit ||
      (quota.dailyCostLimitUsd !== null && usedCost + costEst > quota.dailyCostLimitUsd)
    ) {
      this.sql.exec(
        `INSERT INTO tool_usage (date_utc, credential_id, tool_name, calls_used, cost_used_usd, stopped_at)
         VALUES (?, ?, ?, ?, ?, ?)
         ON CONFLICT(date_utc, credential_id, tool_name) DO UPDATE SET stopped_at = COALESCE(stopped_at, excluded.stopped_at)`,
        today,
        quotaCredKey,
        toolName,
        usedCalls,
        usedCost,
        now,
      );
      return refuse(
        `Daily limit reached for ${toolName} on ${serviceName} (${usedCalls}/${quota.dailyCallLimit} — Stopped for today)`,
        429,
        { stoppedForToday: true },
      );
    }

    // Synchronous atomic reservation before any await (prevents TOCTOU race and ensures failed upstream calls still count)
    if (hasValidExplicitApproval && input.approvalId) {
      this.sql.exec(
        'UPDATE approval_requests SET consumed_at = ? WHERE id = ? AND consumed_at IS NULL',
        now,
        input.approvalId,
      );
    }

    const nextCalls = usedCalls + 1;
    const nextCost = usedCost + costEst;
    const hitLimitNow =
      nextCalls >= quota.dailyCallLimit ||
      (quota.dailyCostLimitUsd !== null && nextCost >= quota.dailyCostLimitUsd);
    this.sql.exec(
      `INSERT INTO tool_usage (date_utc, credential_id, tool_name, calls_used, cost_used_usd, stopped_at)
       VALUES (?, ?, ?, 1, ?, ?)
       ON CONFLICT(date_utc, credential_id, tool_name) DO UPDATE SET
         calls_used = calls_used + 1,
         cost_used_usd = cost_used_usd + excluded.cost_used_usd,
         stopped_at = COALESCE(stopped_at, excluded.stopped_at)`,
      today,
      quotaCredKey,
      toolName,
      costEst,
      hitLimitNow ? now : null,
    );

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

    // Unwrap secret only for edge injection / authorized JIT lease
    let secretValue: string | null = null;
    if (cred && input.needSecret !== false) {
      secretValue = await this.secrets.decryptSecret(cred);
    }

    return internalJson({
      authorized: true,
      credential: cred ? toCredentialDto(cred) : null,
      secretValue,
      maxLeaseTtlSeconds: effective.maxLeaseTtlSeconds,
      quotaCredKey,
      quota,
      stoppedForToday: hitLimitNow,
      targetUrl: validatedTargetUrl,
      targetHost: validatedTargetHost,
    });
  }

  recordExecution(body: unknown): Response {
    const input = body as {
      outcome: CustodyOutcome;
      refusalReason?: string | null;
      principal: AgentPrincipal;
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
    };

    const today = todayUtc();
    const usage = this.sql.one<UsageRow>(
      'SELECT * FROM tool_usage WHERE date_utc = ? AND credential_id = ? AND tool_name = ?',
      today,
      input.quotaCredKey,
      input.toolName,
    );
    const stoppedForToday = Boolean(usage?.stopped_at);

    const auditId = this.quotas.insertAudit({
      outcome: input.outcome,
      refusalReason: input.refusalReason ?? null,
      agentId: input.principal.id,
      agentName: input.principal.name,
      credentialId: input.credentialId,
      service: input.service,
      toolName: input.toolName,
      actionSummary: input.actionSummary,
      targetHost: input.targetHost,
      httpMethod: input.httpMethod,
      httpStatus: input.httpStatus,
      costEstimateUsd: input.costEstimateUsd,
      latencyMs: input.latencyMs,
    });

    return internalJson({ auditId, stoppedForToday });
  }

  private hasActiveTrustWindow(agentId: string, credentialKey: string, isRead: boolean): boolean {
    const now = nowIso();
    const rows = this.sql.all<TrustWindowRow>(
      'SELECT * FROM trust_windows WHERE agent_id = ? AND credential_id = ? AND expires_at > ?',
      agentId,
      credentialKey,
      now,
    );
    return rows.some((r) => r.scope === 'all_tools' || (isRead && r.scope === 'read_only'));
  }

  private canConsumeExplicitApproval(
    approvalId: string,
    agentId: string,
    credentialKey: string,
    toolName: string,
    actionSummary: string,
    scopeDigest: string | null,
  ): boolean {
    const row = this.sql.one<ApprovalRow>(
      'SELECT * FROM approval_requests WHERE id = ? AND agent_id = ? AND tool_name = ?',
      approvalId,
      agentId,
      toolName,
    );
    if (!row || row.status !== 'approved' || row.consumed_at) return false;
    if ((row.credential_id ?? 'mail') !== credentialKey) return false;
    if (row.scope_digest) {
      if (!scopeDigest || row.scope_digest !== scopeDigest) return false;
    } else if (row.scope_summary !== actionSummary) {
      return false;
    }
    const resolvedAt = row.resolved_at ? Date.parse(row.resolved_at) : 0;
    if (Date.now() - resolvedAt > 5 * 60 * 1000) return false;
    return true;
  }
}
