import type { DoSql } from '../../lib/do-sql';
import { futureIso, nowIso, randomToken } from '../../lib/ids';
import type { AuthorizeRpcResult } from '../rpc-contracts';
import { expireStaleApprovals } from './approvals';
import { canConsumeApprovalRow, isTrustWindowMatch, type AuthorizeInput } from './policy-eval';
import type { QuotasAuditStore } from './quotas-audit';
import { toApprovalDto, type ApprovalRow, type CredentialRow, type TrustWindowRow } from './types';

export type RunSyncTx = <T>(fn: () => T) => T;

type PendingTxOutcome =
  | { kind: 'limit_reached' }
  | { kind: 'pending'; approval: ApprovalRow; deduplicated: boolean };

export function hasActiveTrustWindow(
  sql: DoSql,
  agentId: string,
  credentialKey: string,
  isRead: boolean,
): boolean {
  const rows = sql.all<TrustWindowRow>(
    'SELECT * FROM trust_windows WHERE agent_id = ? AND credential_id = ? AND expires_at > ?',
    agentId,
    credentialKey,
    nowIso(),
  );
  return isTrustWindowMatch(rows, isRead);
}

export function canConsumeExplicitApproval(
  sql: DoSql,
  approvalId: string,
  agentId: string,
  credentialKey: string,
  toolName: string,
  actionSummary: string,
  scopeDigest: string | null,
): boolean {
  const row =
    sql.one<ApprovalRow>(
      'SELECT * FROM approval_requests WHERE id = ? AND agent_id = ? AND tool_name = ?',
      approvalId,
      agentId,
      toolName,
    ) ?? null;
  return canConsumeApprovalRow(row, credentialKey, actionSummary, scopeDigest, Date.now());
}

export async function requestOrDeduplicateApproval(params: {
  sql: DoSql;
  quotas: QuotasAuditStore;
  runSyncTx: RunSyncTx;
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
  const { sql, quotas, runSyncTx, input, cred, serviceName, quotaCredKey, scopeDigest, validatedTargetHost, reason, now } =
    params;
  const { principal, toolName } = input;

  const txResult = runSyncTx((): PendingTxOutcome => {
    expireStaleApprovals(sql, now);
    const existingPending = sql.one<ApprovalRow>(
      `SELECT * FROM approval_requests
       WHERE agent_id = ? AND COALESCE(credential_id, 'mail') = ? AND tool_name = ?
         AND status = 'pending' AND expires_at > ?
         AND ((? IS NOT NULL AND scope_digest = ?) OR (? IS NULL AND scope_summary = ?))
       ORDER BY created_at DESC LIMIT 1`,
      principal.id,
      quotaCredKey,
      toolName,
      now,
      scopeDigest,
      scopeDigest,
      scopeDigest,
      input.actionSummary,
    );
    if (existingPending) {
      return { kind: 'pending', approval: existingPending, deduplicated: true };
    }
    const pendingCount =
      sql.one<{ count: number }>(
        "SELECT COUNT(*) as count FROM approval_requests WHERE agent_id = ? AND status = 'pending' AND expires_at > ?",
        principal.id,
        now,
      )?.count ?? 0;
    if (pendingCount >= 10) return { kind: 'limit_reached' };

    const approvalId = crypto.randomUUID();
    sql.exec(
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
      randomToken(24),
      now,
      futureIso(5 * 60),
    );
    return {
      kind: 'pending',
      approval: sql.one<ApprovalRow>('SELECT * FROM approval_requests WHERE id = ?', approvalId)!,
      deduplicated: false,
    };
  });

  if (txResult.kind === 'limit_reached') {
    return params.refuse('Too many pending approval requests for this agent (limit 10)', 429);
  }

  const auditId = await quotas.insertAudit({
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

  return {
    authorized: false,
    outcome: 'pending_approval',
    status: 202,
    auditId,
    approval: toApprovalDto(txResult.approval),
    refusalReason: reason,
    ...(txResult.deduplicated ? { deduplicated: true } : {}),
  };
}
