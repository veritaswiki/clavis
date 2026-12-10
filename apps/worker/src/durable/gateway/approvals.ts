import { ApprovalMachine, type ApprovalRequestDTO, type TrustWindowDTO } from '@clavis/shared';
import type { Env } from '../../env';
import { internalError, internalJson } from '../../lib/do';
import type { DoSql } from '../../lib/do-sql';
import { clampInt, futureIso, nowIso } from '../../lib/ids';
import type { TransactionStorage } from '../../lib/kek-wrap';
import { toApprovalDto, toTrustWindowDto, type ApprovalRow, type TrustWindowRow } from './types';
import { WebAuthnService, isPasskeyAssertionInput, isRecord, runSyncTx } from './webauthn';

export function expireStaleApprovals(sql: DoSql, now = nowIso()): void {
  sql.exec(
    "UPDATE approval_requests SET status = 'expired' WHERE status = 'pending' AND expires_at <= ?",
    now,
  );
}

type ResolveTxOpts =
  | { targetStatus: 'refused' }
  | {
      targetStatus: 'approved';
      windowMinutes: number | null;
      windowScope: 'read_only' | 'all_tools';
      verifiedWithBiometric: boolean;
    };

export class ApprovalService {
  private readonly webauthn: WebAuthnService;

  constructor(
    private readonly sql: DoSql,
    env: Env,
    private readonly storage?: TransactionStorage,
  ) {
    this.webauthn = new WebAuthnService(sql, env, storage);
  }

  private checkApprovalTransition(row: ApprovalRow, event: 'approve' | 'deny', now: string): Response | null {
    const expired = row.status === 'expired' || (row.status === 'pending' && row.expires_at <= now);
    const fsmState = row.status === 'refused' ? 'denied' : expired ? 'expired' : row.status;
    const check = ApprovalMachine.transition(fsmState, event, { actorAuthorized: true, expired });
    return check.ok
      ? null
      : internalError(409, 'approval_already_resolved', `Approval is already ${expired ? 'expired' : row.status} (${check.detail})`);
  }

  issueWebAuthnChallenge = (body: unknown): Response => this.webauthn.issueChallenge(body);
  issueLoginPasskeyOptions = (): Response => this.webauthn.issueLoginOptions();
  verifyLoginPasskeyAssertion = (body: unknown): Promise<Response> => this.webauthn.verifyLoginAssertion(body);
  listWebAuthn = (): Response => this.webauthn.listCredentials();
  registerWebAuthnCredential = (body: unknown): Promise<Response> => this.webauthn.registerCredential(body);
  deleteWebAuthnCredential = (id: string, body: unknown): Promise<Response> => this.webauthn.deleteCredential(id, body);

  listApprovals(status: string | null): Response {
    const now = nowIso();
    expireStaleApprovals(this.sql, now);
    const rows = status
      ? this.sql.all<ApprovalRow>('SELECT * FROM approval_requests WHERE status = ? ORDER BY created_at DESC LIMIT 50', status)
      : this.sql.all<ApprovalRow>('SELECT * FROM approval_requests ORDER BY created_at DESC LIMIT 50');
    const windows = this.sql.all<TrustWindowRow>('SELECT * FROM trust_windows WHERE expires_at > ? ORDER BY expires_at DESC', now);
    return internalJson({ items: rows.map(toApprovalDto), trustWindows: windows.map(toTrustWindowDto) });
  }

  getApprovalResult(rawId: unknown): ApprovalRequestDTO | null {
    const id = typeof rawId === 'string' ? rawId.trim() : '';
    if (!id) return null;
    expireStaleApprovals(this.sql);
    const row = this.sql.one<ApprovalRow>('SELECT * FROM approval_requests WHERE id = ?', id);
    return row ? toApprovalDto(row) : null;
  }

  getApproval(id: string): Response {
    const approval = this.getApprovalResult(id);
    return approval ? internalJson(approval) : internalError(404, 'approval_not_found', 'Approval request not found');
  }

  private resolvePendingApprovalTx(id: string, opts: ResolveTxOpts): Response {
    const outcome = runSyncTx(
      this.storage,
      (): { ok: true; approval: ApprovalRequestDTO; trustWindow: TrustWindowDTO | null } | { ok: false; response: Response } => {
        const commitNow = nowIso();
        expireStaleApprovals(this.sql, commitNow);
        const row = this.sql.one<ApprovalRow>('SELECT * FROM approval_requests WHERE id = ?', id);
        if (!row) return { ok: false, response: internalError(404, 'approval_not_found', 'Approval request not found') };
        const transitionErr = this.checkApprovalTransition(row, opts.targetStatus === 'refused' ? 'deny' : 'approve', commitNow);
        if (transitionErr) return { ok: false, response: transitionErr };

        if (opts.targetStatus === 'refused') {
          this.sql.exec(
            "UPDATE approval_requests SET status = 'refused', resolved_at = ? WHERE id = ? AND status = 'pending' AND expires_at > ?",
            commitNow, id, commitNow,
          );
        } else {
          this.sql.exec(
            "UPDATE approval_requests SET status = 'approved', trust_window_minutes = ?, verified_with_biometric = ?, resolved_at = ? WHERE id = ? AND status = 'pending' AND expires_at > ?",
            opts.windowMinutes, opts.verifiedWithBiometric ? 1 : 0, commitNow, id, commitNow,
          );
        }

        const updated = this.sql.one<ApprovalRow>('SELECT * FROM approval_requests WHERE id = ?', id)!;
        if (updated.status !== opts.targetStatus) {
          return { ok: false, response: internalError(409, 'approval_already_resolved', `Approval is already ${updated.status}`) };
        }

        let trustWindow: TrustWindowDTO | null = null;
        if (opts.targetStatus === 'approved' && opts.windowMinutes !== null) {
          const twId = crypto.randomUUID();
          this.sql.exec(
            'INSERT INTO trust_windows (id, agent_id, credential_id, scope, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?)',
            twId, row.agent_id, row.credential_id ?? 'mail', opts.windowScope, commitNow, futureIso(opts.windowMinutes * 60),
          );
          trustWindow = toTrustWindowDto(this.sql.one<TrustWindowRow>('SELECT * FROM trust_windows WHERE id = ?', twId)!);
        }
        return { ok: true, approval: toApprovalDto(updated), trustWindow };
      },
    );
    return outcome.ok
      ? internalJson({ approval: outcome.approval, trustWindow: outcome.trustWindow })
      : outcome.response;
  }

  async resolveApproval(id: string, body: unknown): Promise<Response> {
    if (!isRecord(body)) return internalError(400, 'invalid_request', 'Invalid approval resolution payload');
    if (body.decision !== 'approve' && body.decision !== 'refuse') {
      return internalError(400, 'invalid_request', 'decision must be "approve" or "refuse"');
    }
    if (body.trustWindowScope !== undefined && body.trustWindowScope !== 'read_only' && body.trustWindowScope !== 'all_tools') {
      return internalError(400, 'invalid_request', 'trustWindowScope must be "read_only" or "all_tools"');
    }
    if (body.decision === 'refuse') return this.resolvePendingApprovalTx(id, { targetStatus: 'refused' });

    const now = nowIso();
    expireStaleApprovals(this.sql, now);
    const row = this.sql.one<ApprovalRow>('SELECT * FROM approval_requests WHERE id = ?', id);
    if (!row) return internalError(404, 'approval_not_found', 'Approval request not found');
    const preErr = this.checkApprovalTransition(row, 'approve', now);
    if (preErr) return preErr;

    let verifiedWithBiometric = false;
    if (body.assertion !== undefined) {
      if (!isPasskeyAssertionInput(body.assertion)) {
        return internalError(400, 'invalid_request', 'Invalid passkey assertion payload');
      }
      const verified = await this.webauthn.verifyAndAdvancePasskey({
        assertion: body.assertion,
        expectedChallenge: row.challenge,
        expectedOrigin: typeof body.expectedOrigin === 'string' ? body.expectedOrigin : undefined,
        expectedRpId: typeof body.expectedRpId === 'string' ? body.expectedRpId : undefined,
        now,
        unknown: [400, 'WebAuthn credential is not registered'],
        failure: [403, 'biometric_verification_failed', 'Biometric verification failed'],
      });
      if (!verified.ok) return verified.response;
      verifiedWithBiometric = true;
    } else if (this.webauthn.countCredentials() > 0) {
      return internalError(403, 'biometric_required', 'A registered Touch ID / Face ID / Windows Hello passkey assertion is required to approve');
    }

    const windowMinutes =
      typeof body.trustWindowMinutes === 'number' && Number.isFinite(body.trustWindowMinutes) && body.trustWindowMinutes > 0
        ? clampInt(body.trustWindowMinutes, 1, 240, 30)
        : null;
    return this.resolvePendingApprovalTx(id, {
      targetStatus: 'approved',
      windowMinutes,
      windowScope: body.trustWindowScope ?? 'read_only',
      verifiedWithBiometric,
    });
  }

  deleteTrustWindow(id: string): Response {
    this.sql.exec('DELETE FROM trust_windows WHERE id = ?', id);
    return internalJson({ ok: true });
  }
}
