import {
  ApprovalMachine,
  verifyWebAuthnAssertion,
  verifyWebAuthnRegistrationClientData,
  type ApprovalRequestDTO,
  type TrustWindowDTO,
} from '@clavis/shared';
import type { Env } from '../../env';
import { internalError, internalJson } from '../../lib/do';
import type { DoSql } from '../../lib/do-sql';
import { clampInt, futureIso, nowIso, randomToken } from '../../lib/ids';
import type { TransactionStorage } from '../../lib/kek-wrap';
import {
  consumeGatewayAuthProofJti,
  verifyPasskeyDeleteProof,
  type OwnerAuthProof,
} from '../../lib/owner-auth-proof';
import {
  toApprovalDto,
  toTrustWindowDto,
  toWebAuthnDto,
  type ApprovalRow,
  type TrustWindowRow,
  type WebAuthnChallengeRow,
  type WebAuthnRow,
} from './types';

/**
 * WebAuthn passkey registration/deletion, single-use server challenges,
 * biometric approval resolution, and temporary trust windows for GatewayDO.
 */

export function expireStaleApprovals(sql: DoSql): void {
  sql.exec(
    "UPDATE approval_requests SET status = 'expired' WHERE status = 'pending' AND expires_at <= ?",
    nowIso(),
  );
}

interface PasskeyAssertionInput {
  credentialId: string;
  authenticatorData: string;
  clientDataJSON: string;
  signature: string;
}

export class ApprovalService {
  constructor(
    private readonly sql: DoSql,
    private readonly env: Env,
    private readonly storage?: TransactionStorage,
  ) {}

  private runSyncTx<T>(fn: () => T): T {
    return this.storage ? this.storage.transactionSync(fn) : fn();
  }

  private consumeChallenge(
    challengeId: string,
    purpose: 'login' | 'register' | 'delete',
    now: string,
    targetId?: string,
  ): WebAuthnChallengeRow | null {
    return this.runSyncTx(() => {
      this.sql.exec('DELETE FROM webauthn_challenges WHERE expires_at <= ?', now);
      const found = this.sql.one<WebAuthnChallengeRow>(
        'SELECT * FROM webauthn_challenges WHERE id = ? AND purpose = ? AND expires_at > ?',
        challengeId,
        purpose,
        now,
      );
      if (!found) return null;
      if (targetId !== undefined && found.target_id && found.target_id !== targetId) {
        return null;
      }
      this.sql.exec('DELETE FROM webauthn_challenges WHERE id = ?', found.id);
      return found;
    });
  }

  private async verifyAndAdvancePasskey(input: {
    assertion: PasskeyAssertionInput;
    expectedChallenge: string;
    expectedOrigin?: string;
    expectedRpId?: string;
    now: string;
    unknownStatus: number;
    unknownMessage: string;
    failureStatus: number;
    failureCode: string;
    failureFallback: string;
  }): Promise<{ ok: true; cred: WebAuthnRow; signCount: number } | { ok: false; response: Response }> {
    const waCred = this.sql.one<WebAuthnRow>(
      'SELECT * FROM webauthn_credentials WHERE credential_id = ?',
      input.assertion.credentialId,
    );
    if (!waCred) {
      return {
        ok: false,
        response: internalError(input.unknownStatus, 'unknown_passkey', input.unknownMessage),
      };
    }
    const check = await verifyWebAuthnAssertion({
      publicKeySpkiBase64: waCred.public_key_spki,
      authenticatorDataBase64: input.assertion.authenticatorData,
      clientDataJsonBase64: input.assertion.clientDataJSON,
      signatureBase64: input.assertion.signature,
      expectedChallenge: input.expectedChallenge,
      expectedOrigin: input.expectedOrigin ?? '',
      expectedRpId: input.expectedRpId ?? '',
      previousSignCount: waCred.sign_count,
    });
    if (!check.ok) {
      return {
        ok: false,
        response: internalError(
          input.failureStatus,
          input.failureCode,
          check.reason ?? input.failureFallback,
        ),
      };
    }
    this.sql.exec(
      'UPDATE webauthn_credentials SET sign_count = ?, last_used_at = ? WHERE id = ?',
      check.signCount,
      input.now,
      waCred.id,
    );
    return { ok: true, cred: waCred, signCount: check.signCount };
  }

  issueWebAuthnChallenge(body: unknown): Response {
    const input = (body ?? {}) as { purpose?: 'register' | 'delete' | 'login'; targetId?: string | null };
    const purpose =
      input.purpose === 'delete' ? 'delete' : input.purpose === 'login' ? 'login' : 'register';
    const now = nowIso();
    this.sql.exec('DELETE FROM webauthn_challenges WHERE expires_at <= ?', now);
    const id = crypto.randomUUID();
    const challenge = randomToken(32);
    const expiresAt = futureIso(5 * 60);
    this.sql.exec(
      `INSERT INTO webauthn_challenges (id, purpose, challenge, target_id, created_at, expires_at)
       VALUES (?, ?, ?, ?, ?, ?)`,
      id,
      purpose,
      challenge,
      input.targetId ?? null,
      now,
      expiresAt,
    );
    return internalJson({ id, purpose, challenge, expiresAt }, 201);
  }

  issueLoginPasskeyOptions(): Response {
    const rows = this.sql.all<WebAuthnRow>(
      'SELECT * FROM webauthn_credentials ORDER BY created_at DESC',
    );
    if (rows.length === 0) {
      return internalJson({ enabled: false });
    }
    const now = nowIso();
    this.sql.exec('DELETE FROM webauthn_challenges WHERE expires_at <= ?', now);
    this.sql.exec(
      `DELETE FROM webauthn_challenges
       WHERE purpose = 'login' AND id NOT IN (
         SELECT id FROM webauthn_challenges WHERE purpose = 'login' ORDER BY created_at DESC LIMIT 49
       )`,
    );
    const challengeId = crypto.randomUUID();
    const challenge = randomToken(32);
    const expiresAt = futureIso(5 * 60);
    this.sql.exec(
      `INSERT INTO webauthn_challenges (id, purpose, challenge, target_id, created_at, expires_at)
       VALUES (?, 'login', ?, NULL, ?, ?)`,
      challengeId,
      challenge,
      now,
      expiresAt,
    );
    return internalJson({
      enabled: true,
      challengeId,
      challenge,
      expiresAt,
      allowCredentialIds: rows.map((r) => r.credential_id),
    });
  }

  async verifyLoginPasskeyAssertion(body: unknown): Promise<Response> {
    const input = (body ?? {}) as {
      challengeId?: string;
      expectedOrigin?: string;
      expectedRpId?: string;
      assertion?: {
        credentialId: string;
        authenticatorData: string;
        clientDataJSON: string;
        signature: string;
      };
    };
    if (!input.challengeId || !input.assertion) {
      return internalError(400, 'invalid_request', 'challengeId and assertion are required');
    }
    const now = nowIso();
    const ch = this.consumeChallenge(input.challengeId, 'login', now);
    if (!ch) {
      return internalError(
        401,
        'invalid_login_challenge',
        'Passkey sign-in challenge is missing, expired, or already used',
      );
    }

    const verified = await this.verifyAndAdvancePasskey({
      assertion: input.assertion,
      expectedChallenge: ch.challenge,
      expectedOrigin: input.expectedOrigin,
      expectedRpId: input.expectedRpId,
      now,
      unknownStatus: 401,
      unknownMessage: 'Passkey is not registered on this instance',
      failureStatus: 401,
      failureCode: 'passkey_verification_failed',
      failureFallback: 'Passkey verification failed',
    });
    if (!verified.ok) return verified.response;
    return internalJson({
      ok: true,
      passkeyId: verified.cred.id,
      label: verified.cred.label,
      signCount: verified.signCount,
    });
  }

  listWebAuthn(): Response {
    const rows = this.sql.all<WebAuthnRow>(
      'SELECT * FROM webauthn_credentials ORDER BY created_at DESC',
    );
    return internalJson({ items: rows.map(toWebAuthnDto) });
  }

  async registerWebAuthnCredential(body: unknown): Promise<Response> {
    const input = body as {
      credentialId: string;
      label: string;
      publicKeySpki: string;
      transports?: string[];
      challengeId: string;
      clientDataJSON: string;
      expectedOrigin: string;
    };
    const now = nowIso();
    const ch = this.consumeChallenge(input.challengeId, 'register', now);
    if (!ch) {
      return internalError(
        400,
        'invalid_registration_challenge',
        'Passkey registration challenge is missing, expired, or already used',
      );
    }

    const verified = await verifyWebAuthnRegistrationClientData({
      publicKeySpkiBase64: input.publicKeySpki,
      clientDataJsonBase64: input.clientDataJSON,
      expectedChallenge: ch.challenge,
      expectedOrigin: input.expectedOrigin,
    });
    if (!verified.ok) {
      return internalError(
        403,
        'registration_verification_failed',
        verified.reason ?? 'Passkey registration verification failed',
      );
    }

    const duplicate = this.sql.one<{ id: string }>(
      'SELECT id FROM webauthn_credentials WHERE credential_id = ?',
      input.credentialId,
    );
    if (duplicate) {
      return internalError(409, 'passkey_already_registered', 'This passkey is already registered');
    }

    const id = crypto.randomUUID();
    this.sql.exec(
      `INSERT INTO webauthn_credentials (
        id, credential_id, label, public_key_spki, algorithm, transports_json, sign_count, created_at, last_used_at
      ) VALUES (?, ?, ?, ?, 'ES256', ?, 0, ?, NULL)`,
      id,
      input.credentialId,
      input.label.trim() || 'Touch ID / Face ID',
      input.publicKeySpki,
      JSON.stringify(input.transports ?? ['internal']),
      now,
    );
    const row = this.sql.one<WebAuthnRow>('SELECT * FROM webauthn_credentials WHERE id = ?', id)!;
    return internalJson(toWebAuthnDto(row), 201);
  }

  async deleteWebAuthnCredential(id: string, body: unknown): Promise<Response> {
    const target = this.sql.one<WebAuthnRow>('SELECT * FROM webauthn_credentials WHERE id = ?', id);
    if (!target) {
      return internalError(404, 'passkey_not_found', 'Registered passkey not found');
    }
    const input = (body ?? {}) as {
      challengeId?: string;
      expectedOrigin?: string;
      expectedRpId?: string;
      ownerAuthProof?: OwnerAuthProof;
      assertion?: {
        credentialId: string;
        authenticatorData: string;
        clientDataJSON: string;
        signature: string;
      };
    };

    const now = nowIso();
    let authorized = false;
    if (input.ownerAuthProof !== undefined) {
      authorized = await verifyPasskeyDeleteProof(this.env, id, input.ownerAuthProof, Date.now(), {
        consumeJti: (jti, expiresAt) =>
          consumeGatewayAuthProofJti(this.sql, this.storage, jti, expiresAt),
      });
    }
    if (!authorized && input.assertion && input.challengeId) {
      const ch = this.consumeChallenge(input.challengeId, 'delete', now, id);
      if (!ch) {
        return internalError(
          403,
          'invalid_delete_challenge',
          'Passkey deletion challenge is missing, expired, or bound to a different passkey',
        );
      }

      const verified = await this.verifyAndAdvancePasskey({
        assertion: input.assertion,
        expectedChallenge: ch.challenge,
        expectedOrigin: input.expectedOrigin,
        expectedRpId: input.expectedRpId,
        now,
        unknownStatus: 403,
        unknownMessage: 'WebAuthn credential is not registered',
        failureStatus: 403,
        failureCode: 'biometric_verification_failed',
        failureFallback: 'Biometric verification failed',
      });
      if (!verified.ok) return verified.response;
      authorized = true;
    }

    if (!authorized) {
      if (input.ownerAuthProof !== undefined) {
        return internalError(
          403,
          'invalid_auth_proof',
          'Owner passphrase authorization proof is invalid, expired, or bound to a different passkey',
        );
      }
      return internalError(
        403,
        'reauth_required',
        'Deleting a registered passkey requires Touch ID / Face ID verification or your owner master passphrase',
      );
    }

    this.sql.exec('DELETE FROM webauthn_credentials WHERE id = ?', id);
    return internalJson({ ok: true });
  }

  listApprovals(status: string | null): Response {
    expireStaleApprovals(this.sql);
    const rows = status
      ? this.sql.all<ApprovalRow>(
          'SELECT * FROM approval_requests WHERE status = ? ORDER BY created_at DESC LIMIT 50',
          status,
        )
      : this.sql.all<ApprovalRow>(
          'SELECT * FROM approval_requests ORDER BY created_at DESC LIMIT 50',
        );
    const windows = this.sql.all<TrustWindowRow>(
      'SELECT * FROM trust_windows WHERE expires_at > ? ORDER BY expires_at DESC',
      nowIso(),
    );
    return internalJson({
      items: rows.map(toApprovalDto),
      trustWindows: windows.map(toTrustWindowDto),
    });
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
    if (!approval) return internalError(404, 'approval_not_found', 'Approval request not found');
    return internalJson(approval);
  }

  async resolveApproval(id: string, body: unknown): Promise<Response> {
    expireStaleApprovals(this.sql);
    const row = this.sql.one<ApprovalRow>('SELECT * FROM approval_requests WHERE id = ?', id);
    if (!row) return internalError(404, 'approval_not_found', 'Approval request not found');

    const input = body as {
      decision: 'approve' | 'refuse';
      trustWindowMinutes?: number | null;
      trustWindowScope?: 'read_only' | 'all_tools';
      expectedOrigin?: string;
      expectedRpId?: string;
      assertion?: {
        credentialId: string;
        authenticatorData: string;
        clientDataJSON: string;
        signature: string;
      };
    };

    const fsmState = row.status === 'refused' ? 'denied' : row.status;
    const fsmEvent = input.decision === 'refuse' ? 'deny' : 'approve';
    const preCheck = ApprovalMachine.transition(fsmState, fsmEvent, {
      actorAuthorized: true,
      expired: row.status === 'expired',
    });
    if (!preCheck.ok) {
      return internalError(
        409,
        'approval_already_resolved',
        `Approval is already ${row.status} (${preCheck.detail})`,
      );
    }

    const now = nowIso();
    if (input.decision === 'refuse') {
      this.sql.exec(
        'UPDATE approval_requests SET status = ?, resolved_at = ? WHERE id = ?',
        'refused',
        now,
        id,
      );
      const updated = this.sql.one<ApprovalRow>('SELECT * FROM approval_requests WHERE id = ?', id)!;
      return internalJson({ approval: toApprovalDto(updated), trustWindow: null });
    }

    const registeredCount =
      this.sql.one<{ count: number }>('SELECT COUNT(*) as count FROM webauthn_credentials')?.count ?? 0;
    let verifiedWithBiometric = false;

    if (input.assertion) {
      const verified = await this.verifyAndAdvancePasskey({
        assertion: input.assertion,
        expectedChallenge: row.challenge,
        expectedOrigin: input.expectedOrigin,
        expectedRpId: input.expectedRpId,
        now,
        unknownStatus: 400,
        unknownMessage: 'WebAuthn credential is not registered',
        failureStatus: 403,
        failureCode: 'biometric_verification_failed',
        failureFallback: 'Biometric verification failed',
      });
      if (!verified.ok) return verified.response;
      verifiedWithBiometric = true;
    } else if (registeredCount > 0) {
      return internalError(
        403,
        'biometric_required',
        'A registered Touch ID / Face ID / Windows Hello passkey assertion is required to approve',
      );
    }

    const windowMinutes =
      typeof input.trustWindowMinutes === 'number' && input.trustWindowMinutes > 0
        ? clampInt(input.trustWindowMinutes, 1, 240, 30)
        : null;

    const commitOutcome = this.runSyncTx(
      ():
        | { ok: true; approval: ApprovalRequestDTO; trustWindow: TrustWindowDTO | null }
        | { ok: false; response: Response } => {
        expireStaleApprovals(this.sql);
        const freshRow = this.sql.one<ApprovalRow>('SELECT * FROM approval_requests WHERE id = ?', id);
        if (!freshRow) {
          return {
            ok: false,
            response: internalError(404, 'approval_not_found', 'Approval request not found'),
          };
        }
        const freshState = freshRow.status === 'refused' ? 'denied' : freshRow.status;
        const commitCheck = ApprovalMachine.transition(freshState, 'approve', {
          actorAuthorized: true,
          expired: freshRow.status === 'expired',
        });
        if (!commitCheck.ok) {
          return {
            ok: false,
            response: internalError(
              409,
              'approval_already_resolved',
              `Approval is already ${freshRow.status} (${commitCheck.detail})`,
            ),
          };
        }

        this.sql.exec(
          `UPDATE approval_requests
           SET status = 'approved', trust_window_minutes = ?, verified_with_biometric = ?, resolved_at = ?
           WHERE id = ? AND status = 'pending'`,
          windowMinutes,
          verifiedWithBiometric ? 1 : 0,
          now,
          id,
        );

        let trustWindow: TrustWindowDTO | null = null;
        if (windowMinutes !== null) {
          const twId = crypto.randomUUID();
          const twExpires = futureIso(windowMinutes * 60);
          const scope = input.trustWindowScope ?? 'read_only';
          const credKey = freshRow.credential_id ?? 'mail';
          this.sql.exec(
            `INSERT INTO trust_windows (id, agent_id, credential_id, scope, created_at, expires_at)
             VALUES (?, ?, ?, ?, ?, ?)`,
            twId,
            freshRow.agent_id,
            credKey,
            scope,
            now,
            twExpires,
          );
          trustWindow = toTrustWindowDto(
            this.sql.one<TrustWindowRow>('SELECT * FROM trust_windows WHERE id = ?', twId)!,
          );
        }

        const updated = this.sql.one<ApprovalRow>('SELECT * FROM approval_requests WHERE id = ?', id)!;
        return { ok: true, approval: toApprovalDto(updated), trustWindow };
      },
    );

    if (!commitOutcome.ok) return commitOutcome.response;
    return internalJson({
      approval: commitOutcome.approval,
      trustWindow: commitOutcome.trustWindow,
    });
  }

  deleteTrustWindow(id: string): Response {
    this.sql.exec('DELETE FROM trust_windows WHERE id = ?', id);
    return internalJson({ ok: true });
  }
}
