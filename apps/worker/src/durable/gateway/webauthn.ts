import { verifyWebAuthnAssertion, verifyWebAuthnRegistrationClientData } from '@clavis/shared';
import type { Env } from '../../env';
import { internalError, internalJson } from '../../lib/do';
import type { DoSql } from '../../lib/do-sql';
import { futureIso, nowIso, randomToken } from '../../lib/ids';
import type { TransactionStorage } from '../../lib/kek-wrap';
import { consumeGatewayAuthProofJti, verifyPasskeyDeleteProof, type OwnerAuthProof } from '../../lib/owner-auth-proof';
import { toWebAuthnDto, type WebAuthnChallengeRow, type WebAuthnRow } from './types';

export interface PasskeyAssertionInput {
  credentialId: string;
  authenticatorData: string;
  clientDataJSON: string;
  signature: string;
}

export interface VerifyPasskeyInput {
  assertion: PasskeyAssertionInput;
  expectedChallenge: string;
  expectedOrigin?: string;
  expectedRpId?: string;
  now: string;
  unknown: readonly [status: number, message: string];
  failure: readonly [status: number, code: string, fallback: string];
}

export type VerifyPasskeyResult = { ok: true; cred: WebAuthnRow; signCount: number } | { ok: false; response: Response };

const ASSERTION_FIELDS = ['credentialId', 'authenticatorData', 'clientDataJSON', 'signature'] as const;
const REGISTER_FIELDS = ['credentialId', 'publicKeySpki', 'challengeId', 'clientDataJSON'] as const;

export function isRecord(value: unknown): value is Record<string, unknown> {
  return Boolean(value) && typeof value === 'object' && !Array.isArray(value);
}

function hasNonEmptyStrings(obj: Record<string, unknown>, keys: readonly string[]): boolean {
  return keys.every((k) => typeof obj[k] === 'string' && (obj[k] as string).length > 0);
}

export function isPasskeyAssertionInput(value: unknown): value is PasskeyAssertionInput {
  return isRecord(value) && hasNonEmptyStrings(value, ASSERTION_FIELDS);
}

export function runSyncTx<T>(storage: TransactionStorage | undefined, fn: () => T): T {
  return storage ? storage.transactionSync(fn) : fn();
}

const optStr = (value: unknown): string | undefined => (typeof value === 'string' ? value : undefined);

export class WebAuthnService {
  constructor(
    private readonly sql: DoSql,
    private readonly env: Env,
    private readonly storage?: TransactionStorage,
  ) {}

  countCredentials(): number {
    return this.sql.one<{ count: number }>('SELECT COUNT(*) as count FROM webauthn_credentials')?.count ?? 0;
  }

  private insertChallenge(
    purpose: 'login' | 'register' | 'delete',
    targetId: string | null,
    now: string,
    pruneLogin = false,
  ): { id: string; challenge: string; expiresAt: string } {
    return runSyncTx(this.storage, () => {
      this.sql.exec('DELETE FROM webauthn_challenges WHERE expires_at <= ?', now);
      if (pruneLogin) {
        this.sql.exec(
          "DELETE FROM webauthn_challenges WHERE purpose = 'login' AND id NOT IN (SELECT id FROM webauthn_challenges WHERE purpose = 'login' ORDER BY created_at DESC LIMIT 49)",
        );
      }
      const id = crypto.randomUUID();
      const challenge = randomToken(32);
      const expiresAt = futureIso(5 * 60);
      this.sql.exec(
        'INSERT INTO webauthn_challenges (id, purpose, challenge, target_id, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?)',
        id, purpose, challenge, targetId, now, expiresAt,
      );
      return { id, challenge, expiresAt };
    });
  }

  private consumeChallenge(
    challengeId: string,
    purpose: 'login' | 'register' | 'delete',
    now: string,
    targetId?: string,
  ): WebAuthnChallengeRow | null {
    return runSyncTx(this.storage, () => {
      this.sql.exec('DELETE FROM webauthn_challenges WHERE expires_at <= ?', now);
      const found = this.sql.one<WebAuthnChallengeRow>(
        'SELECT * FROM webauthn_challenges WHERE id = ? AND purpose = ? AND expires_at > ?',
        challengeId, purpose, now,
      );
      if (!found) return null;
      if (targetId !== undefined && found.target_id && found.target_id !== targetId) return null;
      this.sql.exec('DELETE FROM webauthn_challenges WHERE id = ?', found.id);
      return found;
    });
  }

  async verifyAndAdvancePasskey(input: VerifyPasskeyInput): Promise<VerifyPasskeyResult> {
    const waCred = this.sql.one<WebAuthnRow>(
      'SELECT * FROM webauthn_credentials WHERE credential_id = ?',
      input.assertion.credentialId,
    );
    if (!waCred) {
      return { ok: false, response: internalError(input.unknown[0], 'unknown_passkey', input.unknown[1]) };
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
    const [failStatus, failCode, failFallback] = input.failure;
    if (!check.ok) {
      return { ok: false, response: internalError(failStatus, failCode, check.reason ?? failFallback) };
    }
    const advanced = runSyncTx(this.storage, () => {
      const current = this.sql.one<Pick<WebAuthnRow, 'sign_count'>>(
        'SELECT sign_count FROM webauthn_credentials WHERE id = ?',
        waCred.id,
      );
      if (!current || (current.sign_count > 0 && check.signCount <= current.sign_count)) return null;
      const nextCount = Math.max(current.sign_count, check.signCount);
      this.sql.exec('UPDATE webauthn_credentials SET sign_count = ?, last_used_at = ? WHERE id = ?', nextCount, input.now, waCred.id);
      return nextCount;
    });
    if (advanced === null) {
      return { ok: false, response: internalError(failStatus, failCode, failFallback) };
    }
    return { ok: true, cred: waCred, signCount: advanced };
  }

  issueChallenge(body: unknown): Response {
    const input = isRecord(body) ? body : {};
    const purpose = input.purpose === 'delete' ? 'delete' : input.purpose === 'login' ? 'login' : 'register';
    const targetId = typeof input.targetId === 'string' ? input.targetId : null;
    return internalJson({ ...this.insertChallenge(purpose, targetId, nowIso()), purpose }, 201);
  }

  issueLoginOptions(): Response {
    const rows = this.sql.all<WebAuthnRow>('SELECT * FROM webauthn_credentials ORDER BY created_at DESC');
    if (rows.length === 0) return internalJson({ enabled: false });
    const { id: challengeId, challenge, expiresAt } = this.insertChallenge('login', null, nowIso(), true);
    return internalJson({
      enabled: true,
      challengeId,
      challenge,
      expiresAt,
      allowCredentialIds: rows.map((r) => r.credential_id),
    });
  }

  async verifyLoginAssertion(body: unknown): Promise<Response> {
    if (!isRecord(body) || typeof body.challengeId !== 'string' || !body.challengeId || !isPasskeyAssertionInput(body.assertion)) {
      return internalError(400, 'invalid_request', 'challengeId and assertion are required');
    }
    const now = nowIso();
    const ch = this.consumeChallenge(body.challengeId, 'login', now);
    if (!ch) {
      return internalError(401, 'invalid_login_challenge', 'Passkey sign-in challenge is missing, expired, or already used');
    }
    const verified = await this.verifyAndAdvancePasskey({
      assertion: body.assertion,
      expectedChallenge: ch.challenge,
      expectedOrigin: optStr(body.expectedOrigin),
      expectedRpId: optStr(body.expectedRpId),
      now,
      unknown: [401, 'Passkey is not registered on this instance'],
      failure: [401, 'passkey_verification_failed', 'Passkey verification failed'],
    });
    if (!verified.ok) return verified.response;
    return internalJson({ ok: true, passkeyId: verified.cred.id, label: verified.cred.label, signCount: verified.signCount });
  }

  listCredentials(): Response {
    const rows = this.sql.all<WebAuthnRow>('SELECT * FROM webauthn_credentials ORDER BY created_at DESC');
    return internalJson({ items: rows.map(toWebAuthnDto) });
  }

  async registerCredential(body: unknown): Promise<Response> {
    if (!isRecord(body) || !hasNonEmptyStrings(body, REGISTER_FIELDS)) {
      return internalError(400, 'invalid_registration_challenge', 'Passkey registration challenge is missing, expired, or already used');
    }
    const now = nowIso();
    const ch = this.consumeChallenge(body.challengeId as string, 'register', now);
    if (!ch) {
      return internalError(400, 'invalid_registration_challenge', 'Passkey registration challenge is missing, expired, or already used');
    }
    const verified = await verifyWebAuthnRegistrationClientData({
      publicKeySpkiBase64: body.publicKeySpki as string,
      clientDataJsonBase64: body.clientDataJSON as string,
      expectedChallenge: ch.challenge,
      expectedOrigin: optStr(body.expectedOrigin) ?? '',
    });
    if (!verified.ok) {
      return internalError(403, 'registration_verification_failed', verified.reason ?? 'Passkey registration verification failed');
    }
    const credentialId = body.credentialId as string;
    const label = typeof body.label === 'string' && body.label.trim() ? body.label.trim() : 'Touch ID / Face ID';
    const transports = Array.isArray(body.transports) ? body.transports : ['internal'];
    const saved = runSyncTx(this.storage, (): { ok: true; row: WebAuthnRow } | { ok: false; response: Response } => {
      if (this.sql.one<{ id: string }>('SELECT id FROM webauthn_credentials WHERE credential_id = ?', credentialId)) {
        return { ok: false, response: internalError(409, 'passkey_already_registered', 'This passkey is already registered') };
      }
      const id = crypto.randomUUID();
      this.sql.exec(
        "INSERT INTO webauthn_credentials (id, credential_id, label, public_key_spki, algorithm, transports_json, sign_count, created_at, last_used_at) VALUES (?, ?, ?, ?, 'ES256', ?, 0, ?, NULL)",
        id, credentialId, label, body.publicKeySpki as string, JSON.stringify(transports), now,
      );
      return { ok: true, row: this.sql.one<WebAuthnRow>('SELECT * FROM webauthn_credentials WHERE id = ?', id)! };
    });
    return saved.ok ? internalJson(toWebAuthnDto(saved.row), 201) : saved.response;
  }

  async deleteCredential(id: string, body: unknown): Promise<Response> {
    if (!this.sql.one<WebAuthnRow>('SELECT * FROM webauthn_credentials WHERE id = ?', id)) {
      return internalError(404, 'passkey_not_found', 'Registered passkey not found');
    }
    const input = isRecord(body) ? body : {};
    const now = nowIso();
    let authorized = false;
    if (input.ownerAuthProof !== undefined) {
      authorized = await verifyPasskeyDeleteProof(this.env, id, input.ownerAuthProof as OwnerAuthProof, Date.now(), {
        consumeJti: (jti, expiresAt) => consumeGatewayAuthProofJti(this.sql, this.storage, jti, expiresAt),
      });
    }
    if (!authorized && isPasskeyAssertionInput(input.assertion) && typeof input.challengeId === 'string' && input.challengeId) {
      const ch = this.consumeChallenge(input.challengeId, 'delete', now, id);
      if (!ch) {
        return internalError(403, 'invalid_delete_challenge', 'Passkey deletion challenge is missing, expired, or bound to a different passkey');
      }
      const verified = await this.verifyAndAdvancePasskey({
        assertion: input.assertion,
        expectedChallenge: ch.challenge,
        expectedOrigin: optStr(input.expectedOrigin),
        expectedRpId: optStr(input.expectedRpId),
        now,
        unknown: [403, 'WebAuthn credential is not registered'],
        failure: [403, 'biometric_verification_failed', 'Biometric verification failed'],
      });
      if (!verified.ok) return verified.response;
      authorized = true;
    }
    if (!authorized) {
      return input.ownerAuthProof !== undefined
        ? internalError(403, 'invalid_auth_proof', 'Owner passphrase authorization proof is invalid, expired, or bound to a different passkey')
        : internalError(403, 'reauth_required', 'Deleting a registered passkey requires Touch ID / Face ID verification or your owner master passphrase');
    }
    runSyncTx(this.storage, () => {
      this.sql.exec('DELETE FROM webauthn_credentials WHERE id = ?', id);
    });
    return internalJson({ ok: true });
  }
}
