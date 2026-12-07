import { timingSafeEqualAsync, utf8 } from '@clavis/shared';
import type { Env } from '../env';
import { getAccountStub } from './account';
import { hmacSha256Base64Url, sha256HexBytes } from './crypto';
import { doRpc } from './do';
import type { DoSql } from './do-sql';
import { futureIso, nowIso, sha256Hex } from './ids';
import type { TransactionStorage } from './kek-wrap';
import { resolveGatewayKekPreviousSecret, resolveGatewayKekSecret } from './secret-env';

/**
 * Cryptographically bound, short-lived, single-use HMAC-SHA256 authorization
 * proofs for sensitive cross-DO operations (such as passkey deletion authorized
 * by owner master passphrase in AccountDO and enforced by GatewayDO).
 *
 * Eliminates raw boolean privilege flags across DO boundaries AND enforces
 * single-use `jti` replay protection across ALL modes:
 * - When `env.GATEWAY_KEK` is configured (or in non-prod test/dev), signs and
 *   verifies with a domain-separated HMAC-SHA256 key derived from the KEK
 *   (with zero-downtime `GATEWAY_KEK_PREVIOUS` verification fallback) and
 *   consumes `jti` once in GatewayDO `consumed_auth_proofs`.
 * - On zero-configuration production deploys without `GATEWAY_KEK`, delegates
 *   verification to AccountDO's single-use proof store backed by a per-DO random
 *   256-bit HMAC secret.
 */

export const PASSKEY_DELETE_PROOF_TTL_SECONDS = 60;
const PASSKEY_DELETE_MAX_TTL_MS = 5 * 60 * 1000;
const PROOF_KEY_DOMAIN_SEP = 'clavis:owner-auth-proof-key:v1';
const DEV_FALLBACK_KEK = 'clavis-dev-fallback:local';

export interface OwnerAuthProof {
  credentialId: string;
  expiresAt: string;
  jti: string;
  sig: string;
}

export interface VerifyPasskeyDeleteProofOptions {
  /** Single-use `jti` consumer (e.g. GatewayDO `consumed_auth_proofs` table). */
  consumeJti?: (jti: string, expiresAt: string) => Promise<boolean> | boolean;
}

export function isOwnerAuthProofShape(value: unknown): value is OwnerAuthProof {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return false;
  const candidate = value as Record<string, unknown>;
  return (
    typeof candidate.credentialId === 'string' &&
    candidate.credentialId.length > 0 &&
    candidate.credentialId.length <= 200 &&
    typeof candidate.expiresAt === 'string' &&
    candidate.expiresAt.length > 0 &&
    candidate.expiresAt.length <= 64 &&
    typeof candidate.jti === 'string' &&
    candidate.jti.length >= 16 &&
    candidate.jti.length <= 128 &&
    typeof candidate.sig === 'string' &&
    candidate.sig.length > 0 &&
    candidate.sig.length <= 256
  );
}

export function isValidProofExpiry(expiresAt: string, nowMs = Date.now()): boolean {
  const expiresMs = Date.parse(expiresAt);
  return (
    Number.isFinite(expiresMs) &&
    expiresMs > nowMs &&
    expiresMs <= nowMs + PASSKEY_DELETE_MAX_TTL_MS
  );
}

export function canonicalPasskeyDeleteProofMessage(
  credentialId: string,
  expiresAt: string,
  jti: string,
): string {
  return `clavis:passkey-delete-proof:v2:${credentialId}:${expiresAt}:${jti}`;
}

export async function signPasskeyDeleteProofWithSecret(
  secret: string,
  credentialId: string,
  expiresAt = futureIso(PASSKEY_DELETE_PROOF_TTL_SECONDS),
  jti = crypto.randomUUID(),
): Promise<OwnerAuthProof> {
  const sig = await hmacSha256Base64Url(
    secret,
    canonicalPasskeyDeleteProofMessage(credentialId, expiresAt, jti),
  );
  return { credentialId, expiresAt, jti, sig };
}

export async function verifyPasskeyDeleteProofWithSecret(
  secret: string,
  expectedCredentialId: string,
  proof: OwnerAuthProof,
  nowMs = Date.now(),
): Promise<boolean> {
  if (proof.credentialId !== expectedCredentialId) return false;
  if (!isValidProofExpiry(proof.expiresAt, nowMs)) return false;
  const expectedSig = await hmacSha256Base64Url(
    secret,
    canonicalPasskeyDeleteProofMessage(expectedCredentialId, proof.expiresAt, proof.jti),
  );
  return await timingSafeEqualAsync(proof.sig, expectedSig);
}

export async function deriveSharedProofSecret(
  env: Pick<Env, 'GATEWAY_KEK' | 'ENVIRONMENT'>,
): Promise<string | null> {
  const { configured, hasExternal, isNonProd } = await resolveGatewayKekSecret(env);
  if (!hasExternal && !isNonProd) {
    return null;
  }
  return sha256HexBytes(utf8(`${PROOF_KEY_DOMAIN_SEP}:${configured || DEV_FALLBACK_KEK}`));
}

async function derivePreviousSharedProofSecret(
  env: Pick<Env, 'GATEWAY_KEK_PREVIOUS' | 'ENVIRONMENT'>,
): Promise<string | null> {
  const { configured, hasPrevious } = await resolveGatewayKekPreviousSecret(env);
  if (!hasPrevious || !configured) return null;
  return sha256HexBytes(utf8(`${PROOF_KEY_DOMAIN_SEP}:${configured}`));
}

export async function signPasskeyDeleteProof(
  env: Pick<Env, 'GATEWAY_KEK' | 'ENVIRONMENT'>,
  credentialId: string,
  expiresAt = futureIso(PASSKEY_DELETE_PROOF_TTL_SECONDS),
  jti = crypto.randomUUID(),
): Promise<OwnerAuthProof | null> {
  const sharedSecret = await deriveSharedProofSecret(env);
  if (!sharedSecret) return null;
  return signPasskeyDeleteProofWithSecret(sharedSecret, credentialId, expiresAt, jti);
}

/**
 * Atomically record a proof `jti` in GatewayDO `consumed_auth_proofs` so no
 * valid proof can ever be replayed within its TTL window.
 */
export async function consumeGatewayAuthProofJti(
  sql: DoSql,
  storage: TransactionStorage | undefined,
  jti: string,
  expiresAt: string,
): Promise<boolean> {
  const jtiHash = await sha256Hex(jti);
  const now = nowIso();
  const run = (): boolean => {
    sql.exec('DELETE FROM consumed_auth_proofs WHERE expires_at <= ?', now);
    const existing = sql.one<{ jti_hash: string }>(
      'SELECT jti_hash FROM consumed_auth_proofs WHERE jti_hash = ?',
      jtiHash,
    );
    if (existing) return false;
    sql.exec(
      'INSERT INTO consumed_auth_proofs (jti_hash, expires_at, consumed_at) VALUES (?, ?, ?)',
      jtiHash,
      expiresAt,
      now,
    );
    return true;
  };
  return storage ? storage.transactionSync(run) : run();
}

export async function verifyPasskeyDeleteProof(
  env: Env,
  expectedCredentialId: string,
  proof: unknown,
  nowMs = Date.now(),
  options?: VerifyPasskeyDeleteProofOptions,
): Promise<boolean> {
  if (!isOwnerAuthProofShape(proof)) return false;
  if (proof.credentialId !== expectedCredentialId) return false;
  if (!isValidProofExpiry(proof.expiresAt, nowMs)) return false;

  let sharedSecret: string | null;
  try {
    sharedSecret = await deriveSharedProofSecret(env);
  } catch {
    return false;
  }

  if (sharedSecret) {
    let valid = await verifyPasskeyDeleteProofWithSecret(
      sharedSecret,
      expectedCredentialId,
      proof,
      nowMs,
    );
    if (!valid) {
      const prevSecret = await derivePreviousSharedProofSecret(env).catch(() => null);
      if (prevSecret) {
        valid = await verifyPasskeyDeleteProofWithSecret(
          prevSecret,
          expectedCredentialId,
          proof,
          nowMs,
        );
      }
    }
    if (!valid) return false;
    if (options?.consumeJti) {
      return Boolean(await options.consumeJti(proof.jti, proof.expiresAt));
    }
    return true;
  }

  try {
    const res = await doRpc('account.consumeOwnerAuthProof', () =>
      getAccountStub(env).consumeOwnerAuthProofRpc({
        credentialId: expectedCredentialId,
        expiresAt: proof.expiresAt,
        jti: proof.jti,
        sig: proof.sig,
      }),
    );
    if (res.valid !== true) return false;
    if (options?.consumeJti) {
      return Boolean(await options.consumeJti(proof.jti, proof.expiresAt));
    }
    return true;
  } catch {
    return false;
  }
}
