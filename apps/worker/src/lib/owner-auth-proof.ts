import { timingSafeEqual, utf8 } from '@clavis/shared';
import type { Env } from '../env';
import { getAccountStub } from './account';
import { hmacSha256Base64Url, sha256HexBytes } from './crypto';
import { doPost } from './do';
import { futureIso } from './ids';
import { resolveGatewayKekSecret } from './secret-env';

/**
 * Cryptographically bound, short-lived HMAC-SHA256 authorization proofs for
 * sensitive cross-DO operations (such as passkey deletion authorized by owner
 * master passphrase in AccountDO and enforced by GatewayDO).
 *
 * Eliminates raw boolean privilege flags across DO boundaries:
 * - When `env.GATEWAY_KEK` is configured (or in non-prod test/dev), signs and
 *   verifies locally with a domain-separated HMAC-SHA256 key derived from the KEK.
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
  sig: string;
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

export function canonicalPasskeyDeleteProofMessage(credentialId: string, expiresAt: string): string {
  return `clavis:passkey-delete-proof:v1:${credentialId}:${expiresAt}`;
}

export async function signPasskeyDeleteProofWithSecret(
  secret: string,
  credentialId: string,
  expiresAt = futureIso(PASSKEY_DELETE_PROOF_TTL_SECONDS),
): Promise<OwnerAuthProof> {
  const sig = await hmacSha256Base64Url(
    secret,
    canonicalPasskeyDeleteProofMessage(credentialId, expiresAt),
  );
  return { credentialId, expiresAt, sig };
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
    canonicalPasskeyDeleteProofMessage(expectedCredentialId, proof.expiresAt),
  );
  return timingSafeEqual(proof.sig, expectedSig);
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

export async function signPasskeyDeleteProof(
  env: Pick<Env, 'GATEWAY_KEK' | 'ENVIRONMENT'>,
  credentialId: string,
  expiresAt = futureIso(PASSKEY_DELETE_PROOF_TTL_SECONDS),
): Promise<OwnerAuthProof | null> {
  const sharedSecret = await deriveSharedProofSecret(env);
  if (!sharedSecret) return null;
  return signPasskeyDeleteProofWithSecret(sharedSecret, credentialId, expiresAt);
}

export async function verifyPasskeyDeleteProof(
  env: Env,
  expectedCredentialId: string,
  proof: unknown,
  nowMs = Date.now(),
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
    return verifyPasskeyDeleteProofWithSecret(sharedSecret, expectedCredentialId, proof, nowMs);
  }

  try {
    const res = await doPost<{ valid?: boolean }>(
      getAccountStub(env),
      '/owner/consume-auth-proof',
      {
        credentialId: expectedCredentialId,
        expiresAt: proof.expiresAt,
        sig: proof.sig,
      },
    );
    return res.valid === true;
  } catch {
    return false;
  }
}
