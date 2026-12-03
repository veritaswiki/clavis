import { base64UrlToBytes, bytesToHex, concatBytes, utf8 } from '../encoding';
import { errorMessage } from '../format';

/**
 * Pure WebCrypto WebAuthn ES256 assertion verification (Section 7.4).
 * Enforces:
 * - Matching challenge & expected origin & rpIdHash
 * - User Present (UP, bit 0x01) AND User Verified (UV, bit 0x04 — Touch ID / Face ID / Windows Hello)
 * - Valid ECDSA P-256 SHA-256 signature over `authenticatorData || SHA-256(clientDataJSON)`
 */

export interface WebAuthnAssertionInput {
  publicKeySpkiBase64: string;
  authenticatorDataBase64: string;
  clientDataJsonBase64: string;
  signatureBase64: string;
  expectedChallenge: string;
  expectedOrigin: string;
  expectedRpId: string;
  previousSignCount: number;
}

export interface WebAuthnVerifyResult {
  ok: boolean;
  reason?: string;
  signCount: number;
  userVerified: boolean;
}

function derEcdsaToP1363(der: Uint8Array): Uint8Array<ArrayBuffer> | null {
  // Already raw 64-byte IEEE P1363 signature (r || s)
  if (der.length === 64) {
    const out = new Uint8Array(new ArrayBuffer(64));
    out.set(der);
    return out;
  }
  // ASN.1 SEQUENCE { INTEGER r, INTEGER s }
  if (der.length < 8 || der[0] !== 0x30) return null;
  let offset = 2;
  if (der[1] & 0x80) {
    const lenBytes = der[1] & 0x7f;
    offset = 2 + lenBytes;
  }
  if (der[offset] !== 0x02) return null;
  const rLen = der[offset + 1];
  const rStart = offset + 2;
  const rEnd = rStart + rLen;
  if (rEnd >= der.length || der[rEnd] !== 0x02) return null;
  const sLen = der[rEnd + 1];
  const sStart = rEnd + 2;
  const sEnd = sStart + sLen;
  if (sEnd > der.length) return null;

  const rBytes = der.slice(rStart, rEnd);
  const sBytes = der.slice(sStart, sEnd);
  const trim = (b: Uint8Array): Uint8Array => {
    let i = 0;
    while (i < b.length - 1 && b[i] === 0) i += 1;
    return b.slice(i);
  };
  const r = trim(rBytes);
  const s = trim(sBytes);
  if (r.length > 32 || s.length > 32) return null;
  const raw = new Uint8Array(new ArrayBuffer(64));
  raw.set(r, 32 - r.length);
  raw.set(s, 64 - s.length);
  return raw;
}

export async function verifyWebAuthnAssertion(
  input: WebAuthnAssertionInput,
): Promise<WebAuthnVerifyResult> {
  try {
    const authData = base64UrlToBytes(input.authenticatorDataBase64);
    const clientDataBytes = base64UrlToBytes(input.clientDataJsonBase64);
    const signatureRawOrDer = base64UrlToBytes(input.signatureBase64);
    const spkiBytes = base64UrlToBytes(input.publicKeySpkiBase64);

    if (authData.length < 37) {
      return { ok: false, reason: 'Authenticator data is too short', signCount: 0, userVerified: false };
    }

    const clientData = JSON.parse(new TextDecoder().decode(clientDataBytes)) as {
      type?: string;
      challenge?: string;
      origin?: string;
    };
    if (clientData.type !== 'webauthn.get') {
      return { ok: false, reason: 'Invalid WebAuthn clientData type', signCount: 0, userVerified: false };
    }
    const challengeDecoded = new TextDecoder().decode(base64UrlToBytes(clientData.challenge ?? ''));
    if (
      clientData.challenge !== input.expectedChallenge &&
      challengeDecoded !== input.expectedChallenge
    ) {
      return { ok: false, reason: 'WebAuthn challenge mismatch', signCount: 0, userVerified: false };
    }
    if (clientData.origin !== input.expectedOrigin) {
      return { ok: false, reason: 'WebAuthn origin mismatch', signCount: 0, userVerified: false };
    }

    // Verify rpIdHash (first 32 bytes of authenticatorData)
    const expectedRpHash = new Uint8Array(await crypto.subtle.digest('SHA-256', utf8(input.expectedRpId)));
    for (let i = 0; i < 32; i += 1) {
      if (authData[i] !== expectedRpHash[i]) {
        return { ok: false, reason: 'WebAuthn RP ID hash mismatch', signCount: 0, userVerified: false };
      }
    }

    const flags = authData[32];
    const userPresent = (flags & 0x01) !== 0;
    const userVerified = (flags & 0x04) !== 0;
    if (!userPresent) {
      return { ok: false, reason: 'WebAuthn user presence (UP) flag missing', signCount: 0, userVerified };
    }
    if (!userVerified) {
      return {
        ok: false,
        reason: 'Hardware biometric user verification (UV) is required',
        signCount: 0,
        userVerified: false,
      };
    }

    const signCount =
      ((authData[33] << 24) | (authData[34] << 16) | (authData[35] << 8) | authData[36]) >>> 0;
    // W3C WebAuthn §7.2 step 21: if either stored or reported signCount > 0, signCount must strictly increase.
    if ((input.previousSignCount > 0 || signCount > 0) && signCount <= input.previousSignCount) {
      return { ok: false, reason: 'WebAuthn authenticator signCount replay detected', signCount, userVerified };
    }

    const clientDataHash = new Uint8Array(await crypto.subtle.digest('SHA-256', clientDataBytes));
    const signedData = concatBytes(authData, clientDataHash);

    const p1363Sig = derEcdsaToP1363(signatureRawOrDer);
    if (!p1363Sig) {
      return { ok: false, reason: 'Malformed ECDSA signature', signCount, userVerified };
    }

    const pubKey = await crypto.subtle.importKey(
      'spki',
      spkiBytes,
      { name: 'ECDSA', namedCurve: 'P-256' },
      false,
      ['verify'],
    );
    const valid = await crypto.subtle.verify(
      { name: 'ECDSA', hash: 'SHA-256' },
      pubKey,
      p1363Sig,
      signedData,
    );
    if (!valid) {
      return { ok: false, reason: 'WebAuthn signature verification failed', signCount, userVerified };
    }
    return { ok: true, signCount, userVerified: true };
  } catch (error) {
    return {
      ok: false,
      reason: errorMessage(error, 'WebAuthn verification failed'),
      signCount: 0,
      userVerified: false,
    };
  }
}

export interface WebAuthnRegistrationVerifyInput {
  publicKeySpkiBase64: string;
  clientDataJsonBase64: string;
  expectedChallenge: string;
  expectedOrigin: string;
}

export async function verifyWebAuthnRegistrationClientData(
  input: WebAuthnRegistrationVerifyInput,
): Promise<{ ok: boolean; reason?: string }> {
  try {
    const clientDataBytes = base64UrlToBytes(input.clientDataJsonBase64);
    const spkiBytes = base64UrlToBytes(input.publicKeySpkiBase64);

    // Ensure the public key is a valid ES256 (P-256) SPKI key
    await crypto.subtle.importKey(
      'spki',
      spkiBytes,
      { name: 'ECDSA', namedCurve: 'P-256' },
      false,
      ['verify'],
    );

    const clientData = JSON.parse(new TextDecoder().decode(clientDataBytes)) as {
      type?: string;
      challenge?: string;
      origin?: string;
    };
    if (clientData.type !== 'webauthn.create') {
      return { ok: false, reason: 'Invalid WebAuthn registration clientData type' };
    }
    const challengeDecoded = new TextDecoder().decode(base64UrlToBytes(clientData.challenge ?? ''));
    if (
      clientData.challenge !== input.expectedChallenge &&
      challengeDecoded !== input.expectedChallenge
    ) {
      return { ok: false, reason: 'WebAuthn registration challenge mismatch' };
    }
    if (clientData.origin !== input.expectedOrigin) {
      return { ok: false, reason: 'WebAuthn registration origin mismatch' };
    }
    return { ok: true };
  } catch (error) {
    return {
      ok: false,
      reason: errorMessage(error, 'WebAuthn registration verification failed'),
    };
  }
}

/**
 * Cryptographic digest binding an explicit approval to the exact HTTP method, full URL (including query),
 * request body, and tool name (H6), preventing parameter/body tampering between approval and redemption.
 */
export async function computeApprovalScopeDigest(input: {
  toolName: string;
  method?: string | null;
  url?: string | null;
  body?: string | null;
  actionSummary: string;
}): Promise<string> {
  const canonical = JSON.stringify({
    toolName: input.toolName,
    method: input.method ? input.method.trim().toUpperCase() : null,
    url: input.url ?? null,
    body: input.body ?? null,
    actionSummary: input.actionSummary,
  });
  const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', utf8(canonical)));
  return bytesToHex(digest);
}
