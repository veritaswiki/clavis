import { base64ToBytes, bytesToBase64, randomBytes, utf8 } from '@clavis/shared';

/**
 * Browser WebAuthn / Passkey helper for Touch ID / Face ID / Windows Hello
 * and roaming hardware security keys (e.g. YubiKey) with `userVerification: "required"`.
 */

export function isWebAuthnSupported(): boolean {
  return (
    typeof window !== 'undefined' &&
    typeof window.PublicKeyCredential !== 'undefined' &&
    typeof navigator.credentials?.create === 'function' &&
    typeof navigator.credentials?.get === 'function'
  );
}

export function detectPlatformDeviceLabel(): string {
  if (typeof navigator === 'undefined') return 'This device';
  const ua = navigator.userAgent;
  if (/iPhone/i.test(ua)) return 'iPhone · Face ID';
  if (/iPad/i.test(ua)) return 'iPad · Passkey';
  if (/Macintosh|Mac OS X/i.test(ua)) return 'Mac · Touch ID';
  if (/Windows/i.test(ua)) return 'Windows Hello';
  if (/Android/i.test(ua)) return 'Android Passkey';
  return 'This device passkey';
}

export interface RegisteredPasskeyPayload {
  credentialId: string;
  publicKeySpki: string;
  clientDataJSON: string;
  transports: string[];
}

export async function registerBiometricPasskey(
  ownerEmail: string,
  serverChallenge: string,
  stableUserId?: string,
): Promise<RegisteredPasskeyPayload> {
  if (!isWebAuthnSupported()) {
    throw new Error('WebAuthn / Passkeys are not supported in this browser.');
  }
  const rpId = window.location.hostname;
  const challenge = utf8(serverChallenge);
  const userId = stableUserId ? utf8(stableUserId) : randomBytes(16);

  const credential = (await navigator.credentials.create({
    publicKey: {
      challenge,
      rp: { name: 'Clavis Custody Gateway', id: rpId },
      user: {
        id: userId,
        name: ownerEmail,
        displayName: ownerEmail,
      },
      pubKeyCredParams: [{ type: 'public-key', alg: -7 }], // ES256 (P-256)
      authenticatorSelection: {
        residentKey: 'preferred',
        userVerification: 'required',
      },
      timeout: 60_000,
      attestation: 'none',
    },
  })) as PublicKeyCredential | null;

  if (!credential) {
    throw new Error('Passkey registration was cancelled.');
  }

  const response = credential.response as AuthenticatorAttestationResponse;
  const spki = typeof response.getPublicKey === 'function' ? response.getPublicKey() : null;
  if (!spki) {
    throw new Error(
      'Your browser did not expose the ES256 public key (getPublicKey). Try Chrome, Safari, or Edge.',
    );
  }
  const alg = typeof response.getPublicKeyAlgorithm === 'function' ? response.getPublicKeyAlgorithm() : -7;
  if (alg !== -7) {
    throw new Error(`Unsupported authenticator algorithm (${alg}); ES256 (-7) is required.`);
  }
  const transports =
    typeof response.getTransports === 'function' ? response.getTransports() : [];

  return {
    credentialId: bytesToBase64(new Uint8Array(credential.rawId)),
    publicKeySpki: bytesToBase64(new Uint8Array(spki)),
    clientDataJSON: bytesToBase64(new Uint8Array(response.clientDataJSON)),
    transports,
  };
}

export interface SignedBiometricAssertion {
  credentialId: string;
  authenticatorData: string;
  clientDataJSON: string;
  signature: string;
}

export async function signBiometricApproval(
  challenge: string,
  allowedCredentialIds: string[],
): Promise<SignedBiometricAssertion> {
  if (!isWebAuthnSupported()) {
    throw new Error('WebAuthn / Passkeys are not supported in this browser.');
  }
  const rpId = window.location.hostname;
  const allowCredentials: PublicKeyCredentialDescriptor[] = allowedCredentialIds.map((id) => ({
    type: 'public-key',
    id: decodeCredentialId(id),
  }));

  const assertion = (await navigator.credentials.get({
    publicKey: {
      challenge: utf8(challenge),
      rpId,
      allowCredentials,
      userVerification: 'required',
      timeout: 60_000,
    },
  })) as PublicKeyCredential | null;

  if (!assertion) {
    throw new Error('Biometric verification was cancelled.');
  }

  const response = assertion.response as AuthenticatorAssertionResponse;
  return {
    credentialId: bytesToBase64(new Uint8Array(assertion.rawId)),
    authenticatorData: bytesToBase64(new Uint8Array(response.authenticatorData)),
    clientDataJSON: bytesToBase64(new Uint8Array(response.clientDataJSON)),
    signature: bytesToBase64(new Uint8Array(response.signature)),
  };
}

function decodeCredentialId(value: string): Uint8Array<ArrayBuffer> {
  try {
    return base64ToBytes(value);
  } catch {
    return utf8(value);
  }
}
