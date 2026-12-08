import { base64UrlToBytes, bytesToBase64, randomBytes, utf8 } from '@clavis/shared';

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
  const normalizedEmail = ownerEmail.trim();
  const normalizedChallenge = serverChallenge.trim();
  if (!normalizedEmail) {
    throw new Error('Owner email is required for passkey registration.');
  }
  if (!normalizedChallenge) {
    throw new Error('Server challenge is required for passkey registration.');
  }
  const rpId = window.location.hostname;
  const challenge = utf8(normalizedChallenge);
  const userId = stableUserId ? utf8(stableUserId) : randomBytes(16);

  const credential = (await navigator.credentials.create({
    publicKey: {
      challenge,
      rp: { name: 'Clavis Custody Gateway', id: rpId },
      user: {
        id: userId,
        name: normalizedEmail,
        displayName: normalizedEmail,
      },
      pubKeyCredParams: [{ type: 'public-key', alg: -7 }],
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
  if (typeof response.getPublicKeyAlgorithm !== 'function') {
    throw new Error(
      'Your browser did not report the passkey public key algorithm; ES256 (-7) is required.',
    );
  }
  const alg = response.getPublicKeyAlgorithm();
  if (alg !== -7) {
    throw new Error(`Unsupported authenticator algorithm (${alg}); ES256 (-7) is required.`);
  }
  const rawIdBytes = new Uint8Array(credential.rawId);
  const spkiBytes = new Uint8Array(spki);
  const clientDataBytes = new Uint8Array(response.clientDataJSON);
  if (
    rawIdBytes.byteLength === 0 ||
    spkiBytes.byteLength === 0 ||
    clientDataBytes.byteLength === 0
  ) {
    throw new Error('Passkey registration returned empty credential material.');
  }
  const transports =
    typeof response.getTransports === 'function' ? response.getTransports() : [];

  return {
    credentialId: bytesToBase64(rawIdBytes),
    publicKeySpki: bytesToBase64(spkiBytes),
    clientDataJSON: bytesToBase64(clientDataBytes),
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
  const normalizedChallenge = challenge.trim();
  if (!normalizedChallenge) {
    throw new Error('Challenge is required for biometric verification.');
  }
  const rpId = window.location.hostname;
  const uniqueCredentialIds = Array.from(
    new Set(allowedCredentialIds.map((id) => id.trim()).filter((id) => id.length > 0)),
  );
  const allowCredentials: PublicKeyCredentialDescriptor[] = uniqueCredentialIds.map((id) => ({
    type: 'public-key',
    id: decodeCredentialId(id),
  }));

  const assertion = (await navigator.credentials.get({
    publicKey: {
      challenge: utf8(normalizedChallenge),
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
  const rawIdBytes = new Uint8Array(assertion.rawId);
  const authenticatorDataBytes = new Uint8Array(response.authenticatorData);
  const clientDataBytes = new Uint8Array(response.clientDataJSON);
  const signatureBytes = new Uint8Array(response.signature);
  if (
    rawIdBytes.byteLength === 0 ||
    authenticatorDataBytes.byteLength === 0 ||
    clientDataBytes.byteLength === 0 ||
    signatureBytes.byteLength === 0
  ) {
    throw new Error('Biometric verification returned incomplete assertion data.');
  }

  return {
    credentialId: bytesToBase64(rawIdBytes),
    authenticatorData: bytesToBase64(authenticatorDataBytes),
    clientDataJSON: bytesToBase64(clientDataBytes),
    signature: bytesToBase64(signatureBytes),
  };
}

function decodeCredentialId(value: string): Uint8Array<ArrayBuffer> {
  const normalized = value.trim();
  if (!normalized) {
    throw new Error('Invalid credential ID.');
  }
  const decoded = base64UrlToBytes(normalized);
  if (decoded.byteLength === 0) {
    throw new Error('Invalid credential ID.');
  }
  return decoded;
}
