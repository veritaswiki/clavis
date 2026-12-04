import {
  base64ToBytes,
  base64UrlToBytes,
  bytesToBase64,
  bytesToBase64Url,
  randomBytes,
  utf8,
  zeroize,
} from '../encoding';

/**
 * Pure WebCrypto Human E2E Encrypted Share envelopes (Section 7.3).
 * Supports:
 * - `clv1:share-aes256gcm:<iv>.<ct>` (client-generated random 256-bit share key kept only in URL fragment `#key=...`)
 * - `clv1:ecdh-p256-aes256gcm:<iv>.<ct>` (recipient public-key ECDH P-256 + HKDF-SHA256 + AES-256-GCM)
 * - `clv2:pq-hybrid-mlkem768:...` (explicitly reserved for post-quantum hybrid KEM upgrade)
 */

export async function encryptSymmetricShare(
  plaintext: string,
  aadLabel: string,
): Promise<{ envelope: string; fragmentKey: string; cryptoVersion: 'clv1:share-aes256gcm' }> {
  const rawKey = randomBytes(32);
  const iv = randomBytes(12);
  const plainBytes = utf8(plaintext);
  try {
    const key = await crypto.subtle.importKey('raw', rawKey, { name: 'AES-GCM' }, false, ['encrypt']);
    const ct = await crypto.subtle.encrypt(
      { name: 'AES-GCM', iv, additionalData: utf8(`clv1:share:${aadLabel}`) },
      key,
      plainBytes,
    );
    return {
      cryptoVersion: 'clv1:share-aes256gcm',
      envelope: `clv1:share-aes256gcm:${bytesToBase64(iv)}.${bytesToBase64(new Uint8Array(ct))}`,
      fragmentKey: bytesToBase64Url(rawKey),
    };
  } finally {
    zeroize(rawKey, plainBytes);
  }
}

export async function decryptSymmetricShare(
  envelope: string,
  fragmentKey: string,
  aadLabel: string,
): Promise<string> {
  if (envelope.startsWith('clv2:pq-hybrid-mlkem768:')) {
    throw new Error('This share uses a reserved post-quantum hybrid envelope (clv2:pq-hybrid-mlkem768)');
  }
  const prefix = 'clv1:share-aes256gcm:';
  if (!envelope.startsWith(prefix)) {
    throw new Error('Unsupported share ciphertext envelope');
  }
  const body = envelope.slice(prefix.length);
  const dot = body.indexOf('.');
  if (dot <= 0 || dot === body.length - 1) throw new Error('Malformed share envelope');
  const iv = base64ToBytes(body.slice(0, dot));
  const ct = base64ToBytes(body.slice(dot + 1));
  const rawKey = base64UrlToBytes(fragmentKey.trim());
  let plain: ArrayBuffer | null = null;
  try {
    const key = await crypto.subtle.importKey('raw', rawKey, { name: 'AES-GCM' }, false, ['decrypt']);
    plain = await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv, additionalData: utf8(`clv1:share:${aadLabel}`) },
      key,
      ct,
    );
    return new TextDecoder().decode(plain);
  } finally {
    zeroize(rawKey, plain);
  }
}

export async function generateShareRecipientKeypair(): Promise<{
  publicKeyJwk: JsonWebKey;
  privateKeyJwk: JsonWebKey;
}> {
  const pair = (await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, [
    'deriveBits',
  ])) as CryptoKeyPair;
  const publicKeyJwk = (await crypto.subtle.exportKey('jwk', pair.publicKey)) as JsonWebKey;
  const privateKeyJwk = (await crypto.subtle.exportKey('jwk', pair.privateKey)) as JsonWebKey;
  return { publicKeyJwk, privateKeyJwk };
}

export async function encryptPublicKeyShare(
  plaintext: string,
  recipientPublicKeyJwk: JsonWebKey,
  aadLabel: string,
): Promise<{
  envelope: string;
  senderPublicKeyJwk: JsonWebKey;
  cryptoVersion: 'clv1:ecdh-p256-aes256gcm';
}> {
  const ephemeral = (await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, [
    'deriveBits',
  ])) as CryptoKeyPair;
  const recipientKey = await crypto.subtle.importKey(
    'jwk',
    recipientPublicKeyJwk,
    { name: 'ECDH', namedCurve: 'P-256' },
    false,
    [],
  );
  let sharedBits: ArrayBuffer | null = null;
  let plainBytes: Uint8Array<ArrayBuffer> | null = null;
  try {
    sharedBits = await crypto.subtle.deriveBits(
      { name: 'ECDH', public: recipientKey } as unknown as Parameters<SubtleCrypto['deriveBits']>[0],
      ephemeral.privateKey,
      256,
    );
    const hkdfKey = await crypto.subtle.importKey('raw', sharedBits, 'HKDF', false, ['deriveKey']);
    const iv = randomBytes(12);
    const aesKey = await crypto.subtle.deriveKey(
      {
        name: 'HKDF',
        hash: 'SHA-256',
        salt: iv,
        info: utf8(`clv1:ecdh-p256-aes256gcm:${aadLabel}`),
      },
      hkdfKey,
      { name: 'AES-GCM', length: 256 },
      false,
      ['encrypt'],
    );
    plainBytes = utf8(plaintext);
    const ct = await crypto.subtle.encrypt(
      { name: 'AES-GCM', iv, additionalData: utf8(`clv1:ecdh-share:${aadLabel}`) },
      aesKey,
      plainBytes,
    );
    const senderPublicKeyJwk = (await crypto.subtle.exportKey(
      'jwk',
      ephemeral.publicKey,
    )) as JsonWebKey;
    return {
      cryptoVersion: 'clv1:ecdh-p256-aes256gcm',
      envelope: `clv1:ecdh-p256-aes256gcm:${bytesToBase64(iv)}.${bytesToBase64(new Uint8Array(ct))}`,
      senderPublicKeyJwk,
    };
  } finally {
    zeroize(sharedBits, plainBytes);
  }
}

export async function decryptPublicKeyShare(
  envelope: string,
  senderPublicKeyJwk: JsonWebKey,
  recipientPrivateKeyJwk: JsonWebKey,
  aadLabel: string,
): Promise<string> {
  if (envelope.startsWith('clv2:pq-hybrid-mlkem768:')) {
    throw new Error('This share uses a reserved post-quantum hybrid envelope (clv2:pq-hybrid-mlkem768)');
  }
  const prefix = 'clv1:ecdh-p256-aes256gcm:';
  if (!envelope.startsWith(prefix)) throw new Error('Unsupported public-key share envelope');
  const body = envelope.slice(prefix.length);
  const dot = body.indexOf('.');
  if (dot <= 0 || dot === body.length - 1) throw new Error('Malformed public-key share envelope');
  const iv = base64ToBytes(body.slice(0, dot));
  const ct = base64ToBytes(body.slice(dot + 1));

  const senderKey = await crypto.subtle.importKey(
    'jwk',
    senderPublicKeyJwk,
    { name: 'ECDH', namedCurve: 'P-256' },
    false,
    [],
  );
  const privateKey = await crypto.subtle.importKey(
    'jwk',
    recipientPrivateKeyJwk,
    { name: 'ECDH', namedCurve: 'P-256' },
    false,
    ['deriveBits'],
  );
  let sharedBits: ArrayBuffer | null = null;
  let plain: ArrayBuffer | null = null;
  try {
    sharedBits = await crypto.subtle.deriveBits(
      { name: 'ECDH', public: senderKey } as unknown as Parameters<SubtleCrypto['deriveBits']>[0],
      privateKey,
      256,
    );
    const hkdfKey = await crypto.subtle.importKey('raw', sharedBits, 'HKDF', false, ['deriveKey']);
    const aesKey = await crypto.subtle.deriveKey(
      {
        name: 'HKDF',
        hash: 'SHA-256',
        salt: iv,
        info: utf8(`clv1:ecdh-p256-aes256gcm:${aadLabel}`),
      },
      hkdfKey,
      { name: 'AES-GCM', length: 256 },
      false,
      ['decrypt'],
    );
    plain = await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv, additionalData: utf8(`clv1:ecdh-share:${aadLabel}`) },
      aesKey,
      ct,
    );
    return new TextDecoder().decode(plain);
  } finally {
    zeroize(sharedBits, plain);
  }
}
