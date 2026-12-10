import { bytesToBase64Url, concatBytes, randomBytes, timingSafeEqualBytes, utf8, zeroize } from './encoding';
import {
  AES_GCM_IV_BYTES,
  AES_GCM_TAG_BYTES,
  decodeEcSpki,
  decodeFixedLength,
  decodeStrictBase64Url,
  generateExportedEcKeypair,
  importEcKey,
  type KemProfile,
} from './pq-core';
import type { PqHybridKemKeypair, PqHybridKemPrivateKey, PqHybridKemPublicKey, PqShareCryptoVersion } from './pq-types';

async function deriveHybridShareAesKey(
  version: PqShareCryptoVersion,
  ssPq: Uint8Array,
  ssClassical: Uint8Array,
  transcriptParts: readonly Uint8Array[],
  aadLabel: string,
  usage: 'encrypt' | 'decrypt',
): Promise<CryptoKey> {
  const salt = new Uint8Array(await crypto.subtle.digest('SHA-512', concatBytes(...transcriptParts)));
  const ikm = concatBytes(ssPq, ssClassical);
  try {
    const hkdfKey = await crypto.subtle.importKey('raw', ikm, 'HKDF', false, ['deriveKey']);
    return await crypto.subtle.deriveKey(
      { name: 'HKDF', hash: 'SHA-512', salt, info: utf8(`${version}:kem:${aadLabel}`) },
      hkdfKey,
      { name: 'AES-GCM', length: 256 },
      false,
      [usage],
    );
  } finally {
    zeroize(ikm, salt);
  }
}

const deriveEcdhBits = (publicKey: CryptoKey, privateKey: CryptoKey, bits: 256 | 384): Promise<ArrayBuffer> =>
  crypto.subtle.deriveBits(
    { name: 'ECDH', public: publicKey } as unknown as Parameters<SubtleCrypto['deriveBits']>[0],
    privateKey,
    bits,
  );

const aesGcmParams = (version: PqShareCryptoVersion, iv: Uint8Array<ArrayBuffer>, aadLabel: string) => ({
  name: 'AES-GCM',
  iv,
  additionalData: utf8(`${version}:share:${aadLabel}`),
  tagLength: 128,
});

export async function generateHybridKemKeypairForProfile(profile: KemProfile): Promise<PqHybridKemKeypair> {
  let ecPkcs8: Uint8Array<ArrayBuffer> | null = null;
  let mlKemSec: Uint8Array | null = null;
  try {
    const { spki: ecSpki, pkcs8 } = await generateExportedEcKeypair('ECDH', profile.curve, ['deriveBits']);
    ecPkcs8 = pkcs8;
    const mlKem = profile.mlKem.keygen();
    mlKemSec = mlKem.secretKey;
    const ecSpkiB64u = bytesToBase64Url(ecSpki);
    const ecPkcs8B64u = bytesToBase64Url(ecPkcs8);
    const mlKemPubB64u = bytesToBase64Url(mlKem.publicKey);
    const mlKemSecB64u = bytesToBase64Url(mlKemSec);
    return {
      publicKey: { algorithm: profile.algorithm, ecSpkiB64u, mlKemPubB64u },
      privateKey: { algorithm: profile.algorithm, ecPkcs8B64u, ecSpkiB64u, mlKemSecB64u, mlKemPubB64u },
    };
  } finally {
    zeroize(ecPkcs8, mlKemSec);
  }
}

export async function encryptHybridShareForProfile(
  profile: KemProfile,
  plaintext: string,
  recipientPublicKey: PqHybridKemPublicKey,
  aadLabel: string,
): Promise<{ cryptoVersion: PqShareCryptoVersion; envelope: string }> {
  const pkEcSpki = decodeEcSpki(recipientPublicKey.ecSpkiB64u, 'recipient EC');
  const pkMlKem = decodeFixedLength(
    recipientPublicKey.mlKemPubB64u,
    profile.mlKem.lengths.publicKey!,
    `recipient ${profile.label} public key`,
    `${profile.label} public key`,
  );
  const recipientEcKey = await importEcKey('spki', pkEcSpki, 'ECDH', profile.curve, []);
  const ephemeral = (await crypto.subtle.generateKey(
    { name: 'ECDH', namedCurve: profile.curve },
    true,
    ['deriveBits'],
  )) as CryptoKeyPair;

  let ssClassical: Uint8Array<ArrayBuffer> | null = null;
  let ssPq: Uint8Array | null = null;
  let plainBytes: Uint8Array<ArrayBuffer> | null = null;
  try {
    const epkSpki = new Uint8Array((await crypto.subtle.exportKey('spki', ephemeral.publicKey)) as ArrayBuffer);
    ssClassical = new Uint8Array(await deriveEcdhBits(recipientEcKey, ephemeral.privateKey, profile.ecdhBits));
    const encap = profile.mlKem.encapsulate(pkMlKem);
    ssPq = encap.sharedSecret;
    const ctMlKem = encap.cipherText;
    const aesKey = await deriveHybridShareAesKey(
      profile.version, ssPq, ssClassical, [ctMlKem, epkSpki, pkMlKem, pkEcSpki], aadLabel, 'encrypt',
    );
    const iv = randomBytes(AES_GCM_IV_BYTES);
    plainBytes = utf8(plaintext);
    const aesCt = new Uint8Array(await crypto.subtle.encrypt(aesGcmParams(profile.version, iv, aadLabel), aesKey, plainBytes));
    return {
      cryptoVersion: profile.version,
      envelope: `${profile.version}:${bytesToBase64Url(epkSpki)}.${bytesToBase64Url(ctMlKem)}.${bytesToBase64Url(iv)}.${bytesToBase64Url(aesCt)}`,
    };
  } finally {
    zeroize(ssClassical, ssPq, plainBytes);
  }
}

export async function decryptHybridShareForProfile(
  profile: KemProfile,
  envelope: string,
  recipientPrivateKey: PqHybridKemPrivateKey,
  aadLabel: string,
): Promise<string> {
  const prefix = `${profile.version}:`;
  if (typeof envelope !== 'string' || !envelope.startsWith(prefix)) {
    throw new Error('Unsupported PQ hybrid share envelope prefix');
  }
  const segments = envelope.slice(prefix.length).split('.');
  if (segments.length !== 4) {
    throw new Error('Malformed PQ hybrid share envelope (expected 4 segments)');
  }
  const epkSpki = decodeEcSpki(segments[0], 'ephemeral EC');
  const ctMlKem = decodeFixedLength(segments[1], profile.mlKem.lengths.cipherText!, `${profile.label} ciphertext`);
  const iv = decodeFixedLength(segments[2], AES_GCM_IV_BYTES, 'AES-GCM IV');
  const aesCt = decodeStrictBase64Url(segments[3], 'AES-GCM ciphertext');
  if (aesCt.length < AES_GCM_TAG_BYTES) {
    throw new Error('AES-GCM ciphertext is shorter than authentication tag');
  }
  const pkEcSpki = decodeEcSpki(recipientPrivateKey.ecSpkiB64u, 'recipient EC');

  let ecPkcs8: Uint8Array<ArrayBuffer> | null = null;
  let skMlKem: Uint8Array<ArrayBuffer> | null = null;
  let ssClassical: Uint8Array<ArrayBuffer> | null = null;
  let ssPq: Uint8Array | null = null;
  let plainBuf: ArrayBuffer | null = null;
  try {
    ecPkcs8 = decodeStrictBase64Url(recipientPrivateKey.ecPkcs8B64u, 'recipient EC PKCS8');
    skMlKem = decodeFixedLength(
      recipientPrivateKey.mlKemSecB64u,
      profile.mlKem.lengths.secretKey!,
      `recipient ${profile.label} secret key`,
      `${profile.label} secret key`,
    );
    const pkMlKem = profile.mlKem.getPublicKey(skMlKem);
    if (recipientPrivateKey.mlKemPubB64u !== undefined) {
      const providedPkMlKem = decodeStrictBase64Url(
        recipientPrivateKey.mlKemPubB64u,
        `recipient ${profile.label} public key`,
      );
      if (!timingSafeEqualBytes(pkMlKem, providedPkMlKem)) {
        throw new Error(`${profile.label} public key does not match secret key`);
      }
    }
    await importEcKey('spki', pkEcSpki, 'ECDH', profile.curve, []);
    const epkKey = await importEcKey('spki', epkSpki, 'ECDH', profile.curve, []);
    const ecPrivateKey = await importEcKey('pkcs8', ecPkcs8, 'ECDH', profile.curve, ['deriveBits']);
    ssClassical = new Uint8Array(await deriveEcdhBits(epkKey, ecPrivateKey, profile.ecdhBits));
    ssPq = profile.mlKem.decapsulate(ctMlKem, skMlKem);
    const aesKey = await deriveHybridShareAesKey(
      profile.version, ssPq, ssClassical, [ctMlKem, epkSpki, pkMlKem, pkEcSpki], aadLabel, 'decrypt',
    );
    plainBuf = await crypto.subtle.decrypt(aesGcmParams(profile.version, iv, aadLabel), aesKey, aesCt);
    return new TextDecoder().decode(plainBuf);
  } finally {
    zeroize(ecPkcs8, skMlKem, ssClassical, ssPq, plainBuf);
  }
}
