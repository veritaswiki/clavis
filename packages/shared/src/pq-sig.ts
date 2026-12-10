import { canonicalAuditCheckpointMessage } from './audit-chain';
import { bytesToBase64Url, concatBytes, utf8, zeroize } from './encoding';
import {
  decodeEcSpki,
  decodeFixedLength,
  decodeStrictBase64Url,
  generateExportedEcKeypair,
  importEcKey,
  type SigProfile,
} from './pq-core';
import type {
  HybridAuditPrivateKey,
  HybridAuditPublicKey,
  HybridAuditSignablePayload,
  HybridAuditSignature,
  HybridAuditSigningKeypair,
} from './pq-types';

function canonicalAuditPayloadBytes(payload: HybridAuditSignablePayload): Uint8Array<ArrayBuffer> {
  if (typeof payload === 'string') return utf8(payload);
  if (payload instanceof Uint8Array) {
    const copy = new Uint8Array(new ArrayBuffer(payload.length));
    copy.set(payload);
    return copy;
  }
  return utf8(canonicalAuditCheckpointMessage(payload));
}

async function computeAuditCheckpointDigest(
  payload: HybridAuditSignablePayload,
  domainPrefix: string,
): Promise<Uint8Array<ArrayBuffer>> {
  const input = concatBytes(utf8(domainPrefix), canonicalAuditPayloadBytes(payload));
  return new Uint8Array(await crypto.subtle.digest('SHA-512', input));
}

export async function generateHybridSigKeypairForProfile(profile: SigProfile): Promise<HybridAuditSigningKeypair> {
  let ecdsaPkcs8: Uint8Array<ArrayBuffer> | null = null;
  let mlDsaSec: Uint8Array | null = null;
  try {
    const { spki: ecdsaSpki, pkcs8 } = await generateExportedEcKeypair('ECDSA', profile.curve, ['sign', 'verify']);
    ecdsaPkcs8 = pkcs8;
    const mlDsa = profile.mlDsa.keygen();
    mlDsaSec = mlDsa.secretKey;
    const pubHash = new Uint8Array(
      await crypto.subtle.digest(profile.ecdsaHash, concatBytes(ecdsaSpki, mlDsa.publicKey)),
    );
    const keyId = `${profile.keyIdPrefix}${bytesToBase64Url(pubHash.subarray(0, 12))}`;
    const createdAt = new Date().toISOString();
    return {
      keyId,
      algorithm: profile.algorithm,
      publicKey: {
        keyId,
        algorithm: profile.algorithm,
        ecdsaSpkiB64u: bytesToBase64Url(ecdsaSpki),
        mlDsaPubB64u: bytesToBase64Url(mlDsa.publicKey),
        createdAt,
      },
      privateKey: {
        keyId,
        algorithm: profile.algorithm,
        ecdsaPkcs8B64u: bytesToBase64Url(ecdsaPkcs8),
        mlDsaSecB64u: bytesToBase64Url(mlDsaSec),
        createdAt,
      },
    };
  } finally {
    zeroize(ecdsaPkcs8, mlDsaSec);
  }
}

export async function signHybridAuditPayloadForProfile(
  profile: SigProfile,
  payload: HybridAuditSignablePayload,
  privateKey: HybridAuditPrivateKey,
): Promise<HybridAuditSignature> {
  let ecdsaPkcs8: Uint8Array<ArrayBuffer> | null = null;
  let skMlDsa: Uint8Array<ArrayBuffer> | null = null;
  try {
    ecdsaPkcs8 = decodeStrictBase64Url(privateKey.ecdsaPkcs8B64u, `ECDSA ${profile.curve} PKCS8`);
    skMlDsa = decodeFixedLength(privateKey.mlDsaSecB64u, profile.mlDsa.lengths.secretKey!, `${profile.label} secret key`);
    const digest = await computeAuditCheckpointDigest(payload, profile.domainPrefix);
    const ecdsaKey = await importEcKey('pkcs8', ecdsaPkcs8, 'ECDSA', profile.curve, ['sign']);
    const ecdsaSig = new Uint8Array(
      await crypto.subtle.sign({ name: 'ECDSA', hash: profile.ecdsaHash }, ecdsaKey, digest),
    );
    const mlDsaSig = profile.mlDsa.sign(digest, skMlDsa);
    return {
      algorithm: profile.algorithm,
      keyId: privateKey.keyId,
      ecdsaSigB64u: bytesToBase64Url(ecdsaSig),
      mlDsaSigB64u: bytesToBase64Url(mlDsaSig),
    };
  } finally {
    zeroize(ecdsaPkcs8, skMlDsa);
  }
}

export async function verifyHybridAuditPayloadForProfile(
  profile: SigProfile,
  payload: HybridAuditSignablePayload,
  signature: HybridAuditSignature,
  publicKey: HybridAuditPublicKey,
): Promise<boolean> {
  const ecdsaSpki = decodeEcSpki(publicKey.ecdsaSpkiB64u, `ECDSA ${profile.curve}`);
  const mlDsaPub = decodeFixedLength(publicKey.mlDsaPubB64u, profile.mlDsa.lengths.publicKey!, `${profile.label} public key`);
  const ecdsaSig = decodeFixedLength(signature.ecdsaSigB64u, profile.ecdsaSigBytes, `ECDSA ${profile.curve} signature`);
  const mlDsaSig = decodeFixedLength(signature.mlDsaSigB64u, profile.mlDsa.lengths.signature!, `${profile.label} signature`);
  const digest = await computeAuditCheckpointDigest(payload, profile.domainPrefix);
  const ecdsaKey = await importEcKey('spki', ecdsaSpki, 'ECDSA', profile.curve, ['verify']);
  const ecdsaValid = await crypto.subtle.verify(
    { name: 'ECDSA', hash: profile.ecdsaHash },
    ecdsaKey,
    ecdsaSig,
    digest,
  );
  const mlDsaValid = profile.mlDsa.verify(mlDsaSig, digest, mlDsaPub);
  return ecdsaValid === true && mlDsaValid === true;
}
