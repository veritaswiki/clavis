import { describe, expect, it } from 'vitest';
import { base64UrlToBytes, bytesToBase64Url } from '../src/encoding';
import {
  CNSA2_KEM_ALGORITHM,
  CNSA2_KEM_VERSION,
  CNSA2_SIG_ALGORITHM,
  CNSA2_SIG_VERSION,
  CNSA2_SUITE_SPEC,
  PQ_HYBRID_KEM_ALGORITHM,
  PQ_HYBRID_SIG_ALGORITHM,
  decryptCnsa2Share,
  decryptPqHybridShare,
  encryptCnsa2Share,
  encryptPqHybridShare,
  generateCnsa2KemKeypair,
  generateCnsa2SigningKeypair,
  generateHybridAuditSigningKeypair,
  generatePqHybridShareKeypair,
  signCnsa2Payload,
  signHybridAuditPayload,
  verifyCnsa2Payload,
  verifyHybridAuditPayload,
} from '../src/pq';

function flipBit(b64u: string, idx = 0): string {
  const bytes = base64UrlToBytes(b64u);
  const pos = idx % bytes.length;
  bytes[pos] = (bytes[pos]! ^ 0x01) & 0xff;
  return bytesToBase64Url(bytes);
}

describe('NSA CNSA Suite 2.0 hybrid PQC (ML-KEM-1024+P-384 & ML-DSA-87+P-384)', () => {
  it('exports frozen CNSA 2.0 posture metadata', () => {
    expect(CNSA2_SUITE_SPEC.suite).toBe('NSA-CNSA-2.0');
    expect(CNSA2_SUITE_SPEC.kemVersion).toBe(CNSA2_KEM_VERSION);
    expect(CNSA2_SUITE_SPEC.sigVersion).toBe(CNSA2_SIG_VERSION);
    expect(CNSA2_SUITE_SPEC.kemAlgorithm).toBe(CNSA2_KEM_ALGORITHM);
    expect(CNSA2_SUITE_SPEC.sigAlgorithm).toBe(CNSA2_SIG_ALGORITHM);
    expect(CNSA2_SUITE_SPEC.symmetricCipher).toBe('AES-256-GCM');
    expect(CNSA2_SUITE_SPEC.classicalHybridCurve).toBe('P-384');
    expect(CNSA2_SUITE_SPEC.legacyCompat.kemAlgorithm).toBe(PQ_HYBRID_KEM_ALGORITHM);
    expect(CNSA2_SUITE_SPEC.legacyCompat.sigAlgorithm).toBe(PQ_HYBRID_SIG_ALGORITHM);
  });

  it('round-trips CNSA 2.0 ML-KEM-1024 + ECDH P-384 shares and fails closed on tampering', async () => {
    const kp = await generateCnsa2KemKeypair();
    expect(kp.publicKey.algorithm).toBe(CNSA2_KEM_ALGORITHM);
    expect(base64UrlToBytes(kp.publicKey.mlKemPubB64u).length).toBe(1568);
    expect(base64UrlToBytes(kp.privateKey.mlKemSecB64u).length).toBe(3168);

    const plaintext = 'cnsa2-top-secret-key-material-🔐';
    const aad = 'share:cnsa2:42';
    const sealed = await encryptCnsa2Share(plaintext, kp.publicKey, aad);
    expect(sealed.cryptoVersion).toBe(CNSA2_KEM_VERSION);
    expect(sealed.envelope.startsWith(`${CNSA2_KEM_VERSION}:`)).toBe(true);

    const parts = sealed.envelope.slice(`${CNSA2_KEM_VERSION}:`.length).split('.');
    expect(parts).toHaveLength(4);
    expect(base64UrlToBytes(parts[1]!).length).toBe(1568);

    // Decryptable via both strict CNSA 2.0 and unified decryptPqHybridShare
    expect(await decryptCnsa2Share(sealed.envelope, kp.privateKey, aad)).toBe(plaintext);
    expect(await decryptPqHybridShare(sealed.envelope, kp.privateKey, aad)).toBe(plaintext);

    // Tampered ML-KEM-1024 ciphertext fails closed
    const badCt = `${CNSA2_KEM_VERSION}:${parts[0]}.${flipBit(parts[1]!, 10)}.${parts[2]}.${parts[3]}`;
    await expect(decryptCnsa2Share(badCt, kp.privateKey, aad)).rejects.toThrow();

    // Wrong AAD fails closed
    await expect(decryptCnsa2Share(sealed.envelope, kp.privateKey, 'wrong-aad')).rejects.toThrow();

    // Cross-suite key mismatch fails closed
    const v1Kp = await generatePqHybridShareKeypair();
    await expect(decryptPqHybridShare(sealed.envelope, v1Kp.privateKey, aad)).rejects.toThrow();
    await expect(encryptCnsa2Share(plaintext, v1Kp.publicKey, aad)).rejects.toThrow();
  });

  it('signs and verifies CNSA 2.0 ML-DSA-87 + ECDSA P-384 signatures and keeps v1 compatibility', async () => {
    const cnsaKp = await generateCnsa2SigningKeypair();
    expect(cnsaKp.algorithm).toBe(CNSA2_SIG_ALGORITHM);
    expect(cnsaKp.keyId.startsWith('cnsa2sig_')).toBe(true);
    expect(base64UrlToBytes(cnsaKp.publicKey.mlDsaPubB64u).length).toBe(2592);

    const payload = 'checkpoint:seq=99:cnsa2';
    const sig = await signCnsa2Payload(payload, cnsaKp.privateKey);
    expect(sig.algorithm).toBe(CNSA2_SIG_ALGORITHM);
    expect(base64UrlToBytes(sig.ecdsaSigB64u).length).toBe(96);
    expect(base64UrlToBytes(sig.mlDsaSigB64u).length).toBe(4627);

    expect(await verifyCnsa2Payload(payload, sig, cnsaKp.publicKey)).toBe(true);
    expect(await verifyHybridAuditPayload(payload, sig, cnsaKp.publicKey)).toBe(true);

    // Flipping either classical P-384 or ML-DSA-87 signature invalidates verification
    expect(
      await verifyCnsa2Payload(payload, { ...sig, ecdsaSigB64u: flipBit(sig.ecdsaSigB64u, 5) }, cnsaKp.publicKey),
    ).toBe(false);
    expect(
      await verifyCnsa2Payload(payload, { ...sig, mlDsaSigB64u: flipBit(sig.mlDsaSigB64u, 11) }, cnsaKp.publicKey),
    ).toBe(false);
    expect(await verifyCnsa2Payload('tampered', sig, cnsaKp.publicKey)).toBe(false);

    // Backward-compatible v1 signatures verify with verifyHybridAuditPayload but NOT verifyCnsa2Payload
    const v1Kp = await generateHybridAuditSigningKeypair();
    const v1Sig = await signHybridAuditPayload(payload, v1Kp.privateKey);
    expect(await verifyHybridAuditPayload(payload, v1Sig, v1Kp.publicKey)).toBe(true);
    expect(await verifyCnsa2Payload(payload, v1Sig, v1Kp.publicKey)).toBe(false);
  });
});
