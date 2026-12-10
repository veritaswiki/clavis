import { describe, expect, it } from 'vitest';
import { bytesToBase64Url, base64UrlToBytes } from '../src/encoding';
import type { AuditCheckpointPayloadDTO } from '../src/security-types';
import {
  CNSA2_KEM_ALGORITHM,
  CNSA2_KEM_VERSION,
  CNSA2_SIG_ALGORITHM,
  PQ_HYBRID_KEM_ALGORITHM,
  PQ_HYBRID_SHARE_VERSION,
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
    type PqHybridKemPublicKey,
} from '../src/pq';

function flipFirstByteB64u(b64u: string): string {
  const bytes = base64UrlToBytes(b64u);
  bytes[0] = (bytes[0]! ^ 0xff) & 0xff;
  return bytesToBase64Url(bytes);
}

describe('pq adversarial boundary invariants', () => {
  it('rejects unsupported algorithms on keygen, encrypt, decrypt, sign, and verify', async () => {
    await expect(generatePqHybridShareKeypair('invalid-kem' as never)).rejects.toThrow(
      'Unsupported PQ hybrid KEM algorithm',
    );
    await expect(generateHybridAuditSigningKeypair('invalid-sig' as never)).rejects.toThrow(
      'Unsupported hybrid audit signing algorithm',
    );
    await expect(encryptPqHybridShare('msg', { algorithm: 'bad' } as never, 'aad')).rejects.toThrow(
      'Unsupported PQ hybrid KEM algorithm',
    );
    await expect(decryptPqHybridShare('v:a.b.c.d', { algorithm: 'bad' } as never, 'aad')).rejects.toThrow(
      'Unsupported PQ hybrid KEM algorithm',
    );
    await expect(
      signHybridAuditPayload('msg', { keyId: '', algorithm: PQ_HYBRID_SIG_ALGORITHM } as never),
    ).rejects.toThrow('Unsupported hybrid audit signing private key');
  });

  it('enforces strict CNSA 2.0 rejection of v1 keys across KEM and signing', async () => {
    const v1Kem = await generatePqHybridShareKeypair(PQ_HYBRID_KEM_ALGORITHM);
    const cnsaKem = await generateCnsa2KemKeypair();
    const sealedV1 = await encryptPqHybridShare('secret-v1', v1Kem.publicKey, 'share-1');
    expect(sealedV1.cryptoVersion).toBe(PQ_HYBRID_SHARE_VERSION);

    await expect(encryptCnsa2Share('secret', v1Kem.publicKey, 'share-1')).rejects.toThrow(
      `CNSA 2.0 encryption requires ${CNSA2_KEM_ALGORITHM} public key`,
    );
    await expect(decryptCnsa2Share(sealedV1.envelope, v1Kem.privateKey, 'share-1')).rejects.toThrow(
      `CNSA 2.0 decryption requires ${CNSA2_KEM_ALGORITHM} private key`,
    );
    await expect(decryptPqHybridShare(sealedV1.envelope, cnsaKem.privateKey, 'share-1')).rejects.toThrow(
      'Unsupported PQ hybrid share envelope prefix',
    );

    const v1Sig = await generateHybridAuditSigningKeypair(PQ_HYBRID_SIG_ALGORITHM);
    const sigV1 = await signHybridAuditPayload('checkpoint', v1Sig.privateKey);
    await expect(signCnsa2Payload('checkpoint', v1Sig.privateKey)).rejects.toThrow(
      `CNSA 2.0 signing requires ${CNSA2_SIG_ALGORITHM} private key`,
    );
    expect(await verifyCnsa2Payload('checkpoint', sigV1, v1Sig.publicKey)).toBe(false);
  });

  it('rejects malformed envelopes, invalid base64url, truncated tags, tampered segments, and mismatched AAD or public keys', async () => {
    const kp = await generateCnsa2KemKeypair();
    const sealed = await encryptCnsa2Share('cnsa2-payload', kp.publicKey, 'aad-alpha');
    expect(sealed.cryptoVersion).toBe(CNSA2_KEM_VERSION);
    expect(await decryptCnsa2Share(sealed.envelope, kp.privateKey, 'aad-alpha')).toBe('cnsa2-payload');

    await expect(decryptCnsa2Share(sealed.envelope, kp.privateKey, 'aad-beta')).rejects.toThrow();
    await expect(
      decryptCnsa2Share(`${CNSA2_KEM_VERSION}:only.three.parts`, kp.privateKey, 'aad-alpha'),
    ).rejects.toThrow('Malformed PQ hybrid share envelope (expected 4 segments)');

    const prefix = `${CNSA2_KEM_VERSION}:`;
    const parts = sealed.envelope.slice(prefix.length).split('.');
    for (let i = 0; i < 4; i += 1) {
      const tampered = [...parts];
      tampered[i] = flipFirstByteB64u(tampered[i]!);
      await expect(decryptCnsa2Share(`${prefix}${tampered.join('.')}`, kp.privateKey, 'aad-alpha')).rejects.toThrow();
    }

    const shortTag = [...parts];
    shortTag[3] = bytesToBase64Url(new Uint8Array(15));
    await expect(decryptCnsa2Share(`${prefix}${shortTag.join('.')}`, kp.privateKey, 'aad-alpha')).rejects.toThrow(
      'AES-GCM ciphertext is shorter than authentication tag',
    );

    const badB64uLen1 = [...parts];
    badB64uLen1[2] = 'a';
    await expect(decryptCnsa2Share(`${prefix}${badB64uLen1.join('.')}`, kp.privateKey, 'aad-alpha')).rejects.toThrow(
      'Invalid base64url encoding',
    );

    const otherKp = await generateCnsa2KemKeypair();
    await expect(
      decryptCnsa2Share(
        sealed.envelope,
        { ...kp.privateKey, mlKemPubB64u: otherKp.publicKey.mlKemPubB64u },
        'aad-alpha',
      ),
    ).rejects.toThrow('ML-KEM-1024 public key does not match secret key');

    const badSpkiPub: PqHybridKemPublicKey = { ...kp.publicKey, ecSpkiB64u: bytesToBase64Url(new Uint8Array(10)) };
    await expect(encryptCnsa2Share('msg', badSpkiPub, 'aad-alpha')).rejects.toThrow('Invalid recipient EC SPKI length');
  });

  it('verifies Uint8Array, string, and checkpoint payloads and fails closed on any signature or keyId tampering', async () => {
    const kp = await generateCnsa2SigningKeypair();
    const rawBytes = new Uint8Array([1, 2, 3, 4, 5]);
    const sigBytes = await signCnsa2Payload(rawBytes, kp.privateKey);
    expect(await verifyCnsa2Payload(rawBytes, sigBytes, kp.publicKey)).toBe(true);
    expect(await verifyCnsa2Payload(new Uint8Array([1, 2, 3, 4, 6]), sigBytes, kp.publicKey)).toBe(false);

    const checkpoint: AuditCheckpointPayloadDTO = {
      issuedAt: '2026-01-01T00:00:00.000Z',
      accountHeadSeq: 42,
      accountHeadHash: 'a'.repeat(128),
      accountChainedEntries: 42,
      gatewayHeadSeq: 10,
      gatewayHeadHash: 'b'.repeat(128),
      gatewayChainedEntries: 10,
    };
    const sigCk = await signCnsa2Payload(checkpoint, kp.privateKey);
    expect(await verifyCnsa2Payload(checkpoint, sigCk, kp.publicKey)).toBe(true);
    expect(await verifyCnsa2Payload({ ...checkpoint, accountHeadSeq: 43 }, sigCk, kp.publicKey)).toBe(false);
    expect(await verifyCnsa2Payload(checkpoint, { ...sigCk, keyId: 'other' }, kp.publicKey)).toBe(false);
    expect(
      await verifyCnsa2Payload(
        checkpoint,
        { ...sigCk, ecdsaSigB64u: flipFirstByteB64u(sigCk.ecdsaSigB64u) },
        kp.publicKey,
      ),
    ).toBe(false);
    expect(
      await verifyCnsa2Payload(
        checkpoint,
        { ...sigCk, mlDsaSigB64u: flipFirstByteB64u(sigCk.mlDsaSigB64u) },
        kp.publicKey,
      ),
    ).toBe(false);
  });
});
