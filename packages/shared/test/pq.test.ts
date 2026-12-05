import { describe, expect, it } from 'vitest';
import {
  AUDIT_CHAIN_GENESIS_HASH,
  AUDIT_CHAIN_HASH_ALGORITHM,
  canonicalAuditCheckpointMessage,
  computeAuditEntryHash,
  verifyAuditHashChain,
  type AuditChainEntry,
} from '../src/audit-chain';
import { base64UrlToBytes, bytesToBase64Url, zeroize } from '../src/encoding';
import {
  PQ_HYBRID_KEM_ALGORITHM,
  PQ_HYBRID_SHARE_VERSION,
  PQ_HYBRID_SIG_ALGORITHM,
  decryptPqHybridShare,
  encryptPqHybridShare,
  generateHybridAuditSigningKeypair,
  generatePqHybridShareKeypair,
  signHybridAuditPayload,
  verifyHybridAuditPayload,
} from '../src/pq';
import {
  API_PATHS,
  API_PREFIX,
  HOST_SESSION_COOKIE,
  SESSION_IDLE_TTL_SECONDS,
  type AuditCheckpointPayloadDTO,
} from '../src/types';

function flipOneBitB64u(b64u: string, byteIndex = 0): string {
  const bytes = base64UrlToBytes(b64u);
  const idx = byteIndex % bytes.length;
  bytes[idx] = (bytes[idx]! ^ 0x01) & 0xff;
  return bytesToBase64Url(bytes);
}

async function buildChain(count: number): Promise<AuditChainEntry[]> {
  const entries: AuditChainEntry[] = [];
  let prevHash = AUDIT_CHAIN_GENESIS_HASH;
  for (let i = 1; i <= count; i += 1) {
    const base = {
      seq: i,
      prevHash,
      id: `audit-${i}`,
      event: i % 2 === 0 ? 'auth.session_created' : 'vault.item_updated',
      actor: i % 2 === 0 ? 'owner' : 'extension',
      detailJson: JSON.stringify({ step: i, ok: true }),
      ip: i === 3 ? null : `198.51.100.${i}`,
      createdAt: `2026-12-04T00:00:0${i}Z`,
    };
    const entryHash = await computeAuditEntryHash(base);
    entries.push({ ...base, entryHash });
    prevHash = entryHash;
  }
  return entries;
}

describe('memory zeroization primitive (zeroize)', () => {
  it('overwrites Uint8Array and ArrayBuffer contents with zeros and ignores nullish values', () => {
    const u8 = new Uint8Array([0xde, 0xad, 0xbe, 0xef, 0x42]);
    const ab = new ArrayBuffer(16);
    new Uint8Array(ab).fill(0xa5);

    zeroize(u8, ab, null, undefined);

    expect(Array.from(u8)).toEqual([0, 0, 0, 0, 0]);
    expect(Array.from(new Uint8Array(ab))).toEqual(new Array(16).fill(0));
  });
});

describe('NIST FIPS 203 hybrid KEM share envelopes (ECDH-P256 + ML-KEM-768)', () => {
  it('round-trips secrets and binds all segments, keys, and AAD', async () => {
    const recipient = await generatePqHybridShareKeypair();
    expect(recipient.publicKey.algorithm).toBe(PQ_HYBRID_KEM_ALGORITHM);
    expect(base64UrlToBytes(recipient.publicKey.mlKemPubB64u).length).toBe(1184);
    expect(base64UrlToBytes(recipient.privateKey.mlKemSecB64u).length).toBe(2400);

    const plaintext = 'sk-prod-post-quantum-secret-value-量子安全';
    const aadLabel = 'share-id-42:production-key';
    const sealed = await encryptPqHybridShare(plaintext, recipient.publicKey, aadLabel);

    expect(sealed.cryptoVersion).toBe(PQ_HYBRID_SHARE_VERSION);
    expect(sealed.envelope.startsWith(`${PQ_HYBRID_SHARE_VERSION}:`)).toBe(true);
    const segments = sealed.envelope.slice(`${PQ_HYBRID_SHARE_VERSION}:`.length).split('.');
    expect(segments).toHaveLength(4);
    expect(base64UrlToBytes(segments[1]!).length).toBe(1088);
    expect(base64UrlToBytes(segments[2]!).length).toBe(12);

    const recovered = await decryptPqHybridShare(sealed.envelope, recipient.privateKey, aadLabel);
    expect(recovered).toBe(plaintext);
  });

  it('fails closed on AAD, ML-KEM ciphertext, ephemeral EC key, IV, AES ciphertext, or key tampering', async () => {
    const alice = await generatePqHybridShareKeypair();
    const bob = await generatePqHybridShareKeypair();
    const aadLabel = 'share-tamper-test';
    const { envelope } = await encryptPqHybridShare('top-secret-token', alice.publicKey, aadLabel);
    const prefix = `${PQ_HYBRID_SHARE_VERSION}:`;
    const [epk, ctMlKem, iv, aesCt] = envelope.slice(prefix.length).split('.') as [
      string,
      string,
      string,
      string,
    ];

    // Wrong AAD
    await expect(decryptPqHybridShare(envelope, alice.privateKey, 'wrong-aad')).rejects.toThrow();

    // Tampered ML-KEM-768 ciphertext
    const badMlKemEnv = `${prefix}${epk}.${flipOneBitB64u(ctMlKem, 17)}.${iv}.${aesCt}`;
    await expect(decryptPqHybridShare(badMlKemEnv, alice.privateKey, aadLabel)).rejects.toThrow();

    // Tampered ephemeral EC SPKI (corrupted point AND valid substituted P-256 SPKI)
    const badEpkEnv = `${prefix}${flipOneBitB64u(epk, 40)}.${ctMlKem}.${iv}.${aesCt}`;
    await expect(decryptPqHybridShare(badEpkEnv, alice.privateKey, aadLabel)).rejects.toThrow();
    const swappedEpkEnv = `${prefix}${bob.publicKey.ecSpkiB64u}.${ctMlKem}.${iv}.${aesCt}`;
    await expect(decryptPqHybridShare(swappedEpkEnv, alice.privateKey, aadLabel)).rejects.toThrow();

    // Tampered IV and AES-GCM ciphertext/tag
    const badIvEnv = `${prefix}${epk}.${ctMlKem}.${flipOneBitB64u(iv, 3)}.${aesCt}`;
    await expect(decryptPqHybridShare(badIvEnv, alice.privateKey, aadLabel)).rejects.toThrow();
    const badAesEnv = `${prefix}${epk}.${ctMlKem}.${iv}.${flipOneBitB64u(aesCt, 0)}`;
    await expect(decryptPqHybridShare(badAesEnv, alice.privateKey, aadLabel)).rejects.toThrow();

    // Wrong recipient keypair
    await expect(decryptPqHybridShare(envelope, bob.privateKey, aadLabel)).rejects.toThrow();

    // Hybrid requirement: right EC key + wrong ML-KEM key must fail, and vice versa
    await expect(
      decryptPqHybridShare(
        envelope,
        { ...alice.privateKey, mlKemSecB64u: bob.privateKey.mlKemSecB64u, mlKemPubB64u: undefined },
        aadLabel,
      ),
    ).rejects.toThrow();
    await expect(
      decryptPqHybridShare(
        envelope,
        {
          ...alice.privateKey,
          ecPkcs8B64u: bob.privateKey.ecPkcs8B64u,
          ecSpkiB64u: bob.privateKey.ecSpkiB64u,
        },
        aadLabel,
      ),
    ).rejects.toThrow();

    // Malformed envelopes
    await expect(decryptPqHybridShare('clv1:share-aes256gcm:a.b', alice.privateKey, aadLabel)).rejects.toThrow();
    await expect(decryptPqHybridShare(`${prefix}a.b.c`, alice.privateKey, aadLabel)).rejects.toThrow();
  });
});

describe('NIST FIPS 204 hybrid audit signatures (ECDSA-P256 + ML-DSA-65)', () => {
  const checkpoint: AuditCheckpointPayloadDTO = {
    issuedAt: '2026-12-04T01:40:00.000Z',
    accountHeadSeq: 12,
    accountHeadHash: 'a'.repeat(128),
    accountChainedEntries: 12,
    gatewayHeadSeq: 7,
    gatewayHeadHash: 'b'.repeat(128),
    gatewayChainedEntries: 7,
  };

  it('signs and verifies checkpoints identically across DTO objects and canonical strings', async () => {
    const kp = await generateHybridAuditSigningKeypair();
    expect(kp.algorithm).toBe(PQ_HYBRID_SIG_ALGORITHM);
    expect(kp.keyId).toMatch(/^pqsig_[A-Za-z0-9_-]+$/);
    expect(base64UrlToBytes(kp.publicKey.mlDsaPubB64u).length).toBe(1952);
    expect(base64UrlToBytes(kp.privateKey.mlDsaSecB64u).length).toBe(4032);

    const sig = await signHybridAuditPayload(checkpoint, kp.privateKey);
    expect(sig.algorithm).toBe(PQ_HYBRID_SIG_ALGORITHM);
    expect(sig.keyId).toBe(kp.keyId);
    expect(base64UrlToBytes(sig.ecdsaSigB64u).length).toBe(64);
    expect(base64UrlToBytes(sig.mlDsaSigB64u).length).toBe(3309);

    expect(await verifyHybridAuditPayload(checkpoint, sig, kp.publicKey)).toBe(true);
    expect(
      await verifyHybridAuditPayload(canonicalAuditCheckpointMessage(checkpoint), sig, kp.publicKey),
    ).toBe(true);
  });

  it('fails closed if EITHER ECDSA or ML-DSA signature, payload, or key is tampered with', async () => {
    const kp = await generateHybridAuditSigningKeypair();
    const other = await generateHybridAuditSigningKeypair();
    const sig = await signHybridAuditPayload(checkpoint, kp.privateKey);

    // Tampered ECDSA alone -> false
    expect(
      await verifyHybridAuditPayload(
        checkpoint,
        { ...sig, ecdsaSigB64u: flipOneBitB64u(sig.ecdsaSigB64u, 5) },
        kp.publicKey,
      ),
    ).toBe(false);

    // Tampered ML-DSA-65 alone -> false
    expect(
      await verifyHybridAuditPayload(
        checkpoint,
        { ...sig, mlDsaSigB64u: flipOneBitB64u(sig.mlDsaSigB64u, 100) },
        kp.publicKey,
      ),
    ).toBe(false);

    // Tampered payload -> false
    expect(
      await verifyHybridAuditPayload(
        { ...checkpoint, accountHeadSeq: checkpoint.accountHeadSeq + 1 },
        sig,
        kp.publicKey,
      ),
    ).toBe(false);

    // Wrong public key or mismatched keyId -> false
    expect(await verifyHybridAuditPayload(checkpoint, sig, other.publicKey)).toBe(false);
    expect(
      await verifyHybridAuditPayload(
        checkpoint,
        { ...sig, keyId: other.keyId },
        kp.publicKey,
      ),
    ).toBe(false);

    // Malformed signature encodings fail closed without throwing
    expect(
      await verifyHybridAuditPayload(
        checkpoint,
        { ...sig, mlDsaSigB64u: 'not!valid!b64u' },
        kp.publicKey,
      ),
    ).toBe(false);
  });
});

describe('SHA-512 tamper-evident audit hash chain & security contracts', () => {
  it('verifies empty chains, full genesis chains, and contiguous paginated slices', async () => {
    expect(AUDIT_CHAIN_HASH_ALGORITHM).toBe('SHA-512');
    expect(AUDIT_CHAIN_GENESIS_HASH).toBe('0'.repeat(128));

    const empty = await verifyAuditHashChain([]);
    expect(empty).toEqual({
      ok: false,
      checkedCount: 0,
      headSeq: 0,
      headHash: AUDIT_CHAIN_GENESIS_HASH,
      genesisVerified: false,
      brokenAtSeq: null,
      reason: 'empty_chain',
    });

    const emptyAllowed = await verifyAuditHashChain([], { allowEmpty: true });
    expect(emptyAllowed).toEqual({
      ok: true,
      checkedCount: 0,
      headSeq: 0,
      headHash: AUDIT_CHAIN_GENESIS_HASH,
      genesisVerified: true,
      brokenAtSeq: null,
      reason: null,
    });

    const chain = await buildChain(5);
    const fullRes = await verifyAuditHashChain(chain);
    expect(fullRes).toEqual({
      ok: true,
      checkedCount: 5,
      headSeq: 5,
      headHash: chain[4]!.entryHash,
      genesisVerified: true,
      brokenAtSeq: null,
      reason: null,
    });

    // Paginated tail slice (seq 3..5) fails requireGenesis:true, passes requireGenesis:false
    const tail = chain.slice(2);
    const tailRequireGenesis = await verifyAuditHashChain(tail, { requireGenesis: true });
    expect(tailRequireGenesis.ok).toBe(false);
    expect(tailRequireGenesis.brokenAtSeq).toBe(3);

    const tailSlice = await verifyAuditHashChain(tail, {
      requireGenesis: false,
      expectedStartPrevHash: chain[1]!.entryHash,
    });
    expect(tailSlice).toEqual({
      ok: true,
      checkedCount: 3,
      headSeq: 5,
      headHash: chain[4]!.entryHash,
      genesisVerified: false,
      brokenAtSeq: null,
      reason: null,
    });
  });

  it('prevents field delimiter ambiguity and detects deleted, edited, or swapped entries', async () => {
    // Length-prefixed framing distinguishes boundary shifts and null vs empty string
    const h1 = await computeAuditEntryHash({
      seq: 1,
      prevHash: AUDIT_CHAIN_GENESIS_HASH,
      id: 'id',
      event: 'a|b',
      actor: 'c',
      detailJson: '{}',
      ip: null,
      createdAt: '2026-12-04T00:00:00Z',
    });
    const h2 = await computeAuditEntryHash({
      seq: 1,
      prevHash: AUDIT_CHAIN_GENESIS_HASH,
      id: 'id',
      event: 'a',
      actor: 'b|c',
      detailJson: '{}',
      ip: null,
      createdAt: '2026-12-04T00:00:00Z',
    });
    const h3 = await computeAuditEntryHash({
      seq: 1,
      prevHash: AUDIT_CHAIN_GENESIS_HASH,
      id: 'id',
      event: 'a|b',
      actor: 'c',
      detailJson: '{}',
      ip: '',
      createdAt: '2026-12-04T00:00:00Z',
    });
    expect(h1).not.toBe(h2);
    expect(h1).not.toBe(h3);

    const chain = await buildChain(5);

    // Deleted row (seq 3 removed)
    const deleted = [chain[0]!, chain[1]!, chain[3]!, chain[4]!];
    expect(await verifyAuditHashChain(deleted)).toMatchObject({ ok: false, brokenAtSeq: 4 });

    // Edited detailJson
    const editedDetail = chain.map((e, i) =>
      i === 2 ? { ...e, detailJson: JSON.stringify({ step: 999, ok: false }) } : e,
    );
    expect(await verifyAuditHashChain(editedDetail)).toMatchObject({ ok: false, brokenAtSeq: 3 });

    // Edited actor
    const editedActor = chain.map((e, i) => (i === 1 ? { ...e, actor: 'attacker' } : e));
    expect(await verifyAuditHashChain(editedActor)).toMatchObject({ ok: false, brokenAtSeq: 2 });

    // Swapped order
    const swapped = [chain[0]!, chain[2]!, chain[1]!, chain[3]!, chain[4]!];
    expect(await verifyAuditHashChain(swapped)).toMatchObject({ ok: false, brokenAtSeq: 3 });
  });

  it('produces property-order-independent canonical checkpoint messages and exports bank-grade session/API constants', () => {
    const a: AuditCheckpointPayloadDTO = {
      issuedAt: '2026-12-04T01:00:00Z',
      accountHeadSeq: 1,
      accountHeadHash: '1'.repeat(128),
      accountChainedEntries: 1,
      gatewayHeadSeq: 2,
      gatewayHeadHash: '2'.repeat(128),
      gatewayChainedEntries: 2,
    };
    const b: AuditCheckpointPayloadDTO = {
      gatewayChainedEntries: 2,
      gatewayHeadHash: '2'.repeat(128),
      gatewayHeadSeq: 2,
      accountChainedEntries: 1,
      accountHeadHash: '1'.repeat(128),
      accountHeadSeq: 1,
      issuedAt: '2026-12-04T01:00:00Z',
    };
    expect(canonicalAuditCheckpointMessage(a)).toBe(canonicalAuditCheckpointMessage(b));

    expect(HOST_SESSION_COOKIE).toBe('__Host-clavis_session');
    expect(SESSION_IDLE_TTL_SECONDS).toBe(7200);
    expect(API_PATHS.securityPosture).toBe(`${API_PREFIX}/security/posture`);
    expect(API_PATHS.auditVerify).toBe(`${API_PREFIX}/audit/verify`);
    expect(API_PATHS.authSessions).toBe(`${API_PREFIX}/auth/sessions`);
    expect(API_PATHS.authRevokeOtherSessions).toBe(`${API_PREFIX}/auth/sessions/revoke-others`);
  });
});
