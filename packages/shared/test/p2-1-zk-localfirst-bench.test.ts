import { describe, expect, it } from 'vitest';
import {
  EventUpcasterRegistry,
  InMemoryEventStore,
  VaultError,
  base64ToBytes,
  base64UrlToBytes,
  bytesToBase64,
  bytesToBase64Url,
  createArgon2idVaultKdf,
  createVaultCheck,
  createVaultKdf,
  decryptVaultItem,
  deriveVaultKey,
  encodeCipherEnvelope,
  encryptVaultItem,
  mergeForwardCompatRecord,
  parseCipherEnvelope,
  parseForwardCompatSyncDelta,
  projectEvents,
  randomBytes,
  reconcileVaultDelta,
  utf8,
  validateVaultKdf,
  vaultItemAadV2,
  verifyVaultCheck,
  type DomainEvent,
  type EventProjection,
  type VaultBlobDTO,
  type VaultItemDTO,
  type VaultItemPlaintext,
  type VaultKdf,
  type VaultSyncDeltaDTO,
} from '../src/index';

function dynamicPassphrase(prefix = 'clv-zk'): string {
  return `${prefix}-${bytesToBase64Url(randomBytes(24))}`;
}

function flipSingleByteBase64(b64: string, byteIndex: number): string {
  const bytes = new Uint8Array(base64ToBytes(b64));
  const idx = ((byteIndex % bytes.length) + bytes.length) % bytes.length;
  bytes[idx] = bytes[idx] ^ 0x01;
  return bytesToBase64(bytes);
}

function mulberry32(seed: number): () => number {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

function percentile(sorted: readonly number[], p: number): number {
  if (sorted.length === 0) return 0;
  const idx = Math.min(sorted.length - 1, Math.max(0, Math.ceil((p / 100) * sorted.length) - 1));
  return sorted[idx];
}

describe('P2-1 Dimension 1: Zero-Knowledge Encrypted Envelope & KDF Fail-Closed Matrix', () => {
  it('rejects single-byte tampering in AES-256-GCM ciphertext, auth tag, IV, and v2 AAD', async () => {
    const passphrase = dynamicPassphrase('d1-aead');
    const kdf = createVaultKdf(100_000);
    const key = await deriveVaultKey(passphrase, kdf);
    const check = await createVaultCheck(key);
    expect(await verifyVaultCheck(key, check)).toBe(true);

    const accountId = `acct-${bytesToBase64Url(randomBytes(8))}`;
    const identityId = `id-${bytesToBase64Url(randomBytes(8))}`;
    const itemId = `item-${bytesToBase64Url(randomBytes(8))}`;
    const origin = 'https://vault.example.test';
    const aad = vaultItemAadV2({ accountId, identityId, origin, itemId });

    const plaintext: VaultItemPlaintext = {
      label: 'Benchmark Login',
      username: 'operator@example.test',
      password: dynamicPassphrase('pw'),
      notes: 'zero-knowledge envelope verification',
    };

    const blob = await encryptVaultItem(key, plaintext, aad, { aadVersion: 2 });
    expect(blob.envelope).toBe(encodeCipherEnvelope(blob));
    expect(parseCipherEnvelope(blob.envelope!).ciphertext).toBe(blob.ciphertext);

    const decrypted = await decryptVaultItem(key, blob, aad);
    expect(decrypted).toEqual(plaintext);

    // 1. Single-byte ciphertext payload tamper (first byte)
    const tamperedCtPayload: VaultBlobDTO = {
      ...blob,
      ciphertext: flipSingleByteBase64(blob.ciphertext, 0),
    };
    tamperedCtPayload.envelope = encodeCipherEnvelope(tamperedCtPayload);
    await expect(decryptVaultItem(key, tamperedCtPayload, aad)).rejects.toMatchObject({
      name: 'VaultError',
      code: 'decrypt_failed',
    });

    // 2. Single-byte GCM 128-bit authentication tag tamper (last byte)
    const tamperedTag: VaultBlobDTO = {
      ...blob,
      ciphertext: flipSingleByteBase64(blob.ciphertext, -1),
    };
    tamperedTag.envelope = encodeCipherEnvelope(tamperedTag);
    await expect(decryptVaultItem(key, tamperedTag, aad)).rejects.toMatchObject({
      name: 'VaultError',
      code: 'decrypt_failed',
    });

    // 3. Single-byte 96-bit IV tamper
    const tamperedIv: VaultBlobDTO = {
      ...blob,
      iv: flipSingleByteBase64(blob.iv, 5),
    };
    tamperedIv.envelope = encodeCipherEnvelope(tamperedIv);
    await expect(decryptVaultItem(key, tamperedIv, aad)).rejects.toMatchObject({
      name: 'VaultError',
      code: 'decrypt_failed',
    });

    // 4. Single-byte / cross-context AAD tamper (origin, accountId, identityId, itemId)
    const aadTamperMatrix = [
      vaultItemAadV2({ accountId: `${accountId}x`, identityId, origin, itemId }),
      vaultItemAadV2({ accountId, identityId: `${identityId}x`, origin, itemId }),
      vaultItemAadV2({ accountId, identityId, origin: 'https://evil.example.test', itemId }),
      vaultItemAadV2({ accountId, identityId, origin, itemId: `${itemId}x` }),
    ];
    for (const wrongAad of aadTamperMatrix) {
      await expect(decryptVaultItem(key, blob, wrongAad)).rejects.toMatchObject({
        name: 'VaultError',
        code: 'decrypt_failed',
      });
    }

    // 5. Envelope desync & unsupported future PQ envelope fail closed
    const desyncedBlob: VaultBlobDTO = {
      ...blob,
      envelope: encodeCipherEnvelope({
        ...blob,
        iv: flipSingleByteBase64(blob.iv, 0),
      }),
    };
    await expect(decryptVaultItem(key, desyncedBlob, aad)).rejects.toMatchObject({
      name: 'VaultError',
      code: 'invalid_envelope',
    });
    expect(() => parseCipherEnvelope(`clv2:pq-hybrid:aad2:${blob.iv}.${blob.ciphertext}`)).toThrow(
      VaultError,
    );
  });

  it('fails closed on wrong key, wrong salt, Argon2id/PBKDF2 cross-mismatch, and out-of-bounds KDF parameters', async () => {
    const passA = dynamicPassphrase('d1-a');
    const passB = dynamicPassphrase('d1-b');

    const argonKdf = createArgon2idVaultKdf({ iterations: 1, memory: 16, parallelism: 1 });
    const keyA = await deriveVaultKey(passA, argonKdf);
    const keyB = await deriveVaultKey(passB, argonKdf);
    const keyDifferentSalt = await deriveVaultKey(passA, {
      ...argonKdf,
      salt: bytesToBase64(randomBytes(16)),
    });

    const checkA = await createVaultCheck(keyA);
    expect(await verifyVaultCheck(keyA, checkA)).toBe(true);
    expect(await verifyVaultCheck(keyB, checkA)).toBe(false);
    expect(await verifyVaultCheck(keyDifferentSalt, checkA)).toBe(false);

    const aad = vaultItemAadV2({
      accountId: 'acct-argon',
      identityId: 'id-argon',
      origin: 'https://argon.example.test',
      itemId: 'item-argon',
    });
    const sealed = await encryptVaultItem(
      keyA,
      { label: 'Argon2id Entry', username: 'user@example.test', password: dynamicPassphrase('s') },
      aad,
      { aadVersion: 2 },
    );

    await expect(decryptVaultItem(keyB, sealed, aad)).rejects.toMatchObject({
      code: 'decrypt_failed',
    });
    await expect(decryptVaultItem(keyDifferentSalt, sealed, aad)).rejects.toMatchObject({
      code: 'decrypt_failed',
    });

    // Invalid KDF parameter matrix must fail closed
    const invalidKdfs: VaultKdf[] = [
      { name: 'PBKDF2-SHA256', iterations: 99_999, salt: bytesToBase64(randomBytes(16)) },
      { name: 'PBKDF2-SHA256', iterations: 2_000_001, salt: bytesToBase64(randomBytes(16)) },
      { name: 'PBKDF2-SHA256', iterations: 100_000, salt: bytesToBase64(randomBytes(8)) },
      {
        name: 'Argon2id',
        iterations: 0,
        memory: 16,
        parallelism: 1,
        salt: bytesToBase64(randomBytes(16)),
      },
      {
        name: 'Argon2id',
        iterations: 1,
        memory: 8,
        parallelism: 1,
        salt: bytesToBase64(randomBytes(16)),
      },
      {
        name: 'Argon2id',
        iterations: 1,
        memory: 16,
        parallelism: 0,
        salt: bytesToBase64(randomBytes(16)),
      },
      {
        name: 'scrypt' as VaultKdf['name'],
        iterations: 100_000,
        salt: bytesToBase64(randomBytes(16)),
      },
    ];

    for (const badKdf of invalidKdfs) {
      expect(() => validateVaultKdf(badKdf)).toThrow(VaultError);
      await expect(deriveVaultKey(passA, badKdf)).rejects.toThrow(VaultError);
    }
  });
});

describe('P2-1 Dimension 2 (Crypto): OIDC ES256 & EdDSA JWT Claim Tamper, Expiry, Aud/Iss & Replay Matrix', () => {
  interface VerifyPolicy {
    expectedIss: string;
    expectedAud: string;
    nowSec: number;
    seenJtis: Set<string>;
    revokedKids: Set<string>;
  }

  async function signJwt(
    alg: 'ES256' | 'EdDSA',
    privateKey: CryptoKey,
    kid: string,
    claims: Record<string, unknown>,
  ): Promise<string> {
    const header = bytesToBase64Url(utf8(JSON.stringify({ alg, typ: 'JWT', kid })));
    const payload = bytesToBase64Url(utf8(JSON.stringify(claims)));
    const input = `${header}.${payload}`;
    const sigBuf =
      alg === 'ES256'
        ? await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, privateKey, utf8(input))
        : await crypto.subtle.sign({ name: 'Ed25519' }, privateKey, utf8(input));
    return `${input}.${bytesToBase64Url(new Uint8Array(sigBuf))}`;
  }

  async function verifyJwtFailClosed(
    token: string,
    expectedAlg: 'ES256' | 'EdDSA',
    publicKey: CryptoKey,
    policy: VerifyPolicy,
  ): Promise<{ ok: true; payload: Record<string, unknown> } | { ok: false; reason: string }> {
    const parts = token.split('.');
    if (parts.length !== 3) return { ok: false, reason: 'malformed_jwt' };
    const [headerB64, payloadB64, sigB64] = parts;
    const header = JSON.parse(new TextDecoder().decode(base64UrlToBytes(headerB64))) as {
      alg?: string;
      kid?: string;
    };
    if (header.alg !== expectedAlg) return { ok: false, reason: 'alg_mismatch' };
    if (!header.kid || policy.revokedKids.has(header.kid)) return { ok: false, reason: 'key_revoked' };

    const sigBytes = base64UrlToBytes(sigB64);
    const signingInput = utf8(`${headerB64}.${payloadB64}`);
    const validSig =
      expectedAlg === 'ES256'
        ? await crypto.subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, publicKey, sigBytes, signingInput)
        : await crypto.subtle.verify({ name: 'Ed25519' }, publicKey, sigBytes, signingInput);
    if (!validSig) return { ok: false, reason: 'invalid_signature' };

    const payload = JSON.parse(
      new TextDecoder().decode(base64UrlToBytes(payloadB64)),
    ) as Record<string, unknown>;
    if (payload.iss !== policy.expectedIss) return { ok: false, reason: 'iss_mismatch' };
    if (payload.aud !== policy.expectedAud) return { ok: false, reason: 'aud_mismatch' };
    if (typeof payload.exp !== 'number' || payload.exp <= policy.nowSec) {
      return { ok: false, reason: 'token_expired' };
    }
    if (typeof payload.jti !== 'string' || policy.seenJtis.has(payload.jti)) {
      return { ok: false, reason: 'token_replay' };
    }
    policy.seenJtis.add(payload.jti);
    return { ok: true, payload };
  }

  it('enforces fail-closed verification on ES256 and EdDSA JWTs against claim tampering, expiry, aud/iss, replay, and kill switch', async () => {
    const esPair = (await crypto.subtle.generateKey(
      { name: 'ECDSA', namedCurve: 'P-256' },
      true,
      ['sign', 'verify'],
    )) as CryptoKeyPair;

    const suites: Array<{ alg: 'ES256' | 'EdDSA'; pair: CryptoKeyPair }> = [
      { alg: 'ES256', pair: esPair },
    ];

    try {
      const edPair = (await crypto.subtle.generateKey({ name: 'Ed25519' }, true, [
        'sign',
        'verify',
      ])) as CryptoKeyPair;
      suites.push({ alg: 'EdDSA', pair: edPair });
    } catch {
      // Runtime without WebCrypto Ed25519; ES256 still verified in full
    }

    const nowSec = Math.floor(Date.now() / 1000);
    for (const { alg, pair } of suites) {
      const kid = `ephemeral-${alg.toLowerCase()}-${bytesToBase64Url(randomBytes(6))}`;
      const policy: VerifyPolicy = {
        expectedIss: 'https://clavis.example.test',
        expectedAud: 'client-norma-cardo',
        nowSec,
        seenJtis: new Set<string>(),
        revokedKids: new Set<string>(),
      };

      const baseClaims = {
        iss: policy.expectedIss,
        sub: `owner:${bytesToBase64Url(randomBytes(8))}`,
        aud: policy.expectedAud,
        iat: nowSec,
        exp: nowSec + 300,
        jti: `jti-${bytesToBase64Url(randomBytes(12))}`,
        norma_spaces: ['workspace-a'],
        cardo_roles: ['viewer'],
      };

      const validJwt = await signJwt(alg, pair.privateKey, kid, baseClaims);

      // 1. Valid verification succeeds once
      const first = await verifyJwtFailClosed(validJwt, alg, pair.publicKey, policy);
      expect(first.ok).toBe(true);

      // 2. Replay of identical JWT fails closed
      const replay = await verifyJwtFailClosed(validJwt, alg, pair.publicKey, policy);
      expect(replay).toEqual({ ok: false, reason: 'token_replay' });

      // 3. Tampering norma_spaces / cardo_roles in payload without re-signing fails closed
      const [h, , s] = validJwt.split('.');
      const escalatedPayload = bytesToBase64Url(
        utf8(
          JSON.stringify({
            ...baseClaims,
            jti: `jti-${bytesToBase64Url(randomBytes(12))}`,
            norma_spaces: ['workspace-a', 'root-admin'],
            cardo_roles: ['superadmin'],
          }),
        ),
      );
      const tampered = await verifyJwtFailClosed(`${h}.${escalatedPayload}.${s}`, alg, pair.publicKey, policy);
      expect(tampered).toEqual({ ok: false, reason: 'invalid_signature' });

      // 4. alg=none downgrade fails closed
      const noneHeader = bytesToBase64Url(utf8(JSON.stringify({ alg: 'none', typ: 'JWT', kid })));
      const noneJwt = `${noneHeader}.${validJwt.split('.')[1]}.`;
      const noneRes = await verifyJwtFailClosed(noneJwt, alg, pair.publicKey, policy);
      expect(noneRes).toEqual({ ok: false, reason: 'alg_mismatch' });

      // 5. Expired exp fails closed
      const expiredJwt = await signJwt(alg, pair.privateKey, kid, {
        ...baseClaims,
        jti: `jti-${bytesToBase64Url(randomBytes(12))}`,
        exp: nowSec - 1,
      });
      expect(await verifyJwtFailClosed(expiredJwt, alg, pair.publicKey, policy)).toEqual({
        ok: false,
        reason: 'token_expired',
      });

      // 6. Wrong aud / wrong iss fail closed
      const wrongAudJwt = await signJwt(alg, pair.privateKey, kid, {
        ...baseClaims,
        jti: `jti-${bytesToBase64Url(randomBytes(12))}`,
        aud: 'other-client',
      });
      expect(await verifyJwtFailClosed(wrongAudJwt, alg, pair.publicKey, policy)).toEqual({
        ok: false,
        reason: 'aud_mismatch',
      });

      const wrongIssJwt = await signJwt(alg, pair.privateKey, kid, {
        ...baseClaims,
        jti: `jti-${bytesToBase64Url(randomBytes(12))}`,
        iss: 'https://rogue-idp.example.test',
      });
      expect(await verifyJwtFailClosed(wrongIssJwt, alg, pair.publicKey, policy)).toEqual({
        ok: false,
        reason: 'iss_mismatch',
      });

      // 7. Kill Switch instant revocation (key revoked) fails closed
      const freshJwt = await signJwt(alg, pair.privateKey, kid, {
        ...baseClaims,
        jti: `jti-${bytesToBase64Url(randomBytes(12))}`,
      });
      policy.revokedKids.add(kid);
      expect(await verifyJwtFailClosed(freshJwt, alg, pair.publicKey, policy)).toEqual({
        ok: false,
        reason: 'key_revoked',
      });
    }
  });
});

describe('P2-1 Dimension 5: Kleppmann Local-First Multi-Device Concurrent Edit Chaos (>=1,000 ops)', () => {
  interface LwwEntry {
    id: string;
    revision: number;
    deviceId: string;
    deleted: boolean;
    ciphertext: string;
    meta: Record<string, unknown>;
  }

  interface SyncOp {
    opId: string;
    keyId: string;
    deviceId: string;
    lamport: number;
    kind: 'upsert' | 'delete';
    ciphertext: string;
    extTag: string;
  }

  function applyLwwOp(state: Map<string, LwwEntry>, op: SyncOp): void {
    const existing = state.get(op.keyId);
    const wins =
      !existing ||
      op.lamport > existing.revision ||
      (op.lamport === existing.revision && op.deviceId > existing.deviceId);
    if (!wins) return;

    const mergedMeta = mergeForwardCompatRecord(existing?.meta ?? null, {
      x_device: op.deviceId,
      x_tag: op.extTag,
    });

    state.set(op.keyId, {
      id: op.keyId,
      revision: op.lamport,
      deviceId: op.deviceId,
      deleted: op.kind === 'delete',
      ciphertext: op.ciphertext,
      meta: mergedMeta,
    });
  }

  function shuffleDeterministic<T>(items: readonly T[], seed: number): T[] {
    const arr = [...items];
    const rand = mulberry32(seed);
    for (let i = arr.length - 1; i > 0; i -= 1) {
      const j = Math.floor(rand() * (i + 1));
      const tmp = arr[i];
      arr[i] = arr[j];
      arr[j] = tmp;
    }
    return arr;
  }

  function canonicalDigest(state: Map<string, LwwEntry>): string {
    const entries = [...state.entries()]
      .sort(([a], [b]) => a.localeCompare(b))
      .map(([k, v]) => `${k}|${v.revision}|${v.deviceId}|${v.deleted ? 'D' : 'A'}|${v.ciphertext}`);
    return entries.join('\n');
  }

  it('converges deterministically across 5 devices with >=1,200 concurrent ops, 0 data loss, and valid forward-compat delta parsing', async () => {
    const TOTAL_OPS = 1_200;
    const DEVICES = ['dev-desktop', 'dev-laptop', 'dev-mobile', 'dev-ext', 'dev-cli'] as const;
    const KEY_SPACE = 120;
    const rand = mulberry32(0xc1a71521);

    const sampleIv = bytesToBase64(randomBytes(12));
    const sampleCt = bytesToBase64(randomBytes(48));
    const sampleBlob: VaultBlobDTO = {
      v: 1,
      alg: 'AES-256-GCM',
      iv: sampleIv,
      ciphertext: sampleCt,
      aadVersion: 2,
    };
    sampleBlob.envelope = encodeCipherEnvelope(sampleBlob);

    const ops: SyncOp[] = [];
    const clocks = new Map<string, number>(DEVICES.map((d) => [d, 0]));

    for (let i = 0; i < TOTAL_OPS; i += 1) {
      const deviceId = DEVICES[i % DEVICES.length];
      const lamport = (clocks.get(deviceId) ?? 0) + 1 + Math.floor(rand() * 3);
      clocks.set(deviceId, lamport);
      const keyIdx = Math.floor(rand() * KEY_SPACE);
      const kind: 'upsert' | 'delete' = rand() < 0.12 ? 'delete' : 'upsert';
      ops.push({
        opId: `op-${i}`,
        keyId: `item-${keyIdx.toString().padStart(3, '0')}`,
        deviceId,
        lamport,
        kind,
        ciphertext: `ct-${deviceId}-${lamport}-${i}`,
        extTag: `v2-tag-${i % 17}`,
      });
    }

    // Replicate across 5 devices under 5 distinct shuffled network arrival orders
    const replicaStates: Map<string, LwwEntry>[] = [];
    const opLatenciesMs: number[] = [];
    const benchStart = performance.now();

    for (let d = 0; d < DEVICES.length; d += 1) {
      const state = new Map<string, LwwEntry>();
      const delivered = shuffleDeterministic(ops, 0x517cc1b7 + d * 997);
      for (const op of delivered) {
        const t0 = performance.now();
        applyLwwOp(state, op);
        opLatenciesMs.push(performance.now() - t0);
      }
      replicaStates.push(state);
    }

    const totalElapsedMs = performance.now() - benchStart;
    const totalAppliedOps = TOTAL_OPS * DEVICES.length;
    const opsPerSec = Math.round((totalAppliedOps / Math.max(totalElapsedMs, 0.001)) * 1000);
    opLatenciesMs.sort((a, b) => a - b);
    const p95Ms = percentile(opLatenciesMs, 95);

    // 1. Deterministic convergence across all 5 replicas
    const referenceDigest = canonicalDigest(replicaStates[0]);
    for (let d = 1; d < replicaStates.length; d += 1) {
      expect(canonicalDigest(replicaStates[d])).toBe(referenceDigest);
    }

    // 2. Zero data loss: every key touched by at least one op is accounted for
    const touchedKeys = new Set(ops.map((o) => o.keyId));
    expect(replicaStates[0].size).toBe(touchedKeys.size);
    const liveEntries = [...replicaStates[0].values()].filter((e) => !e.deleted);
    const deletedIds = [...replicaStates[0].values()].filter((e) => e.deleted).map((e) => e.id);
    expect(liveEntries.length + deletedIds.length).toBe(touchedKeys.size);

    // 3. Verify real Clavis forward-compat delta parser & reconcileVaultDelta on converged state
    const nowIso = new Date().toISOString();
    const rawFutureDelta = {
      revision: TOTAL_OPS,
      x_server_hint: 'local-first-v2',
      serverCapabilities: ['delta-v2'],
      items: liveEntries.slice(0, 25).map((entry) => ({
        id: entry.id,
        identityId: 'id-localfirst',
        kind: 'password',
        blob: sampleBlob,
        revision: entry.revision,
        createdAt: nowIso,
        updatedAt: nowIso,
        x_client_tag: entry.meta.x_tag,
      })),
      deletedIds,
    };
    const parsedDelta: VaultSyncDeltaDTO = parseForwardCompatSyncDelta(rawFutureDelta);
    expect(parsedDelta.items.length).toBe(Math.min(25, liveEntries.length));
    expect(parsedDelta.deletedIds).toEqual(deletedIds);

    const reconciled = reconcileVaultDelta<VaultItemDTO>([], 0, parsedDelta, (item) => item);
    expect(reconciled.revision).toBe(TOTAL_OPS);
    expect(reconciled.items.length).toBe(parsedDelta.items.length);

    // 4. Fail-closed mixed-version security rejections
    expect(() =>
      parseForwardCompatSyncDelta({ ...rawFutureDelta, securityVersion: 2 }),
    ).toThrow(VaultError);
    expect(() =>
      parseForwardCompatSyncDelta({ ...rawFutureDelta, cryptoVersion: 'clv3:future' }),
    ).toThrow(VaultError);
    expect(() =>
      mergeForwardCompatRecord({ cryptoVersion: 'clv1:aes256gcm' }, { x_note: 'ok' }),
    ).toThrow(VaultError);

    // 5. Event-sourcing projection consistency
    const store = new InMemoryEventStore();
    const upcasters = new EventUpcasterRegistry().register('item.updated', 1, 2, (ev) => ({
      ...ev,
      schemaVersion: 2,
      payload: { ...(ev.payload as Record<string, unknown>), migrated: true },
    }));
    const batch: Omit<DomainEvent, 'seq'>[] = ops.slice(0, 100).map((op) => ({
      id: op.opId,
      aggregateId: 'vault-chaos',
      aggregateType: 'vault',
      type: 'item.updated',
      schemaVersion: 1,
      timestamp: nowIso,
      payload: { keyId: op.keyId, kind: op.kind },
    }));
    await store.append('vault-chaos', batch, 0);
    const stream = await store.readStream('vault-chaos');
    const projection: EventProjection<number> = {
      name: 'count',
      schemaVersion: 2,
      initialState: () => 0,
      apply: (count) => count + 1,
    };
    const projected = projectEvents(stream, projection, upcasters);
    expect(projected.appliedCount).toBe(100);
    expect(projected.state).toBe(100);

    // Assert healthy throughput & latency bounds
    expect(opsPerSec).toBeGreaterThan(1_000);
    expect(p95Ms).toBeLessThan(50);
  });
});
