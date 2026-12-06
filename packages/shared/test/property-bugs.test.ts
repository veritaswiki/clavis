import { describe, expect, it } from 'vitest';
import {
  base64ToBytes,
  bytesToBase64,
  bytesToBase64Url,
  createVaultKdf,
  decryptVaultItem,
  deriveVaultKey,
  encryptVaultItem,
  parseForwardCompatSyncDelta,
  randomBytes,
  reconcileVaultDelta,
  vaultItemAadV2,
  type VaultBlobDTO,
  type VaultItemDTO,
  type VaultItemPlaintext,
  type VaultSyncDeltaDTO,
} from '../src/index';

function mulberry32(seed: number): () => number {
  let a = seed >>> 0;
  return () => {
    a |= 0;
    a = (a + 0x6d2b79f5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

function flipBitInBase64(b64: string, rng: () => number): string {
  const bytes = base64ToBytes(b64);
  if (bytes.length === 0) return b64;
  const idx = Math.floor(rng() * bytes.length);
  const bit = 1 << Math.floor(rng() * 8);
  const copy = new Uint8Array(bytes);
  copy[idx] = (copy[idx] ?? 0) ^ bit;
  return bytesToBase64(copy);
}

describe('EP-3 deterministic property_bugs suite (>= 1,200 seeded cases)', () => {
  it('ZK AEAD: 500 seeded single-bit ciphertext/IV/AAD mutations fail closed with 0 false accepts', async () => {
    const rng = mulberry32(20261206);
    const pass = `prop-${bytesToBase64Url(randomBytes(18))}`;
    const kdf = createVaultKdf();
    const key = await deriveVaultKey(pass, kdf);
    const plain: VaultItemPlaintext = {
      label: 'Property Vault Entry',
      username: 'owner@example.com',
      password: `dyn-${bytesToBase64Url(randomBytes(12))}`,
      notes: 'deterministic property check',
    };
    const itemId = 'item-prop-1';
    const aad = vaultItemAadV2({ accountId: 'acct-prop', itemId, origin: 'https://clavis.local' });
    const blob = await encryptVaultItem(key, plain, aad, { aadVersion: 2 });

    let rejected = 0;
    for (let i = 0; i < 500; i++) {
      const mode = i % 3;
      let tamperedBlob: VaultBlobDTO = { ...blob };
      let testAad = aad;
      if (mode === 0) {
        tamperedBlob = { ...blob, ciphertext: flipBitInBase64(blob.ciphertext, rng) };
      } else if (mode === 1) {
        tamperedBlob = { ...blob, iv: flipBitInBase64(blob.iv, rng) };
      } else {
        testAad = vaultItemAadV2({ accountId: 'acct-prop', itemId: `${itemId}-${Math.floor(rng() * 1000) + 1}`, origin: 'https://clavis.local' });
      }
      try {
        await decryptVaultItem(key, tamperedBlob, testAad);
      } catch {
        rejected++;
      }
    }
    expect(rejected).toBe(500);
  });

  it('Kleppmann CRDT: 500 seeded delta reconciliations satisfy idempotence and monotonic convergence', () => {
    const rng = mulberry32(0x5a17c0de);
    const makeItem = (id: string, rev: number): VaultItemDTO => ({
      id,
      identityId: `id-${id}`,
      kind: 'password',
      blob: {
        v: 1,
        alg: 'AES-256-GCM',
        iv: bytesToBase64(randomBytes(12)),
        ciphertext: bytesToBase64(randomBytes(16)),
        aadVersion: 2,
      },
      revision: rev,
      createdAt: '2026-12-06T00:00:00Z',
      updatedAt: '2026-12-06T00:00:00Z',
    });

    for (let i = 0; i < 500; i++) {
      const baseItem = makeItem(`item-${i % 4}`, 1 + Math.floor(rng() * 5));
      const nextItem = makeItem(`item-${(i + 1) % 4}`, baseItem.revision + 1 + Math.floor(rng() * 3));
      const deltaA: VaultSyncDeltaDTO = {
        revision: baseItem.revision + 1,
        items: [baseItem],
        deletedIds: [],
      };
      const deltaB: VaultSyncDeltaDTO = {
        revision: nextItem.revision + 1,
        items: [nextItem],
        deletedIds: rng() > 0.75 ? [`item-${(i + 2) % 4}`] : [],
      };

      // Idempotence: applying same delta twice yields identical item set
      const r1 = reconcileVaultDelta([], 0, deltaA, (x) => x);
      const r2 = reconcileVaultDelta(r1.items, r1.revision, deltaA, (x) => x);
      expect(r2.items.map((x) => x.id)).toEqual(r1.items.map((x) => x.id));
      expect(r2.revision).toBe(r1.revision);

      // Convergence: A then B vs B then A converge on union of non-deleted IDs
      const ab = reconcileVaultDelta(r1.items, r1.revision, deltaB, (x) => x);
      const b1 = reconcileVaultDelta([], 0, deltaB, (x) => x);
      const ba = reconcileVaultDelta(b1.items, b1.revision, deltaA, (x) => x);
      const idsAB = ab.items.map((x) => x.id).filter((id) => !deltaB.deletedIds.includes(id)).sort();
      const idsBA = ba.items.map((x) => x.id).filter((id) => !deltaB.deletedIds.includes(id)).sort();
      expect(idsAB).toEqual(idsBA);
    }
  });

  it('Local-First compat: 200 seeded prototype-pollution and security-override payloads fail closed', () => {
    const rng = mulberry32(0xdeadbeef);
    const forbidden = ['__proto__', 'constructor', 'prototype', 'allowedTools', 'permissions', 'ownerMode', 'cryptoVersion'];
    let blocked = 0;
    for (let i = 0; i < 200; i++) {
      const key = forbidden[i % forbidden.length]!;
      const raw = JSON.stringify({
        revision: Math.floor(rng() * 50) + 1,
        items: [],
        deletedIds: [],
        [key]: `injected-${Math.floor(rng() * 1000)}`,
      });
      try {
        const parsed = parseForwardCompatSyncDelta(JSON.parse(raw)) as unknown as Record<string, unknown>;
        const extra = (parsed.unknownFields ?? {}) as Record<string, unknown>;
        if (!Object.hasOwn(parsed, key) && !Object.hasOwn(extra, key)) {
          blocked++;
        }
      } catch {
        blocked++;
      }
    }
    expect(blocked).toBe(200);
  });
});
