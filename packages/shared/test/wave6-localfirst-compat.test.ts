import { describe, expect, it } from 'vitest';
import {
  VaultError,
  assertSupportedVaultCryptoVersion,
  createVaultKdf,
  decryptVaultItem,
  deriveVaultKey,
  encryptVaultItem,
  mergeForwardCompatRecord,
  parseForwardCompatSyncDelta,
  validateVaultBlob,
  validateVaultKdf,
  vaultItemAadV2,
  type VaultItemPlaintext,
} from '../src/index';
import { validateVaultItemPlaintext } from '../src/vault-password';

function synthSecret(prefix: string): string {
  return [prefix, crypto.randomUUID().replace(/-/g, '')].join('_');
}

describe('Wave 6: Kleppmann Local-First mixed-version forward compatibility', () => {
  it('preserves unknown optional future fields on VaultItemPlaintext across decrypt -> edit -> encrypt roundtrips', async () => {
    const kdf = createVaultKdf(100_000);
    const key = await deriveVaultKey(synthSecret('master-pass'), kdf);
    const aad = vaultItemAadV2({
      accountId: 'acc-1',
      identityId: 'id-1',
      origin: 'https://example.com',
      itemId: 'item-1',
    });

    // Simulate a newer v2 client writing additional optional non-security metadata fields
    const v2Plaintext: VaultItemPlaintext = {
      label: 'Example Corp',
      username: 'alice@example.com',
      password: synthSecret('vault-pw'),
      url: 'https://example.com/login',
      notes: 'Initial note from v2 client',
      schemaVersion: 2,
      tags: ['work', 'prod'],
      passkeyHint: 'touchid',
      x_customMeta: { color: 'cobalt', pinned: true, priority: 3 },
    };

    const blob = await encryptVaultItem(key, v2Plaintext, aad, { aadVersion: 2 });

    // Older v1 client decrypts, modifies only `notes`, and re-encrypts
    const decryptedByV1 = await decryptVaultItem(key, blob, aad);
    expect(decryptedByV1.schemaVersion).toBe(2);
    expect(decryptedByV1.tags).toEqual(['work', 'prod']);
    expect(decryptedByV1.passkeyHint).toBe('touchid');
    expect(decryptedByV1.x_customMeta).toEqual({ color: 'cobalt', pinned: true, priority: 3 });

    const reencrypted = await encryptVaultItem(
      key,
      { ...decryptedByV1, notes: 'Edited by v1 client' },
      aad,
      { aadVersion: 2 },
    );

    const finalPlaintext = await decryptVaultItem(key, reencrypted, aad);
    expect(finalPlaintext.notes).toBe('Edited by v1 client');
    expect(finalPlaintext.schemaVersion).toBe(2);
    expect(finalPlaintext.tags).toEqual(['work', 'prod']);
    expect(finalPlaintext.passkeyHint).toBe('touchid');
    expect(finalPlaintext.x_customMeta).toEqual({ color: 'cobalt', pinned: true, priority: 3 });
  });

  it('tolerates unknown optional non-security fields in sync delta envelopes from newer servers', async () => {
    const kdf = createVaultKdf(100_000);
    const key = await deriveVaultKey(synthSecret('sync-pass'), kdf);
    const aad = vaultItemAadV2({
      accountId: 'acc-1',
      identityId: 'id-1',
      origin: 'https://app.example.com',
      itemId: 'item-2',
    });
    const blob = await encryptVaultItem(
      key,
      { label: 'App', username: 'u', password: synthSecret('pw') },
      aad,
      { aadVersion: 2 },
    );

    const futureDelta = {
      revision: 12,
      schemaVersion: 3,
      serverCapabilities: ['delta-v2', 'compact-tombstones'],
      x_syncHint: 'incremental',
      items: [
        {
          id: 'item-2',
          identityId: 'id-1',
          kind: 'password',
          blob: {
            ...blob,
            x_clientTag: 'ios-2.5',
          },
          revision: 12,
          createdAt: '2026-01-01T00:00:00.000Z',
          updatedAt: '2026-01-01T00:00:00.000Z',
          x_futureBadge: 'passkey-ready',
          deviceOrigin: 'mobile-2.5',
        },
      ],
      deletedIds: ['old-item-9'],
    };

    const parsed = parseForwardCompatSyncDelta(futureDelta);
    expect(parsed.revision).toBe(12);
    expect(parsed.items).toHaveLength(1);
    expect(parsed.items[0]!.id).toBe('item-2');
    expect(parsed.deletedIds).toEqual(['old-item-9']);
  });

  it('fails closed on prototype-pollution keys and unsafe extension values in plaintext', () => {
    const polluted = JSON.parse(
      `{"label":"A","username":"u","password":"${synthSecret('pw')}","__proto__":{"isAdmin":true}}`,
    );
    expect(() => validateVaultItemPlaintext(polluted)).toThrow(VaultError);

    const nestedPolluted = JSON.parse(
      `{"label":"A","username":"u","password":"${synthSecret('pw')}","meta":{"constructor":{"x":1}}}`,
    );
    expect(() => validateVaultItemPlaintext(nestedPolluted)).toThrow(VaultError);

    expect(() =>
      validateVaultItemPlaintext({
        label: 'A',
        username: 'u',
        password: synthSecret('pw'),
        badNum: Number.NaN,
      }),
    ).toThrow(VaultError);

    const tooManyKeys: Record<string, unknown> = {
      label: 'A',
      username: 'u',
      password: synthSecret('pw'),
    };
    for (let i = 0; i < 40; i += 1) {
      tooManyKeys[`ext_${i}`] = i;
    }
    expect(() => validateVaultItemPlaintext(tooManyKeys)).toThrow(VaultError);
  });

  it('fails closed on unsupported security-critical cryptoVersion, aadVersion, alg, v, kind, or KDF', async () => {
    const kdf = createVaultKdf(100_000);
    const key = await deriveVaultKey(synthSecret('sec-pass'), kdf);
    const blob = await encryptVaultItem(
      key,
      { label: 'Sec', username: 'u', password: synthSecret('pw') },
      'aad-sec',
      { aadVersion: 2 },
    );

    expect(() => assertSupportedVaultCryptoVersion('clv2:pq-hybrid')).toThrow(VaultError);
    expect(() => assertSupportedVaultCryptoVersion('clv99:future')).toThrow(VaultError);
    expect(assertSupportedVaultCryptoVersion('clv1:aes256gcm')).toBe('clv1:aes256gcm');

    // Unsupported cryptoVersion on blob
    expect(() =>
      validateVaultBlob({ ...blob, cryptoVersion: 'clv2:pq-hybrid' } as never),
    ).toThrow(VaultError);

    // Unsupported aadVersion: 3
    expect(() =>
      validateVaultBlob({ ...blob, aadVersion: 3 } as never),
    ).toThrow(VaultError);

    // Unsupported v / alg
    expect(() => validateVaultBlob({ ...blob, v: 2 } as never)).toThrow(VaultError);
    expect(() =>
      validateVaultBlob({ ...blob, alg: 'XCHACHA20-POLY1305' } as never),
    ).toThrow(VaultError);

    // Unsupported envelope version in sync delta
    expect(() =>
      parseForwardCompatSyncDelta({
        revision: 1,
        securityVersion: 2,
        items: [],
        deletedIds: [],
      }),
    ).toThrow(VaultError);

    expect(() =>
      parseForwardCompatSyncDelta({
        revision: 1,
        items: [
          {
            id: 'item-x',
            identityId: 'id-1',
            kind: 'ssh_private_key',
            blob,
            revision: 1,
            createdAt: '2026-01-01T00:00:00.000Z',
            updatedAt: '2026-01-01T00:00:00.000Z',
          },
        ],
        deletedIds: [],
      }),
    ).toThrow(VaultError);

    // Unsupported KDF fails closed
    expect(() =>
      validateVaultKdf({ name: 'scrypt', iterations: 16384, salt: kdf.salt } as never),
    ).toThrow(VaultError);
  });

  it('mergeForwardCompatRecord preserves unknown safe fields while rejecting blocked security overrides', () => {
    const token = synthSecret('clv_tok');
    const merged = mergeForwardCompatRecord(
      { baseUrl: 'https://old.example.com', schemaVersion: 2, profile: 'work', x_cursor: 9 },
      { baseUrl: 'https://new.example.com', token },
    );
    expect(merged).toEqual({
      baseUrl: 'https://new.example.com',
      token,
      schemaVersion: 2,
      profile: 'work',
      x_cursor: 9,
    });

    // Security-critical escalation fields must fail closed
    for (const forbiddenKey of [
      'allowedTools',
      'permissions',
      'ownerMode',
      'tier',
      'cryptoVersion',
      'federatedClaims',
    ]) {
      expect(() =>
        mergeForwardCompatRecord(
          { [forbiddenKey]: ['*'], profile: 'work' },
          { baseUrl: 'https://new.example.com' },
        ),
      ).toThrow(VaultError);
    }
  });
});
