import { describe, expect, it } from 'vitest';
import {
  createBwInitialKeyMaterial,
  decryptBwLoginCipher,
  encryptBwLoginCipherPayload,
  isValidCipherString,
  rewrapBwKeyMaterial,
  unwrapBwSymmetricKey,
} from '../src/bitwarden';
import { BW_KDF_ARGON2ID, BW_KDF_PBKDF2, type BwCipherDTO } from '../src/bitwarden-types';
import { canForwardOtpMail } from '../src/auth-results';
import {
  createArgon2idVaultKdf,
  createVaultCheck,
  createVaultKdf,
  decryptVaultItem,
  deriveVaultKey,
  encodeCipherEnvelope,
  encryptVaultItem,
  exportVaultKey,
  generatePassword,
  importVaultKey,
  parseCipherEnvelope,
  passwordStrength,
  unwrapRawSecret,
  vaultBridgeAad,
  vaultItemAad,
  vaultItemAadV2,
  verifyVaultCheck,
  wrapRawSecret,
  VaultError,
} from '../src/vault';
import { prepareVaultKdfMigration, reconcileVaultDelta } from '../src/vault-client';
import type { VaultItemPlaintext } from '../src/types';

const FAST_KDF = () => createVaultKdf(100_000);
const PASSWORD = 'correct horse battery staple';

const ITEM: VaultItemPlaintext = {
  label: 'GitHub',
  username: 'alice@example.com',
  password: 's3cr3t- vault- value',
  url: 'https://github.com',
  notes: 'personal account',
};

describe('zero-knowledge vault', () => {
  it('round-trips an item and leaves no plaintext in the envelope', async () => {
    const kdf = FAST_KDF();
    const key = await deriveVaultKey(PASSWORD, kdf);
    const aad = vaultItemAad('identity-1', 'item-1');
    const blob = await encryptVaultItem(key, ITEM, aad);

    expect(blob.v).toBe(1);
    expect(blob.alg).toBe('AES-256-GCM');
    expect(blob.iv).toMatch(/^[A-Za-z0-9+/]+=*$/);
    const serialized = JSON.stringify(blob);
    expect(serialized).not.toContain(ITEM.password);
    expect(serialized).not.toContain(ITEM.username);
    expect(serialized).not.toContain(ITEM.label);

    const decrypted = await decryptVaultItem(key, blob, aad);
    expect(decrypted).toEqual(ITEM);
  });

  it('fails with the wrong master password', async () => {
    const kdf = FAST_KDF();
    const key = await deriveVaultKey(PASSWORD, kdf);
    const wrongKey = await deriveVaultKey('not the right password', kdf);
    const aad = vaultItemAad('identity-1', 'item-1');
    const blob = await encryptVaultItem(key, ITEM, aad);
    await expect(decryptVaultItem(wrongKey, blob, aad)).rejects.toMatchObject({
      code: 'decrypt_failed',
    });
  });

  it('fails when ciphertext or IV is tampered with', async () => {
    const key = await deriveVaultKey(PASSWORD, FAST_KDF());
    const aad = vaultItemAad('identity-1', 'item-1');
    const blob = await encryptVaultItem(key, ITEM, aad);
    const bytes = Uint8Array.from(atob(blob.ciphertext), (c) => c.charCodeAt(0));
    bytes[0] ^= 0x01;
    const tampered = {
      ...blob,
      ciphertext: btoa(String.fromCharCode(...bytes)),
    };
    await expect(decryptVaultItem(key, tampered, aad)).rejects.toBeInstanceOf(VaultError);

    const badIv = { ...blob, iv: btoa('short') };
    await expect(decryptVaultItem(key, badIv, aad)).rejects.toMatchObject({ code: 'invalid_blob' });
  });

  it('binds ciphertext to the identity and item IDs via AAD', async () => {
    const key = await deriveVaultKey(PASSWORD, FAST_KDF());
    const blob = await encryptVaultItem(key, ITEM, vaultItemAad('identity-a', 'item-1'));
    await expect(
      decryptVaultItem(key, blob, vaultItemAad('identity-b', 'item-1')),
    ).rejects.toMatchObject({ code: 'decrypt_failed' });
    await expect(
      decryptVaultItem(key, blob, vaultItemAad('identity-a', 'item-2')),
    ).rejects.toMatchObject({ code: 'decrypt_failed' });
  });

  it('creates and verifies a vault check blob', async () => {
    const key = await deriveVaultKey(PASSWORD, FAST_KDF());
    const check = await createVaultCheck(key);
    expect(await verifyVaultCheck(key, check)).toBe(true);
    const wrong = await deriveVaultKey('another password', FAST_KDF());
    expect(await verifyVaultCheck(wrong, check)).toBe(false);
  });

  it('exports and re-imports a key for extension session storage', async () => {
    const key = await deriveVaultKey(PASSWORD, FAST_KDF(), { extractable: true });
    const raw = await exportVaultKey(key);
    const imported = await importVaultKey(raw);
    const aad = vaultItemAad('identity-1', 'item-1');
    const blob = await encryptVaultItem(key, ITEM, aad);
    expect(await decryptVaultItem(imported, blob, aad)).toEqual(ITEM);
    expect(imported.extractable).toBe(false);
  });

  it('supports Argon2id key derivation and rejects unknown KDFs rather than downgrading', async () => {
    const argonKdf = createArgon2idVaultKdf({ iterations: 1, memory: 16, parallelism: 1 });
    const key = await deriveVaultKey(PASSWORD, argonKdf);
    const check = await createVaultCheck(key);
    expect(await verifyVaultCheck(key, check)).toBe(true);
    const wrong = await deriveVaultKey('wrong-argon2-password', argonKdf);
    expect(await verifyVaultCheck(wrong, check)).toBe(false);

    await expect(
      deriveVaultKey(PASSWORD, {
        name: 'scrypt' as unknown as 'Argon2id',
        iterations: 3,
        salt: 'AAAAAAAAAAAAAAAAAAAAAA==',
      }),
    ).rejects.toMatchObject({ code: 'unsupported_kdf' });
  });

  it('rejects out-of-range KDF parameters', async () => {
    await expect(
      deriveVaultKey(PASSWORD, { name: 'PBKDF2-SHA256', iterations: 1000, salt: 'AAAAAAAAAAAAAAAAAAAAAA==' }),
    ).rejects.toMatchObject({ code: 'invalid_kdf' });
  });
});

describe('password generator', () => {
  it('produces strong passwords with every character class', () => {
    const password = generatePassword(24);
    expect(password).toHaveLength(24);
    expect(password).toMatch(/[a-z]/);
    expect(password).toMatch(/[A-Z]/);
    expect(password).toMatch(/\d/);
    expect(password).toMatch(/[^A-Za-z0-9]/);
    expect(new Set(password).size).toBeGreaterThan(12);
  });

  it('does not repeat across calls', () => {
    expect(generatePassword(20)).not.toBe(generatePassword(20));
  });

  it('rejects unsafe lengths', () => {
    expect(() => generatePassword(8)).toThrow(VaultError);
    expect(() => generatePassword(200)).toThrow(VaultError);
  });

  it('estimates strength monotonically', () => {
    expect(passwordStrength('abc').score).toBe(0);
    expect(passwordStrength(generatePassword(32)).score).toBe(4);
  });
});

describe('crypto-agility envelopes and v2 AAD', () => {
  it('binds v2 AAD to account, origin, item, and crypto version', async () => {
    const key = await deriveVaultKey(PASSWORD, FAST_KDF());
    const aad = vaultItemAadV2({
      accountId: 'acc-1',
      origin: 'https://github.com',
      itemId: 'item-1',
    });
    const wrongOriginAad = vaultItemAadV2({
      accountId: 'acc-1',
      origin: 'https://evil.com',
      itemId: 'item-1',
    });
    const blob = await encryptVaultItem(
      key,
      { label: 'GitHub', username: 'a@b.c', password: 'secret-value-123' },
      aad,
    );
    const encoded = encodeCipherEnvelope(blob);
    expect(encoded.startsWith('clv1:aes256gcm:')).toBe(true);
    const decoded = parseCipherEnvelope(encoded);
    expect((await decryptVaultItem(key, decoded, aad)).label).toBe('GitHub');
    await expect(decryptVaultItem(key, decoded, wrongOriginAad)).rejects.toMatchObject({
      code: 'decrypt_failed',
    });
  });

  it('fails closed on reserved post-quantum clv2 envelopes', () => {
    expect(() => parseCipherEnvelope('clv2:pq-hybrid:AAAA.BBBB')).toThrowError(
      /post-quantum hybrid/i,
    );
  });

  it('validates Bitwarden CipherStrings and rejects plaintext', () => {
    expect(isValidCipherString('2.AAAAAAAAAAAAAAAAAAAAAA==|BBBBBBBBBBBBBBBBBBBBBB==|CCCCCCCCCCCCCCCCCCCCCC==')).toBe(true);
    expect(isValidCipherString('0.AAAAAAAAAAAAAAAAAAAAAA==|BBBBBBBBBBBBBBBBBBBBBB==')).toBe(true);
    expect(isValidCipherString('my-plaintext-secret')).toBe(false);
    expect(isValidCipherString('2.not-enough-parts')).toBe(false);
  });

  it('wraps and unwraps bridge keys with account-bound AAD', async () => {
    const key = await deriveVaultKey(PASSWORD, FAST_KDF());
    const rawBridge = crypto.getRandomValues(new Uint8Array(64));
    const wrapped = await wrapRawSecret(key, rawBridge, vaultBridgeAad('account-1'));
    expect(wrapped.envelope?.startsWith('clv1:aes256gcm:aad2:')).toBe(true);
    const unwrapped = await unwrapRawSecret(key, wrapped, vaultBridgeAad('account-1'));
    expect(unwrapped).toEqual(rawBridge);
    await expect(
      unwrapRawSecret(key, wrapped, vaultBridgeAad('account-2')),
    ).rejects.toMatchObject({ code: 'decrypt_failed' });
  });

  it('derives, encrypts, decrypts, and safely rewraps clean-room Bitwarden vault keys across KDF changes', async () => {
    const email = 'owner@example.com';
    const initialKdf = { kdf: BW_KDF_PBKDF2, kdfIterations: 100_000 };
    const initial = await createBwInitialKeyMaterial(email, 'old-passphrase-1234', initialKdf);
    const cipherPayload = await encryptBwLoginCipherPayload(ITEM, initial.symmetricKey, {
      id: 'cipher-1',
      origin: 'https://github.com',
    });
    expect(isValidCipherString(cipherPayload.name)).toBe(true);

    // Wrong current password fails rewrap
    const nextKdf = {
      kdf: BW_KDF_ARGON2ID,
      kdfIterations: 1,
      kdfMemory: 16,
      kdfParallelism: 1,
    };
    await expect(
      rewrapBwKeyMaterial({
        currentEmail: email,
        currentPassword: 'wrong-passphrase-1234',
        currentKdf: initialKdf,
        currentEncryptedKey: initial.encryptedSymmetricKey,
        newEmail: email,
        newPassword: 'new-passphrase-5678',
        newKdf: nextKdf,
      }),
    ).rejects.toThrow();

    // Valid rewrap preserves exact 64-byte symmetric key so existing ciphers stay decryptable
    const rotated = await rewrapBwKeyMaterial({
      currentEmail: email,
      currentPassword: 'old-passphrase-1234',
      currentKdf: initialKdf,
      currentEncryptedKey: initial.encryptedSymmetricKey,
      newEmail: email,
      newPassword: 'new-passphrase-5678',
      newKdf: nextKdf,
    });
    expect(rotated.currentMasterPasswordHash).toBe(initial.masterPasswordHash);
    expect(rotated.symmetricKey).toEqual(initial.symmetricKey);

    const unwrapped = await unwrapBwSymmetricKey(
      email,
      'new-passphrase-5678',
      nextKdf,
      rotated.newEncryptedSymmetricKey,
    );
    expect(unwrapped.symmetricKey).toEqual(initial.symmetricKey);

    const fakeDto = {
      ...cipherPayload,
      id: 'cipher-1',
      organizationId: null,
      folderId: null,
      secureNote: null,
      card: null,
      identity: null,
      fields: null,
      passwordHistory: null,
      attachments: null,
      organizationUseTotp: false,
      edit: true,
      viewPassword: true,
      revisionDate: new Date().toISOString(),
      creationDate: new Date().toISOString(),
      deletedDate: null,
      collectionIds: [],
      object: 'cipherDetails',
    } as unknown as BwCipherDTO;
    const decrypted = await decryptBwLoginCipher(fakeDto, unwrapped.symmetricKey);
    expect(decrypted).toEqual(ITEM);
  });

  it('enforces fail-closed OTP forwarding gate (SPF+DKIM+DMARC pass and aligned sender)', () => {
    const base = {
      auth: {
        present: true,
        trusted: true,
        spf: 'pass' as const,
        dkim: 'pass' as const,
        dmarc: 'pass' as const,
      },
      trust: 'verified' as const,
      senderAlignment: 'aligned' as const,
      otp: { code: '123456', confidence: 90 },
    };
    expect(canForwardOtpMail(base)).toBe(true);
    expect(canForwardOtpMail({ ...base, senderAlignment: 'subdomain' })).toBe(true);
    expect(canForwardOtpMail({ ...base, senderAlignment: 'mismatch' })).toBe(false);
    expect(canForwardOtpMail({ ...base, auth: { ...base.auth, spf: 'fail' } })).toBe(false);
    expect(canForwardOtpMail({ ...base, auth: { ...base.auth, dkim: 'fail' } })).toBe(false);
    expect(canForwardOtpMail({ ...base, auth: { ...base.auth, dmarc: 'none' } })).toBe(false);
    expect(canForwardOtpMail({ ...base, auth: { ...base.auth, trusted: false } })).toBe(false);
    expect(canForwardOtpMail({ ...base, trust: 'dkim_only' })).toBe(false);
    expect(canForwardOtpMail({ ...base, trust: 'untrusted' })).toBe(false);
    expect(canForwardOtpMail({ ...base, otp: { code: '123456', confidence: 50 } })).toBe(false);
  });

  it('reconciles incremental vault deltas with upserts, tombstone deletions, and monotonic revisions', () => {
    const mk = (id: string, revision: number, iv: string) => ({
      id,
      identityId: 'id-1',
      kind: 'password' as const,
      revision,
      blob: { v: 1 as const, alg: 'AES-256-GCM' as const, iv, ciphertext: 'AAAAAAAAAAAAAAAAAAAAAAAA' },
      createdAt: '2026-12-01T00:00:00Z',
      updatedAt: '2026-12-01T00:00:00Z',
    }) as import('../src/types').VaultItemDTO;

    const initial = [mk('item-a', 1, 'AAAAAAAAAAAAAAAA'), mk('item-b', 2, 'BBBBBBBBBBBBBBBB')];
    const merged = reconcileVaultDelta(
      initial,
      2,
      {
        revision: 5,
        items: [mk('item-a', 4, 'CCCCCCCCCCCCCCCC'), mk('item-c', 5, 'DDDDDDDDDDDDDDDD')],
        deletedIds: ['item-b'],
      },
      (item) => item,
    );
    expect(merged.changed).toBe(true);
    expect(merged.revision).toBe(5);
    expect(merged.items.map((i) => i.id).sort()).toEqual(['item-a', 'item-c']);
    expect(merged.items.find((i) => i.id === 'item-a')?.blob.iv).toBe('CCCCCCCCCCCCCCCC');

    // Re-applying an empty delta at the same revision is a no-op
    const noop = reconcileVaultDelta(
      merged.items,
      merged.revision,
      { revision: 5, items: [], deletedIds: [] },
      (item) => item,
    );
    expect(noop.changed).toBe(false);
    expect(noop.revision).toBe(5);
    expect(noop.items).toHaveLength(2);
  });

  it('rejects wrong current passphrase before KDF migration and succeeds with verified passphrase (N1)', async () => {
    const accountId = 'acc-kdf-mig-1';
    const identityId = 'id-kdf-mig-1';
    const itemId = 'item-kdf-mig-1';
    const origin = 'https://example.org';
    const currentKdf = createVaultKdf(100_000);
    const currentKey = await deriveVaultKey('correct-master-passphrase', currentKdf);
    const currentCheck = await createVaultCheck(currentKey);
    const bridgeSecret = new Uint8Array(64).fill(0x5a);
    const plaintext = {
      label: 'Example',
      username: 'alice@example.org',
      password: 'saved-secret-password',
      url: origin,
    };

    // Single-character typo must fail fast before deriving new Argon2id key or re-encrypting
    await expect(
      prepareVaultKdfMigration({
        passphrase: 'correct-master-passphrasE',
        currentKdf,
        currentCheck,
        accountId,
        items: [{ id: itemId, identityId, origin, plaintext }],
        bridgeSymmetricKey: bridgeSecret,
        nextKdf: createArgon2idVaultKdf({ iterations: 1, memory: 16, parallelism: 1 }),
      }),
    ).rejects.toThrow('That master passphrase does not match your current vault passphrase.');

    // Verified current passphrase migrates cleanly and unlocks with the same passphrase
    const prepared = await prepareVaultKdfMigration({
      passphrase: 'correct-master-passphrase',
      currentKdf,
      currentCheck,
      accountId,
      items: [{ id: itemId, identityId, origin, plaintext }],
      bridgeSymmetricKey: bridgeSecret,
      nextKdf: createArgon2idVaultKdf({ iterations: 1, memory: 16, parallelism: 1 }),
    });
    expect(prepared.nextKdf.name).toBe('Argon2id');
    expect(prepared.items).toHaveLength(1);
    expect(prepared.bridgeKey).toBeTruthy();

    const reDerived = await deriveVaultKey('correct-master-passphrase', prepared.nextKdf);
    expect(await verifyVaultCheck(reDerived, prepared.nextCheck)).toBe(true);
    const wrongDerived = await deriveVaultKey('correct-master-passphrasE', prepared.nextKdf);
    expect(await verifyVaultCheck(wrongDerived, prepared.nextCheck)).toBe(false);

    const aad = vaultItemAadV2({ accountId, identityId, origin, itemId });
    expect(await decryptVaultItem(reDerived, prepared.items[0]!.blob, aad)).toEqual(plaintext);
    const unwrappedBridge = await unwrapRawSecret(
      reDerived,
      prepared.bridgeKey!,
      vaultBridgeAad(accountId),
    );
    expect(unwrappedBridge).toEqual(bridgeSecret);
  });
});
