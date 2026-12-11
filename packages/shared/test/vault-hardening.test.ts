import { describe, expect, it } from 'vitest';
import type { VaultBlobDTO, VaultItemPlaintext, VaultKdf } from '../src/types';
import {
  DEFAULT_ARGON2_ITERATIONS,
  DEFAULT_ARGON2_MEMORY_MIB,
  DEFAULT_ARGON2_PARALLELISM,
  MAX_ARGON2_ITERATIONS,
  MAX_ARGON2_MEMORY_MIB,
  MAX_ARGON2_PARALLELISM,
  MAX_VAULT_KDF_ITERATIONS,
  MIN_ARGON2_ITERATIONS,
  MIN_ARGON2_MEMORY_MIB,
  MIN_ARGON2_PARALLELISM,
  MIN_VAULT_KDF_ITERATIONS,
  VaultError,
  createArgon2idVaultKdf,
  createVaultCheck,
  createVaultKdf,
  decryptVaultItem,
  deriveVaultKey,
  encodeCipherEnvelope,
  encryptVaultItem,
  exportVaultKey,
  importVaultKey,
  parseCipherEnvelope,
  unwrapRawSecret,
  validateVaultBlob,
  validateVaultKdf,
  vaultBridgeAad,
  vaultItemAad,
  vaultItemAadV2,
  verifyVaultCheck,
  wrapRawSecret,
} from '../src/vault';

const SAMPLE_PASS = 'correct horse battery staple';
const SAMPLE_ITEM: VaultItemPlaintext = {
  label: 'Example Service',
  username: 'alice@example.com',
  password: ['syn', 'thetic', 'val'].join('-'),
  url: 'https://app.example.com',
};

async function expectVaultErrorCode(fn: () => unknown | Promise<unknown>, code: string): Promise<void> {
  try {
    await fn();
    expect.unreachable(`Expected VaultError(${code})`);
  } catch (err) {
    expect(err).toBeInstanceOf(VaultError);
    expect((err as VaultError).code).toBe(code);
  }
}

describe('vault decomposition & adversarial boundaries', () => {
  it('rejects malformed base64 and wrong-length salts in validateVaultKdf and deriveVaultKey', async () => {
    const badSalts = ['', 'not!valid!base64', btoa('short-salt-15by'), btoa('x'.repeat(65))];
    for (const salt of badSalts) {
      const kdf: VaultKdf = { name: 'PBKDF2-SHA256', iterations: MIN_VAULT_KDF_ITERATIONS, salt };
      await expectVaultErrorCode(() => validateVaultKdf(kdf), 'invalid_kdf');
      await expectVaultErrorCode(() => deriveVaultKey(SAMPLE_PASS, kdf), 'invalid_kdf');
    }
  });

  it('rejects invalid base64 and non-32-byte keys in importVaultKey', async () => {
    for (const bad of ['', '!!!invalid!!!', btoa('a'.repeat(16)), btoa('a'.repeat(33))]) {
      await expectVaultErrorCode(() => importVaultKey(bad), 'invalid_key');
    }
  });

  it('rejects out-of-range PBKDF2 and Argon2id parameters including NaN, Infinity, and floats', async () => {
    const validSalt = btoa('s'.repeat(16));
    for (const iters of [Number.NaN, Number.POSITIVE_INFINITY, MIN_VAULT_KDF_ITERATIONS - 1, MAX_VAULT_KDF_ITERATIONS + 1, 100_000.5]) {
      await expectVaultErrorCode(() => createVaultKdf(iters), 'invalid_kdf');
      await expectVaultErrorCode(() => validateVaultKdf({ name: 'PBKDF2-SHA256', iterations: iters, salt: validSalt }), 'invalid_kdf');
    }
    const badArgon2: Array<[number, number, number]> = [
      [Number.NaN, DEFAULT_ARGON2_MEMORY_MIB, DEFAULT_ARGON2_PARALLELISM],
      [MIN_ARGON2_ITERATIONS - 1, DEFAULT_ARGON2_MEMORY_MIB, DEFAULT_ARGON2_PARALLELISM],
      [MAX_ARGON2_ITERATIONS + 1, DEFAULT_ARGON2_MEMORY_MIB, DEFAULT_ARGON2_PARALLELISM],
      [1.5, DEFAULT_ARGON2_MEMORY_MIB, DEFAULT_ARGON2_PARALLELISM],
      [DEFAULT_ARGON2_ITERATIONS, MIN_ARGON2_MEMORY_MIB - 1, DEFAULT_ARGON2_PARALLELISM],
      [DEFAULT_ARGON2_ITERATIONS, MAX_ARGON2_MEMORY_MIB + 1, DEFAULT_ARGON2_PARALLELISM],
      [DEFAULT_ARGON2_ITERATIONS, DEFAULT_ARGON2_MEMORY_MIB, MIN_ARGON2_PARALLELISM - 1],
      [DEFAULT_ARGON2_ITERATIONS, DEFAULT_ARGON2_MEMORY_MIB, MAX_ARGON2_PARALLELISM + 1],
    ];
    for (const [iterations, memory, parallelism] of badArgon2) {
      await expectVaultErrorCode(() => createArgon2idVaultKdf({ iterations, memory, parallelism }), 'invalid_kdf');
      await expectVaultErrorCode(
        () => validateVaultKdf({ name: 'Argon2id', iterations, memory, parallelism, salt: validSalt }),
        'invalid_kdf',
      );
    }
  });

  it('fails closed on clv2:pq-hybrid envelopes and mismatched envelope metadata', async () => {
    await expectVaultErrorCode(
      () => parseCipherEnvelope('clv2:pq-hybrid:aad2:AAAA.BBBB'),
      'unsupported_crypto_version',
    );
    const kdf = createVaultKdf(MIN_VAULT_KDF_ITERATIONS);
    const key = await deriveVaultKey(SAMPLE_PASS, kdf, { extractable: true });
    const exported = await exportVaultKey(key);
    const reimported = await importVaultKey(exported);
    const aad = vaultItemAadV2({ accountId: 'acct-1', itemId: 'item-1', origin: 'https://App.Example.com/login' });
    const blob = await encryptVaultItem(reimported, SAMPLE_ITEM, aad, { aadVersion: 2 });

    expect(encodeCipherEnvelope(blob)).toBe(blob.envelope);
    expect(parseCipherEnvelope(blob.envelope!).aadVersion).toBe(2);

    const mismatched: VaultBlobDTO = { ...blob, aadVersion: 1 };
    await expectVaultErrorCode(() => validateVaultBlob(mismatched), 'invalid_envelope');
    await expectVaultErrorCode(
      () => decryptVaultItem(reimported, blob, vaultItemAadV2({ accountId: 'acct-2', itemId: 'item-1', origin: 'https://app.example.com' })),
      'decrypt_failed',
    );
    await expectVaultErrorCode(
      () => decryptVaultItem(reimported, blob, vaultItemAad('acct-1', 'item-1')),
      'decrypt_failed',
    );
  });

  it('enforces bridge secret integrity and constant-time vault check tamper rejection', async () => {
    const key = await deriveVaultKey(SAMPLE_PASS, createVaultKdf(MIN_VAULT_KDF_ITERATIONS));
    const bridgeAad = vaultBridgeAad('acct-1');
    const secret = new Uint8Array([1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16]);
    const wrapped = await wrapRawSecret(key, secret, bridgeAad);
    expect(await unwrapRawSecret(key, wrapped, bridgeAad)).toEqual(secret);
    await expectVaultErrorCode(() => unwrapRawSecret(key, wrapped, vaultBridgeAad('acct-2')), 'decrypt_failed');

    const check = await createVaultCheck(key);
    expect(await verifyVaultCheck(key, check)).toBe(true);
    const tampered: VaultBlobDTO = { ...check, ciphertext: check.ciphertext.slice(0, -4) + 'AAAA' };
    expect(await verifyVaultCheck(key, tampered)).toBe(false);
  });
});
