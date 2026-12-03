import { describe, expect, it } from 'vitest';
import {
  BW_KDF_ARGON2ID,
  GATEWAY_SERVICE_PRESETS,
  bytesToBase64,
  bytesToHex,
  concatBytes,
  createBwInitialKeyMaterial,
  createVaultCheck,
  createVaultKdf,
  decryptVaultItemWithFallback,
  deriveVaultKey,
  detectApiKeyCandidates,
  encryptBwLoginCipherPayload,
  encryptVaultItem,
  errorMessage,
  escapeHtml,
  formatBytes,
  normalizeServiceOrigin,
  normalizeUserDomain,
  normalizeUserOrigin,
  randomBytes,
  reconcileStaleVaultItem,
  sealVaultItem,
  suggestCustomDomainFromEmail,
  unlockVaultMaterial,
  validateVaultBlob,
  validateVaultKdf,
  vaultBridgeAad,
  vaultItemAad,
  vaultItemAadV2,
  wrapRawSecret,
  type BwCipherDTO,
  type VaultItemPlaintext,
  type VaultKeyDTO,
} from '../src/index';

describe('shared SSOT primitives', () => {
  it('encodes hex and concatenates byte chunks cleanly', () => {
    expect(bytesToHex(new Uint8Array([0, 15, 16, 255]))).toBe('000f10ff');
    const joined = concatBytes(new Uint8Array([1, 2]), new Uint8Array([]), new Uint8Array([3, 4]));
    expect(Array.from(joined)).toEqual([1, 2, 3, 4]);
  });

  it('formats bytes, escapes HTML, and extracts unknown error messages', () => {
    expect(formatBytes(0)).toBe('0 B');
    expect(formatBytes(1536)).toBe('1.5 KB');
    expect(escapeHtml(`<a href="x">&'test'</a>`)).toBe('&lt;a href=&quot;x&quot;&gt;&amp;&#39;test&#39;&lt;/a&gt;');
    expect(errorMessage(new Error('boom'))).toBe('boom');
    expect(errorMessage('plain text')).toBe('plain text');
    expect(errorMessage(null, 'fallback')).toBe('fallback');
  });

  it('normalizes service worker origins strictly and rejects credentials or insecure remote hosts', () => {
    expect(normalizeServiceOrigin('clavis.example.com/setup?x=1')).toBe('https://clavis.example.com');
    expect(normalizeServiceOrigin('http://localhost:8787/api')).toBe('http://localhost:8787');
    expect(normalizeServiceOrigin('http://[::1]:8787/')).toBe('http://[::1]:8787');
    expect(normalizeServiceOrigin('http://app.localhost:3000')).toBe('http://app.localhost:3000');
    expect(() => normalizeServiceOrigin('http://clavis.example.com')).toThrow(/HTTPS/i);
    expect(() => normalizeServiceOrigin('https://user:pass@clavis.example.com')).toThrow(/credentials/i);
    expect(() => normalizeServiceOrigin('')).toThrow();
  });

  it('normalizes user site origins, email domains, and custom domain suggestions', () => {
    expect(normalizeUserOrigin('github.com/login?next=%2F')).toEqual({
      origin: 'https://github.com',
      site: 'github.com',
      suggestedLabel: 'Github',
      cleaned: true,
    });
    expect(normalizeUserDomain('https://Mail.Example.com/inbox')).toBe('mail.example.com');
    expect(normalizeUserDomain('alice@corp.example.com')).toBe('corp.example.com');
    expect(suggestCustomDomainFromEmail('alice@gmail.com')).toBeNull();
    expect(suggestCustomDomainFromEmail('alice@acme.dev')).toBe('acme.dev');
  });

  it('unifies Linear auth injection across presets and API key detector (bare Authorization header)', () => {
    const linearPreset = GATEWAY_SERVICE_PRESETS.find((p) => p.name === 'Linear');
    expect(linearPreset?.headerMode).toBe('header');
    expect(linearPreset?.headerName).toBe('Authorization');
    const detected = detectApiKeyCandidates('key: lin_api_abcdef1234567890abcdef123456');
    expect(detected).toHaveLength(1);
    expect(detected[0]?.provider).toBe('Linear');
    expect(detected[0]?.suggestedHeaderMode).toBe('header');
    expect(detected[0]?.suggestedHeaderName).toBe('Authorization');
  });

  it('validates KDF parameters and vault blobs consistently', async () => {
    const kdf = createVaultKdf(100_000);
    expect(() => validateVaultKdf(kdf)).not.toThrow();
    expect(() => validateVaultKdf({ ...kdf, iterations: 10 })).toThrow(/iterations/i);
    expect(() =>
      validateVaultKdf({ name: 'Argon2id', iterations: 3, memory: 15, parallelism: 4, salt: kdf.salt }),
    ).toThrow(/memory/i);
    expect(() => validateVaultKdf({ ...kdf, salt: bytesToBase64(randomBytes(8)) })).toThrow(/salt/i);

    const key = await deriveVaultKey('correct horse battery staple', kdf);
    const aad = vaultItemAadV2({
      accountId: 'acc-1',
      identityId: 'id-1',
      origin: 'https://example.com',
      itemId: 'item-1',
    });
    const blob = await encryptVaultItem(
      key,
      { label: 'Example', username: 'u', password: 'p' },
      aad,
      { aadVersion: 2 },
    );
    expect(() => validateVaultBlob(blob)).not.toThrow();
    expect(() => validateVaultBlob({ ...blob, iv: bytesToBase64(randomBytes(8)) })).toThrow(/IV/i);
    expect(() => validateVaultBlob({ ...blob, envelope: 'clv1:aes256gcm:aad2:bad.mismatch' })).toThrow();
  });

  it('unlocks vault material, decrypts v2/v1 fallback items, seals dual-write items, and reconciles mobile edits (N2/F3)', async () => {
    const passphrase = 'correct horse battery staple';
    const accountId = 'acc-001';
    const identityId = 'id-001';
    const origin = 'https://github.com';
    const kdf = createVaultKdf(100_000);
    const key = await deriveVaultKey(passphrase, kdf);
    const check = await createVaultCheck(key);
    const bwMat = await createBwInitialKeyMaterial('owner@example.com', passphrase, {
      kdf: BW_KDF_ARGON2ID,
      kdfIterations: 1,
      kdfMemory: 16,
      kdfParallelism: 1,
    });
    const wrappedBridge = await wrapRawSecret(key, bwMat.symmetricKey, vaultBridgeAad(accountId));
    const vaultKeyDto: VaultKeyDTO = {
      accountId,
      kdf,
      check,
      bridgeKey: wrappedBridge,
      createdAt: new Date().toISOString(),
    };

    const unlocked = await unlockVaultMaterial(passphrase, vaultKeyDto);
    expect(unlocked.accountId).toBe(accountId);
    expect(unlocked.bridgeSymmetricKey?.length).toBe(64);
    await expect(unlockVaultMaterial('wrong passphrase!!', vaultKeyDto)).rejects.toThrow(
      /does not unlock this vault/,
    );

    const plaintext: VaultItemPlaintext = {
      label: 'GitHub',
      username: 'gh@example.com',
      password: 'super-secret-password-1',
      url: origin,
    };

    // Dual-write seal + v2 fallback decrypt
    const sealed = await sealVaultItem({
      key: unlocked.key,
      plaintext,
      accountId,
      identityId,
      origin,
      itemId: 'item-v2',
      bridgeSymmetricKey: unlocked.bridgeSymmetricKey,
    });
    expect(sealed.syncCipher).not.toBeNull();
    const decryptedV2 = await decryptVaultItemWithFallback(
      unlocked.key,
      { id: 'item-v2', blob: sealed.blob },
      { accountId, identityId, origin },
    );
    expect(decryptedV2).toEqual(plaintext);

    // Legacy v1 AAD fallback decrypt
    const v1Blob = await encryptVaultItem(unlocked.key, plaintext, vaultItemAad(identityId, 'item-v1'));
    const decryptedV1 = await decryptVaultItemWithFallback(
      unlocked.key,
      { id: 'item-v1', blob: v1Blob },
      { accountId, identityId, origin },
    );
    expect(decryptedV1).toEqual(plaintext);

    // N2/F3 stale mobile cipher reconciliation
    const mobilePlain: VaultItemPlaintext = { ...plaintext, password: 'mobile-rotated-password-2' };
    const mobilePayload = await encryptBwLoginCipherPayload(mobilePlain, bwMat.symmetricKey, {
      id: 'item-v2',
      origin,
    });
    const syncCipher: BwCipherDTO = {
      object: 'cipher',
      id: 'item-v2',
      organizationId: null,
      folderId: null,
      type: mobilePayload.type,
      name: mobilePayload.name,
      notes: mobilePayload.notes,
      favorite: false,
      reprompt: 0,
      key: null,
      login: mobilePayload.login,
      secureNote: null,
      card: null,
      identity: null,
      sshKey: null,
      fields: null,
      passwordHistory: null,
      attachments: null,
      organizationUseTotp: false,
      edit: true,
      viewPassword: true,
      collectionIds: [],
      revisionDate: new Date().toISOString(),
      creationDate: new Date().toISOString(),
      deletedDate: null,
    };

    // Without bridge key -> fail-closed bridge_required
    const withoutBridge = await reconcileStaleVaultItem({
      key: unlocked.key,
      item: { id: 'item-v2', syncCipher },
      accountId,
      identityId,
      origin,
      bridgeSymmetricKey: null,
    });
    expect(withoutBridge.status).toBe('bridge_required');

    // With bridge key -> decrypts mobile edit and produces fresh AAD v2 native blob
    const reconciled = await reconcileStaleVaultItem({
      key: unlocked.key,
      item: { id: 'item-v2', syncCipher },
      accountId,
      identityId,
      origin,
      bridgeSymmetricKey: unlocked.bridgeSymmetricKey,
    });
    expect(reconciled.status).toBe('reconciled');
    if (reconciled.status === 'reconciled') {
      expect(reconciled.plaintext.password).toBe('mobile-rotated-password-2');
      const roundTripped = await decryptVaultItemWithFallback(
        unlocked.key,
        { id: 'item-v2', blob: reconciled.blob },
        { accountId, identityId, origin },
      );
      expect(roundTripped.password).toBe('mobile-rotated-password-2');
    }
  });
});
