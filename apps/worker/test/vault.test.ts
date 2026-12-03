import { runInDurableObject } from 'cloudflare:test';
import { beforeEach, describe, expect, it } from 'vitest';
import {
  BW_KDF_ARGON2ID,
  createArgon2idVaultKdf,
  createBwInitialKeyMaterial,
  createVaultCheck,
  createVaultKdf,
  decryptBwLoginCipher,
  decryptVaultItem,
  deriveVaultKey,
  encryptBwLoginCipherPayload,
  encryptVaultItem,
  vaultBridgeAad,
  vaultItemAad,
  vaultItemAadV2,
  verifyVaultCheck,
  wrapRawSecret,
  type BwSyncResponse,
  type BwTokenResponse,
  type VaultItemPlaintext,
} from '@clavis/shared';
import { SELF } from 'cloudflare:test';
import {
  TEST_EMAIL,
  TEST_ORIGIN,
  api,
  createIdentity,
  env,
  readJson,
  resetState,
  seedOwner,
} from './helpers';

const MASTER = 'a-very-long-master-passphrase';
const PLAINTEXT: VaultItemPlaintext = {
  label: 'GitHub',
  username: 'alice@example.com',
  password: 'V7x!qP2m#L9r',
  url: 'https://github.com',
  notes: 'private note',
};

beforeEach(async () => {
  await resetState();
});

describe('zero-knowledge vault API', () => {
  it('configures a vault key and verifies it client-side only', async () => {
    const { cookie } = await seedOwner();
    const kdf = createVaultKdf(100_000);
    const key = await deriveVaultKey(MASTER, kdf);
    const check = await createVaultCheck(key);

    const configured = await api('/api/v1/setup/vault', {
      method: 'POST',
      cookie,
      body: { kdf, check },
    });
    expect(configured.status).toBe(200);
    const configuredBody = await readJson<{ setup: { vaultConfigured: boolean } }>(configured);
    expect(configuredBody.setup.vaultConfigured).toBe(true);

    const fetched = await api('/api/v1/vault/key', { cookie });
    expect(fetched.status).toBe(200);
    const keyBody = await readJson<{ kdf: typeof kdf; check: typeof check }>(fetched);
    expect(keyBody.kdf).toEqual(kdf);
    const derived = await deriveVaultKey(MASTER, keyBody.kdf);
    expect(await verifyVaultCheck(derived, keyBody.check)).toBe(true);
    const wrong = await deriveVaultKey('not-the-master-passphrase', keyBody.kdf);
    expect(await verifyVaultCheck(wrong, keyBody.check)).toBe(false);
  });

  it('stores, lists, updates, and deletes opaque ciphertext', async () => {
    const { cookie } = await seedOwner();
    const identity = await createIdentity(cookie);
    const kdf = createVaultKdf(100_000);
    const key = await deriveVaultKey(MASTER, kdf);
    const itemId = crypto.randomUUID();
    const aad = vaultItemAad(identity.id, itemId);
    const blob = await encryptVaultItem(key, PLAINTEXT, aad);

    const created = await api('/api/v1/vault', {
      method: 'POST',
      cookie,
      body: { identityId: identity.id, id: itemId, kind: 'password', blob },
    });
    expect(created.status).toBe(201);
    const createdBody = await readJson<{ item: { blob: typeof blob; id: string }; count: number }>(
      created,
    );
    expect(createdBody.count).toBe(1);
    expect(createdBody.item.id).toBe(itemId);
    expect(createdBody.item.blob).toEqual(blob);

    const identityResponse = await api(`/api/v1/identities/${identity.id}`, { cookie });
    expect((await readJson<{ vaultItemCount: number }>(identityResponse)).vaultItemCount).toBe(1);

    const storedRows = await runInDurableObject(
      env.VAULT.get(env.VAULT.idFromName('owner')),
      (_instance, state) =>
        state.storage.sql
          .exec('SELECT id, kind, blob_json FROM native_vault_items WHERE identity_id = ?', identity.id)
          .toArray() as Array<{
          id: string;
          kind: string;
          blob_json: string;
        }>,
    );
    expect(storedRows).toHaveLength(1);
    const stored = storedRows[0].blob_json;
    expect(stored).not.toContain(PLAINTEXT.password);
    expect(stored).not.toContain(PLAINTEXT.username);
    expect(stored).not.toContain(PLAINTEXT.label);
    expect(stored).not.toContain(PLAINTEXT.notes);
    expect(storedRows[0].kind).toBe('password');

    const list = await api(`/api/v1/vault?identityId=${identity.id}`, { cookie });
    const listBody = await readJson<{
      items: Array<{ id: string; revision: number; blob: typeof blob }>;
    }>(list);
    expect(listBody.items).toHaveLength(1);
    expect(listBody.items[0].blob).toEqual(blob);

    const updatedPlaintext = { ...PLAINTEXT, password: 'rotated-password-9Z!' };
    const updatedBlob = await encryptVaultItem(key, updatedPlaintext, aad);

    // Fail-closed: missing baseRevision is rejected with 409 precondition_required
    const missingPrecondUpdate = await api(`/api/v1/vault/${itemId}`, {
      method: 'PATCH',
      cookie,
      body: { identityId: identity.id, blob: updatedBlob },
    });
    expect(missingPrecondUpdate.status).toBe(409);

    const updated = await api(`/api/v1/vault/${itemId}`, {
      method: 'PATCH',
      cookie,
      body: {
        identityId: identity.id,
        blob: updatedBlob,
        baseRevision: listBody.items[0].revision,
      },
    });
    expect(updated.status).toBe(200);
    const updatedBody = await readJson<{ item: { revision: number } }>(updated);

    // Fail-closed: stale baseRevision on update is rejected with 409 revision_conflict
    // and preserves structured conflict details (currentRevision + currentItem)
    const staleUpdate = await api(`/api/v1/vault/${itemId}`, {
      method: 'PATCH',
      cookie,
      body: {
        identityId: identity.id,
        blob: updatedBlob,
        baseRevision: listBody.items[0].revision,
      },
    });
    expect(staleUpdate.status).toBe(409);
    const staleBody = await readJson<{
      error: {
        code: string;
        details?: { currentRevision?: number; currentItem?: { id: string; revision: number } };
      };
    }>(staleUpdate);
    expect(staleBody.error.code).toBe('revision_conflict');
    expect(staleBody.error.details?.currentRevision).toBe(updatedBody.item.revision);
    expect(staleBody.error.details?.currentItem?.id).toBe(itemId);

    // Updating identity label must preserve authoritative vaultItemCount from AccountDO
    const renamed = await readJson<{ label: string; vaultItemCount: number }>(
      await api(`/api/v1/identities/${identity.id}`, {
        method: 'PATCH',
        cookie,
        body: { label: 'GitHub Vault Renamed' },
      }),
    );
    expect(renamed.label).toBe('GitHub Vault Renamed');
    expect(renamed.vaultItemCount).toBe(1);

    // Fail-closed: missing baseRevision on delete is rejected with 409
    const missingPrecondDelete = await api(`/api/v1/vault/${itemId}?identityId=${identity.id}`, {
      method: 'DELETE',
      cookie,
    });
    expect(missingPrecondDelete.status).toBe(409);

    // Fail-closed: stale baseRevision on delete is rejected with 409
    const staleDelete = await api(
      `/api/v1/vault/${itemId}?identityId=${identity.id}&baseRevision=${listBody.items[0].revision}`,
      {
        method: 'DELETE',
        cookie,
      },
    );
    expect(staleDelete.status).toBe(409);

    const deleted = await api(
      `/api/v1/vault/${itemId}?identityId=${identity.id}&baseRevision=${updatedBody.item.revision}`,
      {
        method: 'DELETE',
        cookie,
      },
    );
    expect(deleted.status).toBe(200);
    expect((await readJson<{ count: number }>(deleted)).count).toBe(0);

    // Reconnect delta catch-up without another triggering write returns the tombstone deletion
    const deltaAfterDelete = await readJson<{
      revision: number;
      items: unknown[];
      deletedIds: string[];
    }>(
      await api(
        `/api/v1/vault/delta?identityId=${identity.id}&since=${updatedBody.item.revision}`,
        { cookie },
      ),
    );
    expect(deltaAfterDelete.deletedIds).toContain(itemId);
    expect(deltaAfterDelete.items).toHaveLength(0);

    const after = await api(`/api/v1/vault?identityId=${identity.id}`, { cookie });
    expect((await readJson<{ items: unknown[] }>(after)).items).toHaveLength(0);
  });

  it('isolates vault items per identity', async () => {
    const { cookie } = await seedOwner();
    const first = await createIdentity(cookie, 'https://github.com');
    const second = await createIdentity(cookie, 'https://gitlab.com');
    const key = await deriveVaultKey(MASTER, createVaultKdf(100_000));
    const itemId = crypto.randomUUID();
    const blob = await encryptVaultItem(
      key,
      PLAINTEXT,
      vaultItemAad(first.id, itemId),
    );

    await api('/api/v1/vault', {
      method: 'POST',
      cookie,
      body: { identityId: first.id, id: itemId, kind: 'password', blob },
    });

    const secondList = await api(`/api/v1/vault?identityId=${second.id}`, { cookie });
    expect((await readJson<{ items: unknown[] }>(secondList)).items).toHaveLength(0);

    const crossUpdate = await api(`/api/v1/vault/${itemId}`, {
      method: 'PATCH',
      cookie,
      body: { identityId: second.id, blob },
    });
    expect(crossUpdate.status).toBe(404);
  });

  it('rejects malformed or oversized blobs and duplicate ids', async () => {
    const { cookie } = await seedOwner();
    const identity = await createIdentity(cookie);
    const key = await deriveVaultKey(MASTER, createVaultKdf(100_000));
    const itemId = crypto.randomUUID();
    const blob = await encryptVaultItem(key, PLAINTEXT, vaultItemAad(identity.id, itemId));

    const shortIv = await api('/api/v1/vault', {
      method: 'POST',
      cookie,
      body: {
        identityId: identity.id,
        id: crypto.randomUUID(),
        kind: 'password',
        blob: { ...blob, iv: 'AAAA' },
      },
    });
    expect(shortIv.status).toBe(400);

    const shortCiphertext = await api('/api/v1/vault', {
      method: 'POST',
      cookie,
      body: {
        identityId: identity.id,
        id: crypto.randomUUID(),
        kind: 'password',
        blob: { ...blob, ciphertext: 'AAAA' },
      },
    });
    expect(shortCiphertext.status).toBe(400);

    await api('/api/v1/vault', {
      method: 'POST',
      cookie,
      body: { identityId: identity.id, id: itemId, kind: 'password', blob },
    });
    const duplicate = await api('/api/v1/vault', {
      method: 'POST',
      cookie,
      body: { identityId: identity.id, id: itemId, kind: 'password', blob },
    });
    expect(duplicate.status).toBe(409);
  });

  it('requires authentication and a valid identity', async () => {
    const { cookie } = await seedOwner();
    const identity = await createIdentity(cookie);
    const unauthenticated = await api(`/api/v1/vault?identityId=${identity.id}`);
    expect(unauthenticated.status).toBe(401);
    const missing = await api(`/api/v1/vault?identityId=${crypto.randomUUID()}`, { cookie });
    expect(missing.status).toBe(404);
  });

  it('atomically migrates vault KDF from PBKDF2 to Argon2id and dual-writes Bitwarden sync ciphers', async () => {
    const { cookie } = await seedOwner();
    const identity = await createIdentity(cookie, 'https://github.com', 'GitHub');

    // Configure initial PBKDF2 vault
    const oldKdf = createVaultKdf(100_000);
    const oldKey = await deriveVaultKey(MASTER, oldKdf);
    const oldCheck = await createVaultCheck(oldKey);
    expect(
      (await api('/api/v1/setup/vault', { method: 'POST', cookie, body: { kdf: oldKdf, check: oldCheck } }))
        .status,
    ).toBe(200);

    const keyResp = await readJson<{ accountId: string }>(await api('/api/v1/vault/key', { cookie }));
    expect(keyResp.accountId).toBeTruthy();

    // Configure Bitwarden mobile sync with bridge key wrapped under Clavis vault key
    const bwKdf = { kdf: BW_KDF_ARGON2ID, kdfIterations: 1, kdfMemory: 16, kdfParallelism: 1 };
    const bwMat = await createBwInitialKeyMaterial(TEST_EMAIL, 'bw-sync-master-pass', bwKdf);
    const bridgeKey = await wrapRawSecret(
      oldKey,
      bwMat.symmetricKey,
      vaultBridgeAad(keyResp.accountId),
    );
    expect(
      (
        await api('/api/v1/bitwarden/configure', {
          method: 'POST',
          cookie,
          body: {
            email: TEST_EMAIL,
            name: 'Clavis Owner',
            masterPasswordHash: bwMat.masterPasswordHash,
            key: bwMat.encryptedSymmetricKey,
            ...bwKdf,
            bridgeKey,
          },
        })
      ).status,
    ).toBe(200);

    // Dual-write a native vault item + Bitwarden syncCipher in one VaultDO transaction
    const itemId = crypto.randomUUID();
    const aadV2 = vaultItemAadV2({
      accountId: keyResp.accountId,
      identityId: identity.id,
      origin: identity.origin,
      itemId,
    });
    const oldBlob = await encryptVaultItem(oldKey, PLAINTEXT, aadV2, { aadVersion: 2 });
    const syncCipher = await encryptBwLoginCipherPayload(PLAINTEXT, bwMat.symmetricKey, {
      id: itemId,
      origin: identity.origin,
    });
    const createdRes = await api('/api/v1/vault', {
      method: 'POST',
      cookie,
      body: { identityId: identity.id, id: itemId, kind: 'password', blob: oldBlob, syncCipher },
    });
    expect(createdRes.status).toBe(201);
    const created = await readJson<{ item: { revision: number } }>(createdRes);

    // Verify mobile Bitwarden client sees the dual-written cipher via /api/sync
    const tokenRes = await SELF.fetch(`${TEST_ORIGIN}/identity/connect/token`, {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        grant_type: 'password',
        username: TEST_EMAIL,
        password: bwMat.masterPasswordHash,
        deviceIdentifier: 'iphone-dual-write',
        deviceName: 'iPhone',
      }).toString(),
    });
    expect(tokenRes.status).toBe(200);
    const bwToken = await readJson<BwTokenResponse>(tokenRes);
    const syncRes = await api('/api/sync', { bearer: bwToken.access_token, origin: null });
    expect(syncRes.status).toBe(200);
    const syncBody = await readJson<BwSyncResponse>(syncRes);
    expect(syncBody.ciphers).toHaveLength(1);
    expect(syncBody.ciphers[0]!.id).toBe(itemId);
    const mobileDecrypted = await decryptBwLoginCipher(syncBody.ciphers[0]!, bwMat.symmetricKey);
    expect(mobileDecrypted).toEqual(PLAINTEXT);

    // Atomic KDF migration: stale expectedRevision returns 409
    const newKdf = createArgon2idVaultKdf({ iterations: 1, memory: 16, parallelism: 1 });
    const newKey = await deriveVaultKey(MASTER, newKdf);
    const newCheck = await createVaultCheck(newKey);
    const newBlob = await encryptVaultItem(newKey, PLAINTEXT, aadV2, { aadVersion: 2 });
    const newBridge = await wrapRawSecret(
      newKey,
      bwMat.symmetricKey,
      vaultBridgeAad(keyResp.accountId),
    );

    const staleMigrate = await api('/api/v1/vault/migrate-kdf', {
      method: 'POST',
      cookie,
      body: {
        kdf: newKdf,
        check: newCheck,
        expectedRevision: created.item.revision - 1,
        items: [{ id: itemId, blob: newBlob }],
        bridgeKey: newBridge,
      },
    });
    expect(staleMigrate.status).toBe(409);

    // Exact expectedRevision succeeds atomically
    const okMigrate = await api('/api/v1/vault/migrate-kdf', {
      method: 'POST',
      cookie,
      body: {
        kdf: newKdf,
        check: newCheck,
        expectedRevision: created.item.revision,
        items: [{ id: itemId, blob: newBlob }],
        bridgeKey: newBridge,
      },
    });
    expect(okMigrate.status).toBe(200);

    const fetchedKey = await readJson<{ kdf: typeof newKdf; check: typeof newCheck }>(
      await api('/api/v1/vault/key', { cookie }),
    );
    expect(fetchedKey.kdf.name).toBe('Argon2id');
    expect(await verifyVaultCheck(newKey, fetchedKey.check)).toBe(true);

    const listAfter = await readJson<{ items: Array<{ blob: typeof newBlob }> }>(
      await api(`/api/v1/vault?identityId=${identity.id}`, { cookie }),
    );
    expect(await decryptVaultItem(newKey, listAfter.items[0]!.blob, aadV2)).toEqual(PLAINTEXT);
  });

  it('keeps KDF migration atomic on failure (F1), rejects duplicate migration IDs (F4), and imports legacy IdentityDO items idempotently (F2)', async () => {
    const { cookie } = await seedOwner();
    const identity = await createIdentity(cookie, 'https://legacy-upgrade.example');

    // Simulate a real v0.1.0 deployment: vault key only in AccountDO, items only in IdentityDO.
    const legacyKdf = createVaultKdf(100_000);
    const oldKey = await deriveVaultKey(MASTER, legacyKdf);
    const legacyCheck = await createVaultCheck(oldKey);
    const accountStub = env.ACCOUNT.get(env.ACCOUNT.idFromName('owner'));
    expect(
      (
        await accountStub.fetch('https://do/vault-key', {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ kdf: legacyKdf, check: legacyCheck }),
        })
      ).status,
    ).toBe(200);

    const keyResp = await readJson<{
      accountId: string;
      kdf: ReturnType<typeof createVaultKdf>;
      check: Awaited<ReturnType<typeof createVaultCheck>>;
    }>(await api('/api/v1/vault/key', { cookie }));
    expect(keyResp.kdf.salt).toBe(legacyKdf.salt);

    // F2: Seed a legacy v0.1.0 item (v1 AAD) and a legacy tombstone directly into IdentityDO
    const legacyItemId = crypto.randomUUID();
    const legacyDeletedId = crypto.randomUUID();
    const legacyAad = vaultItemAad(identity.id, legacyItemId);
    const legacyBlob = await encryptVaultItem(oldKey, PLAINTEXT, legacyAad);
    const deletedBlob = await encryptVaultItem(
      oldKey,
      { ...PLAINTEXT, label: 'Deleted Legacy' },
      vaultItemAad(identity.id, legacyDeletedId),
    );
    const identityStub = env.IDENTITY.get(env.IDENTITY.idFromName(identity.id));
    expect(
      (
        await identityStub.fetch('https://do/vault', {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ id: legacyItemId, kind: 'password', blob: legacyBlob }),
        })
      ).status,
    ).toBe(201);
    expect(
      (
        await identityStub.fetch('https://do/vault', {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ id: legacyDeletedId, kind: 'password', blob: deletedBlob }),
        })
      ).status,
    ).toBe(201);
    expect(
      (await identityStub.fetch(`https://do/vault/${legacyDeletedId}`, { method: 'DELETE' })).status,
    ).toBe(200);

    // Public list & delta immediately import and expose legacy item + tombstone
    const listed = await readJson<{
      items: Array<{ id: string; revision: number; blob: typeof legacyBlob }>;
      revision: number;
    }>(await api(`/api/v1/vault?identityId=${identity.id}`, { cookie }));
    expect(listed.items).toHaveLength(1);
    expect(listed.items[0]!.id).toBe(legacyItemId);
    expect(await decryptVaultItem(oldKey, listed.items[0]!.blob, legacyAad)).toEqual(PLAINTEXT);

    const delta0 = await readJson<{
      revision: number;
      items: Array<{ id: string }>;
      deletedIds: string[];
    }>(await api(`/api/v1/vault/delta?identityId=${identity.id}&since=0`, { cookie }));
    expect(delta0.items.map((i) => i.id)).toEqual([legacyItemId]);
    expect(delta0.deletedIds).toContain(legacyDeletedId);

    // Repeated read is idempotent (no duplicate items, no extra revision bump)
    const listedAgain = await readJson<{ items: Array<{ id: string }>; revision: number }>(
      await api(`/api/v1/vault?identityId=${identity.id}`, { cookie }),
    );
    expect(listedAgain.items).toHaveLength(1);
    expect(listedAgain.revision).toBe(listed.revision);

    // Add a second item B so we have {A, B}
    const itemBId = crypto.randomUUID();
    const itemBAad = vaultItemAadV2({
      accountId: keyResp.accountId,
      identityId: identity.id,
      origin: identity.origin,
      itemId: itemBId,
    });
    const itemBBlob = await encryptVaultItem(
      oldKey,
      { ...PLAINTEXT, label: 'Item B', password: 'rotated-password-9Z!' },
      itemBAad,
      { aadVersion: 2 },
    );
    const createdB = await readJson<{ item: { id: string; revision: number } }>(
      await api('/api/v1/vault', {
        method: 'POST',
        cookie,
        body: { identityId: identity.id, id: itemBId, kind: 'password', blob: itemBBlob },
      }),
    );

    // F4: Duplicate migration IDs [A, A] must be rejected with 400 duplicate_migration_id
    const newKdf = createArgon2idVaultKdf({ iterations: 1, memory: 16, parallelism: 1 });
    const newKey = await deriveVaultKey(MASTER, newKdf);
    const newCheck = await createVaultCheck(newKey);
    const newLegacyBlob = await encryptVaultItem(newKey, PLAINTEXT, legacyAad);
    const newItemBBlob = await encryptVaultItem(
      newKey,
      { ...PLAINTEXT, label: 'Item B', password: 'rotated-password-9Z!' },
      itemBAad,
      { aadVersion: 2 },
    );

    const dupMigrate = await api('/api/v1/vault/migrate-kdf', {
      method: 'POST',
      cookie,
      body: {
        kdf: newKdf,
        check: newCheck,
        expectedRevision: createdB.item.revision,
        items: [
          { id: legacyItemId, blob: newLegacyBlob },
          { id: legacyItemId, blob: newLegacyBlob },
        ],
      },
    });
    expect(dupMigrate.status).toBe(400);

    // F1: Verify failure left BOTH KDF metadata and both items cleanly on the OLD key
    const keyAfterFailed = await readJson<{ kdf: typeof keyResp.kdf; check: typeof newCheck }>(
      await api('/api/v1/vault/key', { cookie }),
    );
    expect(keyAfterFailed.kdf.salt).toBe(keyResp.kdf.salt);
    expect(await verifyVaultCheck(oldKey, keyAfterFailed.check)).toBe(true);
    const itemsAfterFailed = await readJson<{
      items: Array<{ id: string; blob: typeof legacyBlob }>;
    }>(await api(`/api/v1/vault?identityId=${identity.id}`, { cookie }));
    const aAfterFail = itemsAfterFailed.items.find((i) => i.id === legacyItemId)!;
    const bAfterFail = itemsAfterFailed.items.find((i) => i.id === itemBId)!;
    expect(await decryptVaultItem(oldKey, aAfterFail.blob, legacyAad)).toEqual(PLAINTEXT);
    expect((await decryptVaultItem(oldKey, bAfterFail.blob, itemBAad)).label).toBe('Item B');

    // Now submit valid unique complete set [A, B] -> commits atomically in VaultDO
    const validMigrate = await api('/api/v1/vault/migrate-kdf', {
      method: 'POST',
      cookie,
      body: {
        kdf: newKdf,
        check: newCheck,
        expectedRevision: createdB.item.revision,
        items: [
          { id: legacyItemId, blob: newLegacyBlob },
          { id: itemBId, blob: newItemBBlob },
        ],
      },
    });
    expect(validMigrate.status).toBe(200);

    // F1: Verify AccountDO was never touched during migrate-kdf (still holds legacy salt),
    // proving a mid-flight AccountDO outage cannot split ciphertext from KDF metadata;
    // GET /vault/key and GET /vault read authoritatively from VaultDO's single transaction.
    const rawAccountKey = await readJson<{ kdf: typeof legacyKdf }>(
      await accountStub.fetch('https://do/vault-key'),
    );
    expect(rawAccountKey.kdf.salt).toBe(legacyKdf.salt);

    const keyAfterOk = await readJson<{ kdf: typeof newKdf; check: typeof newCheck }>(
      await api('/api/v1/vault/key', { cookie }),
    );
    expect(keyAfterOk.kdf.name).toBe('Argon2id');
    expect(keyAfterOk.kdf.salt).toBe(newKdf.salt);
    expect(await verifyVaultCheck(newKey, keyAfterOk.check)).toBe(true);
    const itemsAfterOk = await readJson<{
      items: Array<{ id: string; blob: typeof legacyBlob }>;
    }>(await api(`/api/v1/vault?identityId=${identity.id}`, { cookie }));
    expect(
      await decryptVaultItem(
        newKey,
        itemsAfterOk.items.find((i) => i.id === legacyItemId)!.blob,
        legacyAad,
      ),
    ).toEqual(PLAINTEXT);
    expect(
      (
        await decryptVaultItem(
          newKey,
          itemsAfterOk.items.find((i) => i.id === itemBId)!.blob,
          itemBAad,
        )
      ).label,
    ).toBe('Item B');
  });
});
