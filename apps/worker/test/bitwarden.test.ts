import { beforeEach, describe, expect, it } from 'vitest';
import { SELF } from 'cloudflare:test';
import {
  BW_CIPHER_TYPE_LOGIN,
  BW_KDF_ARGON2ID,
  createBwInitialKeyMaterial,
  createVaultCheck,
  createVaultKdf,
  decryptBwLoginCipher,
  decryptBwString,
  deriveVaultKey,
  encryptBwLoginCipherPayload,
  encryptBwString,
  encryptVaultItem,
  vaultBridgeAad,
  vaultItemAadV2,
  wrapRawSecret,
  type BitwardenStatusDTO,
  type BwCipherDTO,
  type BwFolderDTO,
  type BwPreloginResponse,
  type BwSyncResponse,
  type BwTokenResponse,
  type VaultItemDTO,
  type VaultSyncDeltaDTO,
} from '@clavis/shared';
import {
  TEST_EMAIL,
  TEST_ORIGIN,
  api,
  buildEmail,
  createIdentity,
  deliverEmail,
  readJson,
  resetState,
  seedOwner,
} from './helpers';

const CIPHER_STR_1 = '2.AAAAAAAAAAAAAAAAAAAAAA==|BBBBBBBBBBBBBBBBBBBBBB==|CCCCCCCCCCCCCCCCCCCCCC==';
const CIPHER_STR_2 = '2.DDDDDDDDDDDDDDDDDDDDDD==|EEEEEEEEEEEEEEEEEEEEEE==|FFFFFFFFFFFFFFFFFFFFFF==';
const MASTER_HASH = 'dGVzdC1tYXN0ZXItcGFzc3dvcmQtaGFzaC12YWx1ZQ==';

async function configureBitwarden(cookie: string) {
  const res = await api('/api/v1/bitwarden/configure', {
    method: 'POST',
    cookie,
    body: {
      email: TEST_EMAIL,
      name: 'Clavis Owner',
      masterPasswordHash: MASTER_HASH,
      key: CIPHER_STR_1,
      kdf: BW_KDF_ARGON2ID,
      kdfIterations: 3,
      kdfMemory: 64,
      kdfParallelism: 4,
    },
  });
  expect(res.status).toBe(200);
  return readJson<BitwardenStatusDTO>(res);
}

async function bitwardenLogin(password = MASTER_HASH) {
  const params = new URLSearchParams({
    grant_type: 'password',
    username: TEST_EMAIL,
    password,
    deviceIdentifier: 'ios-device-001',
    deviceName: 'iPhone 16 Pro',
  });
  return SELF.fetch(`${TEST_ORIGIN}/identity/connect/token`, {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: params.toString(),
  });
}

describe('Bitwarden-compatible sync protocol (VaultDO)', () => {
  beforeEach(async () => {
    await resetState();
  });

  it('configures Argon2id KDF metadata, serves prelogin, issues & refreshes JWTs, and enforces token isolation', async () => {
    const { cookie } = await seedOwner();

    // Plaintext symmetric key is rejected
    const badCfg = await api('/api/v1/bitwarden/configure', {
      method: 'POST',
      cookie,
      body: {
        email: TEST_EMAIL,
        masterPasswordHash: MASTER_HASH,
        key: 'not-a-cipher-string',
        kdf: BW_KDF_ARGON2ID,
        kdfIterations: 3,
        kdfMemory: 64,
        kdfParallelism: 4,
      },
    });
    expect(badCfg.status).toBe(400);

    const status = await configureBitwarden(cookie);
    expect(status.configured).toBe(true);
    expect(status.kdf).toBe(BW_KDF_ARGON2ID);
    expect(status.kdfMemory).toBe(64);

    // Prelogin works without Origin header (native mobile client)
    const preloginRes = await SELF.fetch(`${TEST_ORIGIN}/identity/accounts/prelogin`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ email: TEST_EMAIL }),
    });
    expect(preloginRes.status).toBe(200);
    const prelogin = await readJson<BwPreloginResponse>(preloginRes);
    expect(prelogin).toEqual({
      kdf: BW_KDF_ARGON2ID,
      kdfIterations: 3,
      kdfMemory: 64,
      kdfParallelism: 4,
    });

    // Wrong password hash is rejected
    const badLogin = await bitwardenLogin('wrong-hash-value-000000000000');
    expect(badLogin.status).toBe(400);

    // Correct password hash issues JWT + refresh_token
    const loginRes = await bitwardenLogin();
    expect(loginRes.status).toBe(200);
    const token = await readJson<BwTokenResponse>(loginRes);
    expect(token.token_type).toBe('Bearer');
    expect(token.Key).toBe(CIPHER_STR_1);
    expect(token.refresh_token).toBeTruthy();

    // Token isolation: Bitwarden JWT cannot call Clavis /api/v1/identities
    const crossToClavis = await api('/api/v1/identities', {
      bearer: token.access_token,
      origin: null,
    });
    expect(crossToClavis.status).toBe(401);

    // Token isolation: Clavis web cookie cannot call Bitwarden /api/sync
    const crossToBw = await api('/api/sync', { cookie });
    expect(crossToBw.status).toBe(401);

    // Refresh token grant works
    const refreshRes = await SELF.fetch(`${TEST_ORIGIN}/identity/connect/token`, {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        grant_type: 'refresh_token',
        refresh_token: token.refresh_token,
      }).toString(),
    });
    expect(refreshRes.status).toBe(200);
    const refreshed = await readJson<BwTokenResponse>(refreshRes);
    expect(refreshed.access_token).toBeTruthy();

    // Valid refreshed JWT can call /api/sync before revocation
    const validSync = await api('/api/sync', { bearer: refreshed.access_token, origin: null });
    expect(validSync.status).toBe(200);

    // Revoking Bitwarden sessions invalidates both old JWT (via security stamp) and refresh token
    const revokeRes = await api('/api/v1/bitwarden/revoke-sessions', { method: 'POST', cookie });
    expect(revokeRes.status).toBe(200);

    const staleSync = await api('/api/sync', { bearer: refreshed.access_token, origin: null });
    expect(staleSync.status).toBe(401);
  });

  it('supports folder & cipher CRUD, rejects plaintext ciphers, enforces optimistic concurrency, ETag sync, and encrypted attachments', async () => {
    const { cookie } = await seedOwner();
    await configureBitwarden(cookie);
    const token = await readJson<BwTokenResponse>(await bitwardenLogin());
    const bearer = token.access_token;

    // Create folder
    const folderRes = await api('/api/folders', {
      method: 'POST',
      bearer,
      origin: null,
      body: { name: CIPHER_STR_1 },
    });
    expect(folderRes.status).toBe(200);
    const folder = await readJson<BwFolderDTO>(folderRes);
    expect(folder.object).toBe('folder');

    // Reject plaintext cipher name
    const badCipher = await api('/api/ciphers', {
      method: 'POST',
      bearer,
      origin: null,
      body: {
        type: BW_CIPHER_TYPE_LOGIN,
        name: 'GitHub Plaintext',
        login: { username: CIPHER_STR_1, password: CIPHER_STR_2 },
      },
    });
    expect(badCipher.status).toBe(400);

    // Reject plaintext login password
    const badPwd = await api('/api/ciphers', {
      method: 'POST',
      bearer,
      origin: null,
      body: {
        type: BW_CIPHER_TYPE_LOGIN,
        name: CIPHER_STR_1,
        login: { username: CIPHER_STR_1, password: 'plaintext-password' },
      },
    });
    expect(badPwd.status).toBe(400);

    // Create valid encrypted cipher
    const cipherRes = await api('/api/ciphers/create', {
      method: 'POST',
      bearer,
      origin: null,
      body: {
        cipher: {
          type: BW_CIPHER_TYPE_LOGIN,
          folderId: folder.id,
          name: CIPHER_STR_1,
          notes: CIPHER_STR_2,
          favorite: true,
          login: {
            username: CIPHER_STR_1,
            password: CIPHER_STR_2,
            uris: [{ uri: CIPHER_STR_1, match: 0 }],
          },
        },
      },
    });
    expect(cipherRes.status).toBe(200);
    const cipher = await readJson<BwCipherDTO>(cipherRes);
    expect(cipher.folderId).toBe(folder.id);
    expect(cipher.clavisRevision).toBeGreaterThan(0);

    // Sync returns profile, folder, and cipher + ETag
    const syncRes1 = await api('/api/sync', { bearer, origin: null });
    expect(syncRes1.status).toBe(200);
    const etag = syncRes1.headers.get('etag');
    expect(etag).toBeTruthy();
    const syncBody = await readJson<BwSyncResponse>(syncRes1);
    expect(syncBody.folders).toHaveLength(1);
    expect(syncBody.ciphers).toHaveLength(1);

    // Conditional sync with matching ETag returns 304 Not Modified
    const syncRes304 = await api('/api/sync', {
      bearer,
      origin: null,
      headers: { 'if-none-match': etag! },
    });
    expect(syncRes304.status).toBe(304);

    // Optimistic concurrency conflict (stale baseRevision)
    const conflictRes = await api(`/api/ciphers/${cipher.id}`, {
      method: 'PUT',
      bearer,
      origin: null,
      body: {
        type: BW_CIPHER_TYPE_LOGIN,
        folderId: folder.id,
        name: CIPHER_STR_2,
        baseRevision: (cipher.clavisRevision ?? 1) - 1,
      },
    });
    expect(conflictRes.status).toBe(409);

    // Valid update with matching baseRevision succeeds
    const updateRes = await api(`/api/ciphers/${cipher.id}`, {
      method: 'PUT',
      bearer,
      origin: null,
      body: {
        type: BW_CIPHER_TYPE_LOGIN,
        folderId: folder.id,
        name: CIPHER_STR_2,
        baseRevision: cipher.clavisRevision,
      },
    });
    expect(updateRes.status).toBe(200);

    // Upload encrypted attachment (multipart) & download it back
    const form = new FormData();
    form.set('key', CIPHER_STR_1);
    form.set('data', new File([new Uint8Array([1, 2, 3, 4, 5, 6])], CIPHER_STR_2, { type: 'application/octet-stream' }));
    const uploadRes = await SELF.fetch(`${TEST_ORIGIN}/api/ciphers/${cipher.id}/attachment`, {
      method: 'POST',
      headers: { authorization: `Bearer ${bearer}` },
      body: form,
    });
    expect(uploadRes.status).toBe(200);
    const withAttachment = await readJson<BwCipherDTO>(uploadRes);
    expect(withAttachment.attachments).toHaveLength(1);
    const attachmentId = withAttachment.attachments![0]!.id;

    const dlRes = await api(`/api/ciphers/${cipher.id}/attachment/${attachmentId}`, {
      bearer,
      origin: null,
    });
    expect(dlRes.status).toBe(200);
    expect(new Uint8Array(await dlRes.arrayBuffer())).toEqual(new Uint8Array([1, 2, 3, 4, 5, 6]));

    // F5: Unguarded delete/restore return 409 precondition_required; stale precondition returns 409
    expect(
      (await api(`/api/ciphers/${cipher.id}/delete`, { method: 'PUT', bearer, origin: null })).status,
    ).toBe(409);
    expect(
      (
        await api(`/api/ciphers/${cipher.id}/delete`, {
          method: 'PUT',
          bearer,
          origin: null,
          body: { lastKnownRevisionDate: '2020-01-01T00:00:00.000Z' },
        })
      ).status,
    ).toBe(409);

    // Valid guarded soft-delete -> unguarded restore (409) -> guarded restore -> unguarded hard-delete (409) -> guarded hard-delete
    expect(
      (
        await api(`/api/ciphers/${cipher.id}/delete`, {
          method: 'PUT',
          bearer,
          origin: null,
          body: { lastKnownRevisionDate: withAttachment.revisionDate },
        })
      ).status,
    ).toBe(200);

    const deletedCipher = await readJson<BwCipherDTO>(
      await api(`/api/ciphers/${cipher.id}`, { bearer, origin: null }),
    );
    expect(deletedCipher.deletedDate).toBeTruthy();

    expect(
      (await api(`/api/ciphers/${cipher.id}/restore`, { method: 'PUT', bearer, origin: null }))
        .status,
    ).toBe(409);
    const restoreRes = await api(`/api/ciphers/${cipher.id}/restore`, {
      method: 'PUT',
      bearer,
      origin: null,
      body: { lastKnownRevisionDate: deletedCipher.revisionDate },
    });
    expect(restoreRes.status).toBe(200);
    const restoredCipher = await readJson<BwCipherDTO>(restoreRes);

    expect(
      (await api(`/api/ciphers/${cipher.id}`, { method: 'DELETE', bearer, origin: null })).status,
    ).toBe(409);
    expect(
      (
        await api(
          `/api/ciphers/${cipher.id}?lastKnownRevisionDate=${encodeURIComponent(restoredCipher.revisionDate)}`,
          { method: 'DELETE', bearer, origin: null },
        )
      ).status,
    ).toBe(200);
  });

  it('rejects missing preconditions on cipher PUT, rotates credentials safely preserving ciphers, and isolates Bitwarden WebSocket hub', async () => {
    const { cookie } = await seedOwner();
    await configureBitwarden(cookie);
    const token = await readJson<BwTokenResponse>(await bitwardenLogin());
    const bearer = token.access_token;

    // Create a cipher
    const createdRes = await api('/api/ciphers', {
      method: 'POST',
      bearer,
      origin: null,
      body: {
        type: BW_CIPHER_TYPE_LOGIN,
        name: CIPHER_STR_1,
        login: { username: CIPHER_STR_1, password: CIPHER_STR_2 },
      },
    });
    expect(createdRes.status).toBe(200);
    const cipher = await readJson<BwCipherDTO>(createdRes);

    // Fail-closed: PUT without baseRevision or lastKnownRevisionDate returns 409 precondition_required
    const missingPrecond = await api(`/api/ciphers/${cipher.id}`, {
      method: 'PUT',
      bearer,
      origin: null,
      body: {
        type: BW_CIPHER_TYPE_LOGIN,
        name: CIPHER_STR_2,
      },
    });
    expect(missingPrecond.status).toBe(409);

    // Connect a Bitwarden WebSocket on /notifications/hub
    const wsRes = await SELF.fetch(
      `${TEST_ORIGIN}/notifications/hub?access_token=${encodeURIComponent(bearer)}`,
      { headers: { Upgrade: 'websocket' } },
    );
    expect(wsRes.status).toBe(101);
    const bwSocket = wsRes.webSocket!;
    bwSocket.accept();

    const received: string[] = [];
    let closed = false;
    let resolveClose: (() => void) | null = null;
    const closedPromise = new Promise<void>((resolve) => {
      resolveClose = resolve;
    });
    bwSocket.addEventListener('message', (event) => {
      if (typeof event.data === 'string') received.push(event.data);
    });
    bwSocket.addEventListener('close', () => {
      closed = true;
      resolveClose?.();
    });

    // Deliver an inbound OTP email — Bitwarden socket must NEVER receive mail.received events
    const identity = await createIdentity(cookie, 'https://github.com', 'GitHub');
    await deliverEmail(
      buildEmail({
        to: identity.alias,
        from: 'noreply@github.com',
        subject: 'Your GitHub code is 482910',
        text: 'Code 482910',
      }),
    );

    // Trigger a Bitwarden vault change — Bitwarden socket SHOULD receive vault.changed
    const updateRes = await api(`/api/ciphers/${cipher.id}`, {
      method: 'PUT',
      bearer,
      origin: null,
      body: {
        type: BW_CIPHER_TYPE_LOGIN,
        name: CIPHER_STR_2,
        baseRevision: cipher.clavisRevision,
      },
    });
    expect(updateRes.status).toBe(200);

    await new Promise((resolve) => setTimeout(resolve, 60));
    expect(received.some((msg) => msg.includes('vault.changed'))).toBe(true);
    expect(received.some((msg) => msg.includes('mail.received') || msg.includes('482910'))).toBe(
      false,
    );

    // Rotate Bitwarden credentials: wrong currentMasterPasswordHash is rejected
    const newHash = 'bmV3LW1hc3Rlci1wYXNzd29yZC1oYXNoLXZhbHVl';
    const badRotate = await api('/api/v1/bitwarden/rotate', {
      method: 'POST',
      cookie,
      body: {
        mode: 'rewrap',
        currentMasterPasswordHash: 'wrong-current-hash-value',
        newMasterPasswordHash: newHash,
        key: CIPHER_STR_2,
        kdf: BW_KDF_ARGON2ID,
        kdfIterations: 3,
        kdfMemory: 64,
        kdfParallelism: 4,
      },
    });
    expect(badRotate.status).toBe(401);

    // Valid rotation succeeds, preserves existing ciphers, revokes old JWT, and closes old WebSocket
    const okRotate = await api('/api/v1/bitwarden/rotate', {
      method: 'POST',
      cookie,
      body: {
        mode: 'rewrap',
        currentMasterPasswordHash: MASTER_HASH,
        newMasterPasswordHash: newHash,
        key: CIPHER_STR_2,
        kdf: BW_KDF_ARGON2ID,
        kdfIterations: 3,
        kdfMemory: 64,
        kdfParallelism: 4,
      },
    });
    expect(okRotate.status).toBe(200);

    await Promise.race([closedPromise, new Promise((resolve) => setTimeout(resolve, 300))]);
    expect(closed).toBe(true);

    // Old JWT is rejected; new password logs in and sees preserved cipher
    expect((await api('/api/sync', { bearer, origin: null })).status).toBe(401);
    const relogin = await bitwardenLogin(newHash);
    expect(relogin.status).toBe(200);
    const newToken = await readJson<BwTokenResponse>(relogin);
    expect(newToken.Key).toBe(CIPHER_STR_2);
    const syncAfter = await readJson<BwSyncResponse>(
      await api('/api/sync', { bearer: newToken.access_token, origin: null }),
    );
    expect(syncAfter.ciphers.map((c) => c.id)).toEqual([cipher.id]);
  });

  it('rejects destructive /configure on populated vault (R1), stale lastKnownRevisionDate (R4), plaintext nested fields, and preserves SSH keys & passkeys (R5)', async () => {
    const { cookie } = await seedOwner();
    // Configure with encrypted privateKey
    const initRes = await api('/api/v1/bitwarden/configure', {
      method: 'POST',
      cookie,
      body: {
        email: TEST_EMAIL,
        name: 'Clavis Owner',
        masterPasswordHash: MASTER_HASH,
        key: CIPHER_STR_1,
        privateKey: CIPHER_STR_2,
        kdf: BW_KDF_ARGON2ID,
        kdfIterations: 3,
        kdfMemory: 64,
        kdfParallelism: 4,
      },
    });
    expect(initRes.status).toBe(200);

    // R1: Calling /configure again on an already-configured vault must fail closed with 409
    const destructiveReconfig = await api('/api/v1/bitwarden/configure', {
      method: 'POST',
      cookie,
      body: {
        email: TEST_EMAIL,
        masterPasswordHash: MASTER_HASH,
        key: CIPHER_STR_2,
        kdf: BW_KDF_ARGON2ID,
        kdfIterations: 3,
        kdfMemory: 64,
        kdfParallelism: 4,
      },
    });
    expect(destructiveReconfig.status).toBe(409);

    const token = await readJson<BwTokenResponse>(await bitwardenLogin());
    const bearer = token.access_token;

    // R5: Plaintext card number, CVV, or custom field must be rejected with 400
    const plaintextCard = await api('/api/ciphers', {
      method: 'POST',
      bearer,
      origin: null,
      body: {
        type: 3,
        name: CIPHER_STR_1,
        card: { number: '4111-1111-1111-1111', code: '123' },
      },
    });
    expect(plaintextCard.status).toBe(400);

    const plaintextField = await api('/api/ciphers', {
      method: 'POST',
      bearer,
      origin: null,
      body: {
        type: BW_CIPHER_TYPE_LOGIN,
        name: CIPHER_STR_1,
        fields: [{ type: 1, name: CIPHER_STR_1, value: 'plaintext-secret' }],
      },
    });
    expect(plaintextField.status).toBe(400);

    // R5: Unsupported cipher type (99) must be rejected explicitly
    const badType = await api('/api/ciphers', {
      method: 'POST',
      bearer,
      origin: null,
      body: { type: 99, name: CIPHER_STR_1 },
    });
    expect(badType.status).toBe(400);

    // R5: Encrypted Type-5 SSH key must be accepted and preserved end-to-end
    const sshRes = await api('/api/ciphers', {
      method: 'POST',
      bearer,
      origin: null,
      body: {
        type: 5,
        name: CIPHER_STR_1,
        sshKey: {
          privateKey: CIPHER_STR_1,
          publicKey: CIPHER_STR_2,
          keyFingerprint: CIPHER_STR_1,
        },
      },
    });
    expect(sshRes.status).toBe(200);
    const sshCipher = await readJson<BwCipherDTO & { sshKey?: Record<string, string> }>(sshRes);
    expect(sshCipher.sshKey?.privateKey).toBe(CIPHER_STR_1);
    expect(sshCipher.sshKey?.publicKey).toBe(CIPHER_STR_2);

    // R5: Encrypted login with fido2Credentials (passkeys) must round-trip cleanly
    const passkeyRes = await api('/api/ciphers', {
      method: 'POST',
      bearer,
      origin: null,
      body: {
        type: BW_CIPHER_TYPE_LOGIN,
        name: CIPHER_STR_1,
        login: {
          username: CIPHER_STR_1,
          password: CIPHER_STR_2,
          fido2Credentials: [
            {
              credentialId: CIPHER_STR_1,
              keyType: CIPHER_STR_1,
              keyAlgorithm: CIPHER_STR_1,
              keyCurve: CIPHER_STR_1,
              keyValue: CIPHER_STR_2,
              rpId: CIPHER_STR_1,
              userHandle: CIPHER_STR_1,
              userName: CIPHER_STR_1,
              counter: CIPHER_STR_1,
              discoverable: CIPHER_STR_1,
              creationDate: '2026-12-01T00:00:00.000Z',
            },
          ],
        },
      },
    });
    expect(passkeyRes.status).toBe(200);
    const pkCipher = await readJson<BwCipherDTO>(passkeyRes);

    // R4: Official-client lastKnownRevisionDate precondition — matching succeeds, stale returns 409
    const staleDate = '2020-01-01T00:00:00.000Z';
    const stalePut = await api(`/api/ciphers/${pkCipher.id}`, {
      method: 'PUT',
      bearer,
      origin: null,
      body: {
        type: BW_CIPHER_TYPE_LOGIN,
        name: CIPHER_STR_2,
        lastKnownRevisionDate: staleDate,
      },
    });
    expect(stalePut.status).toBe(409);

    const freshPut = await api(`/api/ciphers/${pkCipher.id}`, {
      method: 'PUT',
      bearer,
      origin: null,
      body: {
        type: BW_CIPHER_TYPE_LOGIN,
        name: CIPHER_STR_2,
        lastKnownRevisionDate: pkCipher.revisionDate,
      },
    });
    expect(freshPut.status).toBe(200);

    // Verify /api/sync preserves SSH key and encrypted privateKey after rotation (R1 + R5)
    const rotateRes = await api('/api/v1/bitwarden/rotate', {
      method: 'POST',
      cookie,
      body: {
        mode: 'rewrap',
        currentMasterPasswordHash: MASTER_HASH,
        newMasterPasswordHash: 'cm90YXRlZC1wYXNzd29yZC1oYXNoLXZhbHVl',
        key: CIPHER_STR_2,
        kdf: BW_KDF_ARGON2ID,
        kdfIterations: 3,
        kdfMemory: 64,
        kdfParallelism: 4,
      },
    });
    expect(rotateRes.status).toBe(200);
    const relogin = await readJson<BwTokenResponse>(
      await bitwardenLogin('cm90YXRlZC1wYXNzd29yZC1oYXNoLXZhbHVl'),
    );
    expect(relogin.PrivateKey).toBe(CIPHER_STR_2);

    const syncRes = await readJson<BwSyncResponse>(
      await api('/api/sync', { bearer: relogin.access_token, origin: null }),
    );
    const syncedSsh = syncRes.ciphers.find((c) => c.id === sshCipher.id) as
      | (BwCipherDTO & { sshKey?: Record<string, string> })
      | undefined;
    expect(syncedSsh?.sshKey?.privateKey).toBe(CIPHER_STR_1);

    // R3: SignalR negotiate + handshake + scoped ReceiveMessage frame + R5 attachment round-trip
    const negRes = await SELF.fetch(
      `${TEST_ORIGIN}/notifications/hub/negotiate?access_token=${encodeURIComponent(relogin.access_token)}`,
      { method: 'POST' },
    );
    expect(negRes.status).toBe(200);
    const negBody = await readJson<{ connectionId: string; availableTransports: unknown[] }>(negRes);
    expect(negBody.connectionId).toBeTruthy();

    const srRes = await SELF.fetch(
      `${TEST_ORIGIN}/notifications/hub?id=${encodeURIComponent(negBody.connectionId)}&access_token=${encodeURIComponent(relogin.access_token)}`,
      { headers: { Upgrade: 'websocket' } },
    );
    expect(srRes.status).toBe(101);
    const srSocket = srRes.webSocket!;
    srSocket.accept();
    const srFrames: string[] = [];
    srSocket.addEventListener('message', (event) => {
      if (typeof event.data === 'string') srFrames.push(event.data);
    });
    srSocket.send('{"protocol":"json","version":1}\x1e');

    // Upload encrypted attachment to sshCipher (triggers SignalR ReceiveMessage)
    const form = new FormData();
    form.set('key', CIPHER_STR_1);
    form.set('data', new File([new Uint8Array([1, 2, 3, 4, 5])], CIPHER_STR_2));
    const attachRes = await SELF.fetch(`${TEST_ORIGIN}/api/ciphers/${sshCipher.id}/attachment`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${relogin.access_token}` },
      body: form,
    });
    expect(attachRes.status).toBe(200);
    const attachCipher = await readJson<BwCipherDTO>(attachRes);
    expect(attachCipher.attachments).toHaveLength(1);
    const attachmentId = attachCipher.attachments![0]!.id;

    // Download encrypted attachment bytes cleanly
    const dlRes = await SELF.fetch(
      `${TEST_ORIGIN}/api/ciphers/${sshCipher.id}/attachment/${attachmentId}`,
      { headers: { Authorization: `Bearer ${relogin.access_token}` } },
    );
    expect(dlRes.status).toBe(200);
    expect(Array.from(new Uint8Array(await dlRes.arrayBuffer()))).toEqual([1, 2, 3, 4, 5]);

    await new Promise((resolve) => setTimeout(resolve, 60));
    expect(srFrames.some((f) => f === '{}\x1e')).toBe(true);
    expect(srFrames.some((f) => f.includes('"target":"ReceiveMessage"') && f.endsWith('\x1e'))).toBe(
      true,
    );
    srSocket.close();
  });

  it('unifies cross-client canonical versioning between mobile and desktop (F3) and supports full public rekey with duplicate rejection (F4 + F8)', async () => {
    const { cookie } = await seedOwner();
    const identity = await createIdentity(cookie, 'https://sync-cross.example');
    const initKdf = createVaultKdf(100_000);
    const nativeKey = await deriveVaultKey('a-very-long-master-passphrase', initKdf);
    const initCheck = await createVaultCheck(nativeKey);
    expect(
      (
        await api('/api/v1/setup/vault', {
          method: 'POST',
          cookie,
          body: { kdf: initKdf, check: initCheck },
        })
      ).status,
    ).toBe(200);
    const vaultKeyResp = await readJson<{ accountId: string; kdf: Parameters<typeof deriveVaultKey>[1] }>(
      await api('/api/v1/vault/key', { cookie }),
    );

    // Configure mobile vault with real cryptographic keys + wrapped bridgeKey
    const mat1 = await createBwInitialKeyMaterial(TEST_EMAIL, 'mobile-pass-one-123', {
      kdf: BW_KDF_ARGON2ID,
      kdfIterations: 1,
      kdfMemory: 16,
      kdfParallelism: 1,
    });
    const bridge1 = await wrapRawSecret(
      nativeKey,
      mat1.symmetricKey,
      vaultBridgeAad(vaultKeyResp.accountId),
    );
    expect(
      (
        await api('/api/v1/bitwarden/configure', {
          method: 'POST',
          cookie,
          body: {
            email: TEST_EMAIL,
            masterPasswordHash: mat1.masterPasswordHash,
            key: mat1.encryptedSymmetricKey,
            kdf: BW_KDF_ARGON2ID,
            kdfIterations: 2,
            kdfMemory: 16,
            kdfParallelism: 1,
            bridgeKey: bridge1,
          },
        })
      ).status,
    ).toBe(200);

    const loginRes = await SELF.fetch(`${TEST_ORIGIN}/identity/connect/token`, {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        grant_type: 'password',
        username: TEST_EMAIL,
        password: mat1.masterPasswordHash,
        deviceIdentifier: 'phone-f3',
        deviceName: 'iPhone',
      }),
    });
    expect(loginRes.status).toBe(200);
    const bearer = (await readJson<BwTokenResponse>(loginRes)).access_token;

    // 1. Desktop creates dual-written credential
    const itemId = crypto.randomUUID();
    const aad = vaultItemAadV2({
      accountId: vaultKeyResp.accountId,
      identityId: identity.id,
      origin: identity.origin,
      itemId,
    });
    const desktopPlain = {
      label: 'Cross Sync',
      username: 'alice@sync-cross.example',
      password: 'initial-desktop-password',
      url: identity.origin,
    };
    const nativeBlob = await encryptVaultItem(nativeKey, desktopPlain, aad, { aadVersion: 2 });
    const syncCipher = await encryptBwLoginCipherPayload(desktopPlain, mat1.symmetricKey, {
      id: itemId,
      origin: identity.origin,
    });
    const created = await readJson<{ item: VaultItemDTO }>(
      await api('/api/v1/vault', {
        method: 'POST',
        cookie,
        body: { identityId: identity.id, id: itemId, kind: 'password', blob: nativeBlob, syncCipher },
      }),
    );
    const oldNativeRev = created.item.revision;

    // 2. Phone edits password via Bitwarden PUT with matching lastKnownRevisionDate
    const bwInitial = await readJson<BwCipherDTO>(
      await api(`/api/ciphers/${itemId}`, { bearer, origin: null }),
    );
    const phoneEditedPlain = { ...desktopPlain, password: 'edited-on-phone-password' };
    const editedPayload = await encryptBwLoginCipherPayload(phoneEditedPlain, mat1.symmetricKey, {
      id: itemId,
      origin: identity.origin,
    });
    const phoneEditRes = await api(`/api/ciphers/${itemId}`, {
      method: 'PUT',
      bearer,
      origin: null,
      body: { ...editedPayload, lastKnownRevisionDate: bwInitial.revisionDate },
    });
    expect(phoneEditRes.status).toBe(200);
    const bwAfterEdit = await readJson<BwCipherDTO>(phoneEditRes);

    // 3. F3: Native delta since oldNativeRev MUST NOT be empty — surfaces nativeStale + syncCipher
    const deltaAfterPhoneEdit = await readJson<VaultSyncDeltaDTO>(
      await api(`/api/v1/vault/delta?identityId=${identity.id}&since=${oldNativeRev}`, { cookie }),
    );
    expect(deltaAfterPhoneEdit.items).toHaveLength(1);
    const staleItem = deltaAfterPhoneEdit.items[0]!;
    expect(staleItem.id).toBe(itemId);
    expect(staleItem.nativeStale).toBe(true);
    expect(staleItem.revision).toBeGreaterThan(oldNativeRev);
    expect(staleItem.syncCipher).toBeTruthy();
    const decryptedFromStale = await decryptBwLoginCipher(staleItem.syncCipher!, mat1.symmetricKey);
    expect(decryptedFromStale?.password).toBe('edited-on-phone-password');

    // 4. F3: Stale desktop save using oldNativeRev MUST return 409 and NOT overwrite phone edit
    const staleDesktopSave = await api(`/api/v1/vault/${itemId}`, {
      method: 'PATCH',
      cookie,
      body: {
        identityId: identity.id,
        blob: nativeBlob,
        baseRevision: oldNativeRev,
        syncCipher,
      },
    });
    expect(staleDesktopSave.status).toBe(409);
    const bwStillPhoneEdit = await readJson<BwCipherDTO>(
      await api(`/api/ciphers/${itemId}`, { bearer, origin: null }),
    );
    expect((await decryptBwLoginCipher(bwStillPhoneEdit, mat1.symmetricKey))?.password).toBe(
      'edited-on-phone-password',
    );

    // 4b. N2: Bridge-less desktop save at CURRENT revision with syncCipher: null against
    // a nativeStale item MUST fail closed with 409 bridge_reconciliation_required (never
    // clearing nativeStale or advancing bw_ciphers.revision without updating payload_json)
    const bridgelessStaleSave = await api(`/api/v1/vault/${itemId}`, {
      method: 'PATCH',
      cookie,
      body: {
        identityId: identity.id,
        blob: nativeBlob,
        baseRevision: staleItem.revision,
        syncCipher: null,
      },
    });
    expect(bridgelessStaleSave.status).toBe(409);
    const bridgelessStaleErr = await readJson<{ error: { code: string } }>(bridgelessStaleSave);
    expect(bridgelessStaleErr.error.code).toBe('bridge_reconciliation_required');
    const deltaStillStale = await readJson<VaultSyncDeltaDTO>(
      await api(`/api/v1/vault/delta?identityId=${identity.id}&since=${oldNativeRev}`, { cookie }),
    );
    expect(deltaStillStale.items[0]?.nativeStale).toBe(true);
    const bwUntouchedAfterBridgeless = await readJson<BwCipherDTO>(
      await api(`/api/ciphers/${itemId}`, { bearer, origin: null }),
    );
    expect(bwUntouchedAfterBridgeless.revisionDate).toBe(bwAfterEdit.revisionDate);
    expect((await decryptBwLoginCipher(bwUntouchedAfterBridgeless, mat1.symmetricKey))?.password).toBe(
      'edited-on-phone-password',
    );

    // 5. Desktop reconciles locally using reconcileOnly + current revision -> succeeds & clears stale
    const reconciledBlob = await encryptVaultItem(nativeKey, phoneEditedPlain, aad, { aadVersion: 2 });
    const reconcileRes = await api(`/api/v1/vault/${itemId}`, {
      method: 'PATCH',
      cookie,
      body: {
        identityId: identity.id,
        blob: reconciledBlob,
        baseRevision: staleItem.revision,
        reconcileOnly: true,
      },
    });
    expect(reconcileRes.status).toBe(200);
    const reconciledItem = (await readJson<{ item: VaultItemDTO }>(reconcileRes)).item;
    expect(reconciledItem.nativeStale).toBeUndefined();

    // 5b. N2: Even after reconciliation, a bridge-less desktop PATCH (syncCipher: null)
    // against a mobile-linked active item MUST fail closed with 409 bridge_reconciliation_required
    const bridgelessLinkedEdit = await api(`/api/v1/vault/${itemId}`, {
      method: 'PATCH',
      cookie,
      body: {
        identityId: identity.id,
        blob: nativeBlob,
        baseRevision: reconciledItem.revision,
        syncCipher: null,
      },
    });
    expect(bridgelessLinkedEdit.status).toBe(409);
    expect((await readJson<{ error: { code: string } }>(bridgelessLinkedEdit)).error.code).toBe(
      'bridge_reconciliation_required',
    );

    // 6. Phone soft-delete -> native delta emits deletedIds, stale desktop save 409 -> phone restore -> native delta restores item
    const bwBeforeSoftDel = await readJson<BwCipherDTO>(
      await api(`/api/ciphers/${itemId}`, { bearer, origin: null }),
    );
    expect(
      (
        await api(`/api/ciphers/${itemId}/delete`, {
          method: 'PUT',
          bearer,
          origin: null,
          body: { lastKnownRevisionDate: bwBeforeSoftDel.revisionDate },
        })
      ).status,
    ).toBe(200);
    const deltaAfterSoftDel = await readJson<VaultSyncDeltaDTO>(
      await api(`/api/v1/vault/delta?identityId=${identity.id}&since=${reconciledItem.revision}`, {
        cookie,
      }),
    );
    expect(deltaAfterSoftDel.deletedIds).toContain(itemId);
    expect(
      (
        await api(`/api/v1/vault/${itemId}`, {
          method: 'PATCH',
          cookie,
          body: {
            identityId: identity.id,
            blob: reconciledBlob,
            baseRevision: reconciledItem.revision,
          },
        })
      ).status,
    ).toBe(409);

    const bwSoftDeleted = await readJson<BwCipherDTO>(
      await api(`/api/ciphers/${itemId}`, { bearer, origin: null }),
    );
    expect(
      (
        await api(`/api/ciphers/${itemId}/restore`, {
          method: 'PUT',
          bearer,
          origin: null,
          body: { lastKnownRevisionDate: bwSoftDeleted.revisionDate },
        })
      ).status,
    ).toBe(200);
    const deltaAfterRestore = await readJson<VaultSyncDeltaDTO>(
      await api(`/api/v1/vault/delta?identityId=${identity.id}&since=${deltaAfterSoftDel.revision}`, {
        cookie,
      }),
    );
    expect(deltaAfterRestore.items.map((i) => i.id)).toContain(itemId);

    // 7. Phone creates a second cipher + folder + attachment -> desktop sees pendingSyncCiphers and adopts it
    const folder = await readJson<BwFolderDTO>(
      await api('/api/folders', {
        method: 'POST',
        bearer,
        origin: null,
        body: { name: await encryptBwString('Work', mat1.symmetricKey) },
      }),
    );
    const phoneOnlyPlain = {
      label: 'Phone Created',
      username: 'bob@sync-cross.example',
      password: 'created-on-phone-secret',
      url: identity.origin,
    };
    const phoneCreatedPayload = await encryptBwLoginCipherPayload(phoneOnlyPlain, mat1.symmetricKey, {
      origin: identity.origin,
    });
    const phoneCreated = await readJson<BwCipherDTO>(
      await api('/api/ciphers', {
        method: 'POST',
        bearer,
        origin: null,
        body: { ...phoneCreatedPayload, folderId: folder.id },
      }),
    );
    const form = new FormData();
    form.set('key', await encryptBwString('att-key-secret', mat1.symmetricKey));
    form.set(
      'data',
      new File([new Uint8Array([9, 8, 7])], await encryptBwString('recovery.txt', mat1.symmetricKey)),
    );
    const attCipher = await readJson<BwCipherDTO>(
      await SELF.fetch(`${TEST_ORIGIN}/api/ciphers/${phoneCreated.id}/attachment`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${bearer}` },
        body: form,
      }),
    );
    const att = attCipher.attachments![0]!;

    const pendingDelta = await readJson<VaultSyncDeltaDTO>(
      await api('/api/v1/vault/delta?since=0&includePending=1', { cookie }),
    );
    const pendingEntry = pendingDelta.pendingSyncCiphers?.find((e) => e.cipher.id === phoneCreated.id);
    expect(pendingEntry).toBeTruthy();

    // 8. F8 + F4: Public full-rekey via POST /api/v1/bitwarden/rotate (mode: 'rekey')
    const statusBeforeRekey = await readJson<BitwardenStatusDTO>(
      await api('/api/v1/bitwarden/status', { cookie }),
    );
    const mat2 = await createBwInitialKeyMaterial(TEST_EMAIL, 'mobile-pass-two-456', {
      kdf: BW_KDF_ARGON2ID,
      kdfIterations: 1,
      kdfMemory: 16,
      kdfParallelism: 1,
    });
    const bridge2 = await wrapRawSecret(
      nativeKey,
      mat2.symmetricKey,
      vaultBridgeAad(vaultKeyResp.accountId),
    );
    const rekeyedCipher1 = {
      id: itemId,
      ...(await encryptBwLoginCipherPayload(phoneEditedPlain, mat2.symmetricKey, {
        id: itemId,
        origin: identity.origin,
      })),
    };
    const rekeyedCipher2 = {
      ...(await encryptBwLoginCipherPayload(phoneOnlyPlain, mat2.symmetricKey, {
        id: phoneCreated.id,
        origin: identity.origin,
      })),
      id: phoneCreated.id,
      folderId: folder.id,
    };
    const rekeyedFolder = { id: folder.id, name: await encryptBwString('Work', mat2.symmetricKey) };
    const rekeyedAtt = {
      id: att.id,
      cipherId: phoneCreated.id,
      fileName: await encryptBwString('recovery.txt', mat2.symmetricKey),
      key: await encryptBwString('att-key-secret', mat2.symmetricKey),
    };

    // F4: Duplicate cipher IDs [c1, c1] must be rejected with 400
    const dupRekey = await api('/api/v1/bitwarden/rotate', {
      method: 'POST',
      cookie,
      body: {
        mode: 'rekey',
        expectedRevision: statusBeforeRekey.revision,
        currentMasterPasswordHash: mat1.masterPasswordHash,
        newMasterPasswordHash: mat2.masterPasswordHash,
        key: mat2.encryptedSymmetricKey,
        kdf: BW_KDF_ARGON2ID,
        kdfIterations: 2,
        kdfMemory: 16,
        kdfParallelism: 1,
        bridgeKey: bridge2,
        ciphers: [rekeyedCipher1, rekeyedCipher1],
        folders: [rekeyedFolder],
        attachments: [rekeyedAtt],
      },
    });
    expect(dupRekey.status).toBe(400);

    // F8: Complete aligned full-rekey request with current expectedRevision succeeds!
    const okRekey = await api('/api/v1/bitwarden/rotate', {
      method: 'POST',
      cookie,
      body: {
        mode: 'rekey',
        expectedRevision: statusBeforeRekey.revision,
        currentMasterPasswordHash: mat1.masterPasswordHash,
        newMasterPasswordHash: mat2.masterPasswordHash,
        key: mat2.encryptedSymmetricKey,
        kdf: BW_KDF_ARGON2ID,
        kdfIterations: 2,
        kdfMemory: 16,
        kdfParallelism: 1,
        bridgeKey: bridge2,
        ciphers: [rekeyedCipher1, rekeyedCipher2],
        folders: [rekeyedFolder],
        attachments: [rekeyedAtt],
      },
    });
    expect(okRekey.status).toBe(200);

    // Re-login with new credentials and decrypt rotated folder, ciphers, and attachment metadata
    const relogin2 = await readJson<BwTokenResponse>(
      await SELF.fetch(`${TEST_ORIGIN}/identity/connect/token`, {
        method: 'POST',
        headers: { 'content-type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({
          grant_type: 'password',
          username: TEST_EMAIL,
          password: mat2.masterPasswordHash,
          deviceIdentifier: 'phone-f3-new',
          deviceName: 'iPhone',
        }),
      }),
    );
    const syncAfterRekey = await readJson<BwSyncResponse>(
      await api('/api/sync', { bearer: relogin2.access_token, origin: null }),
    );
    expect(await decryptBwString(syncAfterRekey.folders[0]!.name, mat2.symmetricKey)).toBe('Work');
    const c2After = syncAfterRekey.ciphers.find((c) => c.id === phoneCreated.id)!;
    expect((await decryptBwLoginCipher(c2After, mat2.symmetricKey))?.password).toBe(
      'created-on-phone-secret',
    );
    expect(await decryptBwString(c2After.attachments![0]!.fileName, mat2.symmetricKey)).toBe(
      'recovery.txt',
    );
  });
});
