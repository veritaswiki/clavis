import { beforeEach, describe, expect, it } from 'vitest';
import { runDurableObjectAlarm, runInDurableObject } from 'cloudflare:test';
import { BW_KDF_ARGON2ID } from '@clavis/shared';
import {
  TEST_EMAIL,
  api,
  env,
  readJson,
  resetState,
  seedOwner,
} from './helpers';

const CIPHER_STR_1 = '2.AAAAAAAAAAAAAAAAAAAAAA==|BBBBBBBBBBBBBBBBBBBBBB==|CCCCCCCCCCCCCCCCCCCCCC==';
const CIPHER_STR_2 = '2.DDDDDDDDDDDDDDDDDDDDDD==|EEEEEEEEEEEEEEEEEEEEEE==|FFFFFFFFFFFFFFFFFFFFFF==';
const MASTER_HASH = 'dGVzdC1tYXN0ZXItcGFzc3dvcmQtaGFzaC12YWx1ZQ==';

async function configureBitwarden(cookie: string): Promise<void> {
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
}

async function resetRealtime(): Promise<void> {
  const realtime = env.REALTIME.get(env.REALTIME.idFromName('owner'));
  await runInDurableObject(realtime, async (_instance, state) => {
    for (const socket of state.getWebSockets()) {
      try {
        socket.close(1000, 'reset');
      } catch {
        continue;
      }
    }
    await state.storage.deleteAlarm();
    await state.storage.deleteAll();
  });
}

describe('DO atomicity, OIDC redirect validation, RealtimeDO alarms, and VaultDO folder tx', () => {
  beforeEach(async () => {
    await resetState();
    await resetRealtime();
  });

  it('rejects control characters and embedded whitespace in OIDC redirect URIs', async () => {
    const { cookie } = await seedOwner();
    const invalidUris = [
      'https://app.example.com/cb\r\nX-Injected: 1',
      'https://app.example.com/cb\nnext',
      'https://app.example.com/\tcb',
      'https://app.example.com/cb\u0000null',
      'https://app.example.com/cb\u007fdel',
      'https://app.example.com/cb extra',
      '\nhttps://app.example.com/cb',
    ];
    for (const uri of invalidUris) {
      const res = await api('/api/v1/oidc/clients', {
        method: 'POST',
        cookie,
        body: {
          name: 'Invalid URI Client',
          redirectUris: [uri],
        },
      });
      expect(res.status).toBe(400);
    }

    const valid = await api('/api/v1/oidc/clients', {
      method: 'POST',
      cookie,
      body: {
        name: 'Valid URI Client',
        redirectUris: ['  https://app.example.com/callback  '],
      },
    });
    expect(valid.status).toBe(201);
    const created = await readJson<{ clientId: string; redirectUris: string[] }>(valid);
    expect(created.redirectUris).toEqual(['https://app.example.com/callback']);
  });

  it('atomically deletes OIDC client with its codes and access tokens and rolls back on failure', async () => {
    const { cookie } = await seedOwner();
    const createRes = await api('/api/v1/oidc/clients', {
      method: 'POST',
      cookie,
      body: {
        name: 'Atomic Delete RP',
        redirectUris: ['https://rp.example.com/cb'],
      },
    });
    expect(createRes.status).toBe(201);
    const { clientId } = await readJson<{ clientId: string }>(createRes);

    const account = env.ACCOUNT.get(env.ACCOUNT.idFromName('owner'));
    const future = new Date(Date.now() + 600_000).toISOString();
    const now = new Date().toISOString();
    await runInDurableObject(account, (_instance, state) => {
      state.storage.sql.exec(
        `INSERT INTO oauth_codes (
           code_hash, client_id, redirect_uri, scope, nonce,
           code_challenge, code_challenge_method, sub, email, auth_time, expires_at, created_at
         ) VALUES (?, ?, ?, ?, NULL, ?, ?, ?, ?, ?, ?, ?)`,
        'code-hash-atomic-1',
        clientId,
        'https://rp.example.com/cb',
        'openid',
        'challenge-1',
        'S256',
        'sub-1',
        TEST_EMAIL,
        Math.floor(Date.now() / 1000),
        future,
        now,
      );
      state.storage.sql.exec(
        `INSERT INTO oauth_access_tokens (token_hash, client_id, scope, sub, email, expires_at, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?)`,
        'tok-hash-atomic-1',
        clientId,
        'openid',
        'sub-1',
        TEST_EMAIL,
        future,
        now,
      );
      state.storage.sql.exec(
        `CREATE TRIGGER fail_oidc_client_delete BEFORE DELETE ON oauth_clients
         BEGIN SELECT RAISE(ABORT, 'injected_delete_failure'); END;`,
      );
    });

    const deleteErr = await runInDurableObject(account, async (instance) => {
      try {
        await instance.deleteOidcClientRpc(clientId, null);
        return null;
      } catch (err) {
        return err instanceof Error ? err.message : String(err);
      }
    });
    expect(deleteErr).toContain('injected_delete_failure');

    const afterRollback = await runInDurableObject(account, (_instance, state) => {
      state.storage.sql.exec('DROP TRIGGER fail_oidc_client_delete');
      return {
        clients: state.storage.sql.exec('SELECT COUNT(*) AS c FROM oauth_clients WHERE client_id = ?', clientId).one().c,
        codes: state.storage.sql.exec('SELECT COUNT(*) AS c FROM oauth_codes WHERE client_id = ?', clientId).one().c,
        tokens: state.storage.sql.exec('SELECT COUNT(*) AS c FROM oauth_access_tokens WHERE client_id = ?', clientId).one().c,
      };
    });
    expect(afterRollback).toEqual({ clients: 1, codes: 1, tokens: 1 });

    const delRes = await api(`/api/v1/oidc/clients/${clientId}`, { method: 'DELETE', cookie });
    expect(delRes.status).toBe(200);

    const afterDelete = await runInDurableObject(account, (_instance, state) => ({
      clients: state.storage.sql.exec('SELECT COUNT(*) AS c FROM oauth_clients WHERE client_id = ?', clientId).one().c,
      codes: state.storage.sql.exec('SELECT COUNT(*) AS c FROM oauth_codes WHERE client_id = ?', clientId).one().c,
      tokens: state.storage.sql.exec('SELECT COUNT(*) AS c FROM oauth_access_tokens WHERE client_id = ?', clientId).one().c,
    }));
    expect(afterDelete).toEqual({ clients: 0, codes: 0, tokens: 0 });

    const delAgain = await api(`/api/v1/oidc/clients/${clientId}`, { method: 'DELETE', cookie });
    expect(delAgain.status).toBe(404);
  });

  it('filters expired extension tokens, gates revocation audit once, and revokes sessions atomically', async () => {
    const { cookie } = await seedOwner();
    const pairCodeRes = await api('/api/v1/auth/pairing-token', { method: 'POST', cookie });
    expect(pairCodeRes.status).toBe(200);
    const { code } = await readJson<{ code: string }>(pairCodeRes);

    const pairRes = await api('/api/v1/auth/pair', {
      method: 'POST',
      body: { code, label: 'Active Browser' },
    });
    expect(pairRes.status).toBe(200);
    const paired = await readJson<{ token: string }>(pairRes);

    const account = env.ACCOUNT.get(env.ACCOUNT.idFromName('owner'));
    const expiredId = crypto.randomUUID();
    await runInDurableObject(account, (_instance, state) => {
      state.storage.sql.exec(
        `INSERT INTO extension_tokens (id, token_hash, label, created_at, expires_at)
         VALUES (?, ?, ?, ?, ?)`,
        expiredId,
        'expired-token-hash-1',
        'Expired Browser',
        new Date(Date.now() - 86_400_000).toISOString(),
        new Date(Date.now() - 1000).toISOString(),
      );
    });

    const listRes = await api('/api/v1/auth/tokens', { cookie });
    expect(listRes.status).toBe(200);
    const { items: tokens } = await readJson<{ items: Array<{ id: string; label: string }> }>(listRes);
    expect(tokens.map((t) => t.label)).toEqual(['Active Browser']);
    expect(tokens.some((t) => t.id === expiredId)).toBe(false);

    const activeTokenId = tokens[0].id;
    const revokeFirst = await api(`/api/v1/auth/tokens/${activeTokenId}`, { method: 'DELETE', cookie });
    expect(revokeFirst.status).toBe(200);
    const revokeSecond = await api(`/api/v1/auth/tokens/${activeTokenId}`, { method: 'DELETE', cookie });
    expect(revokeSecond.status).toBe(200);
    const revokeMissing = await api(`/api/v1/auth/tokens/${crypto.randomUUID()}`, { method: 'DELETE', cookie });
    expect(revokeMissing.status).toBe(200);

    const auditCount = await runInDurableObject(account, (_instance, state) =>
      Number(
        state.storage.sql
          .exec("SELECT COUNT(*) AS c FROM audit_log WHERE event = 'auth.extension_revoked'")
          .one().c,
      ),
    );
    expect(auditCount).toBe(1);

    const validateRevoked = await account.validateSessionRpc(paired.token);
    expect(validateRevoked.valid).toBe(false);

    const ticket = await account.createRealtimeTicketRpc();
    expect((await account.consumeRealtimeTicketRpc(ticket.ticket)).ok).toBe(true);
    expect((await account.consumeRealtimeTicketRpc(ticket.ticket)).ok).toBe(false);

    const sessionToken = cookie.split('=')[1];
    const revokeRes = await account.revokeSessionRpc(sessionToken);
    expect(revokeRes.status).toBe(200);
    expect((await account.validateSessionRpc(sessionToken)).valid).toBe(false);
  });

  it('evicts expired sockets across all scopes on alarm, preserves earlier alarm on SSE, and caps SignalR frames', async () => {
    const realtime = env.REALTIME.get(env.REALTIME.idFromName('owner'));
    const now = Date.now();
    const soonExp = now + 2_000;
    const laterExp = now + 60_000;

    const clavisWsRes = await realtime.fetch(`https://do/ws?scope=clavis&exp=${soonExp}`, {
      headers: { Upgrade: 'websocket' },
    });
    expect(clavisWsRes.status).toBe(101);
    const clavisSocket = clavisWsRes.webSocket!;
    clavisSocket.accept();

    const bwWsRes = await realtime.fetch(`https://do/ws?scope=bitwarden&protocol=signalr&exp=${laterExp}`, {
      headers: { Upgrade: 'websocket' },
    });
    expect(bwWsRes.status).toBe(101);
    const bwSocket = bwWsRes.webSocket!;
    bwSocket.accept();

    const alarmBeforeSse = await runInDurableObject(realtime, (_instance, state) => state.storage.getAlarm());
    expect(alarmBeforeSse).not.toBeNull();
    expect(alarmBeforeSse!).toBeLessThanOrEqual(soonExp + 1000);

    const sseRes = await realtime.fetch('https://do/sse');
    expect(sseRes.status).toBe(200);
    const sseReader = sseRes.body!.getReader();
    await sseReader.read();

    const alarmAfterSse = await runInDurableObject(realtime, (_instance, state) => state.storage.getAlarm());
    expect(alarmAfterSse).toBe(alarmBeforeSse);

    let pongCount = 0;
    bwSocket.addEventListener('message', (event) => {
      if (typeof event.data === 'string' && event.data.includes('"type":6')) {
        pongCount += 1;
      }
    });
    const pingBatch = Array.from({ length: 40 }, () => `${JSON.stringify({ type: 6 })}\x1e`).join('');
    bwSocket.send(pingBatch);
    await new Promise((resolve) => setTimeout(resolve, 150));
    expect(pongCount).toBe(32);

    const clavisClosed = new Promise<number>((resolve) => {
      clavisSocket.addEventListener('close', (event) => resolve(event.code));
    });

    await runInDurableObject(realtime, (_instance, state) => {
      for (const socket of state.getWebSockets('scope:clavis')) {
        const attachment = socket.deserializeAttachment() as Record<string, unknown>;
        socket.serializeAttachment({ ...attachment, exp: Date.now() - 1000 });
      }
    });

    const ran = await runDurableObjectAlarm(realtime);
    expect(ran).toBe(true);
    expect(await clavisClosed).toBe(4001);

    const remainingSockets = await runInDurableObject(realtime, (_instance, state) => ({
      clavis: state.getWebSockets('scope:clavis').length,
      bitwarden: state.getWebSockets('scope:bitwarden').length,
    }));
    expect(remainingSockets.clavis).toBe(0);
    expect(remainingSockets.bitwarden).toBe(1);

    await sseReader.cancel();
    bwSocket.close(1000, 'done');
  });

  it('rolls back canonical revision atomically when VaultDO folder create or update fails', async () => {
    const { cookie } = await seedOwner();
    await configureBitwarden(cookie);
    const vault = env.VAULT.get(env.VAULT.idFromName('owner'));

    const revBeforeCreate = await runInDurableObject(vault, (_instance, state) => ({
      accountRev: Number(state.storage.sql.exec('SELECT revision FROM bw_account WHERE id = 1').one().revision),
      canonRev: state.storage.sql.exec("SELECT value FROM vault_meta WHERE key = 'canonical_revision'").toArray()[0]?.value ?? null,
    }));

    await runInDurableObject(vault, (_instance, state) => {
      state.storage.sql.exec(
        `CREATE TRIGGER fail_folder_insert BEFORE INSERT ON bw_folders
         BEGIN SELECT RAISE(ABORT, 'injected_folder_insert_failure'); END;`,
      );
    });

    const createErr = await runInDurableObject(vault, async (instance) => {
      try {
        await instance.bwCreateFolderRpc(JSON.stringify({ name: CIPHER_STR_1 }));
        return null;
      } catch (err) {
        return err instanceof Error ? err.message : String(err);
      }
    });
    expect(createErr).toContain('injected_folder_insert_failure');

    const revAfterFailedCreate = await runInDurableObject(vault, (_instance, state) => {
      state.storage.sql.exec('DROP TRIGGER fail_folder_insert');
      return {
        accountRev: Number(state.storage.sql.exec('SELECT revision FROM bw_account WHERE id = 1').one().revision),
        canonRev: state.storage.sql.exec("SELECT value FROM vault_meta WHERE key = 'canonical_revision'").toArray()[0]?.value ?? null,
        folderCount: Number(state.storage.sql.exec('SELECT COUNT(*) AS c FROM bw_folders').one().c),
      };
    });
    expect(revAfterFailedCreate.accountRev).toBe(revBeforeCreate.accountRev);
    expect(revAfterFailedCreate.canonRev).toBe(revBeforeCreate.canonRev);
    expect(revAfterFailedCreate.folderCount).toBe(0);

    const createdRes = await vault.bwCreateFolderRpc(JSON.stringify({ name: CIPHER_STR_1 }));
    expect(createdRes.status).toBe(201);
    const created = JSON.parse(createdRes.dataJson!) as { folder: { id: string }; revision: number };
    expect(created.revision).toBe(revBeforeCreate.accountRev + 1);

    await runInDurableObject(vault, (_instance, state) => {
      state.storage.sql.exec(
        `CREATE TRIGGER fail_folder_update BEFORE UPDATE ON bw_folders
         BEGIN SELECT RAISE(ABORT, 'injected_folder_update_failure'); END;`,
      );
    });

    const updateErr = await runInDurableObject(vault, async (instance) => {
      try {
        await instance.bwUpdateFolderRpc(created.folder.id, JSON.stringify({ name: CIPHER_STR_2 }));
        return null;
      } catch (err) {
        return err instanceof Error ? err.message : String(err);
      }
    });
    expect(updateErr).toContain('injected_folder_update_failure');

    const revAfterFailedUpdate = await runInDurableObject(vault, (_instance, state) => {
      state.storage.sql.exec('DROP TRIGGER fail_folder_update');
      return {
        accountRev: Number(state.storage.sql.exec('SELECT revision FROM bw_account WHERE id = 1').one().revision),
        folderName: String(
          state.storage.sql.exec('SELECT name FROM bw_folders WHERE id = ?', created.folder.id).one().name,
        ),
      };
    });
    expect(revAfterFailedUpdate.accountRev).toBe(created.revision);
    expect(revAfterFailedUpdate.folderName).toBe(CIPHER_STR_1);

    const updatedRes = await vault.bwUpdateFolderRpc(created.folder.id, JSON.stringify({ name: CIPHER_STR_2 }));
    expect(updatedRes.status).toBe(200);
    const updated = JSON.parse(updatedRes.dataJson!) as { folder: { name: string }; revision: number };
    expect(updated.folder.name).toBe(CIPHER_STR_2);
    expect(updated.revision).toBe(created.revision + 1);
  });
});
