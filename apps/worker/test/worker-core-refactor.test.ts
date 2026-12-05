import { SELF, runInDurableObject } from 'cloudflare:test';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import {
  utf8,
  type AgentConnectionCreatedDTO,
  type AliasKeyCreatedDTO,
  type AuditEntryDTO,
  type CustodyAuditEntryDTO,
  type ServiceCredentialDTO,
} from '@clavis/shared';
import { SecretBox } from '../src/durable/gateway/secret-box';
import type { Env } from '../src/env';
import { doPost } from '../src/lib/do';
import { DoSql } from '../src/lib/do-sql';
import {
  EnvelopeWrapManager,
  MANAGED_PREFIX,
  WRAPPED_V2_PREFIX,
} from '../src/lib/kek-wrap';
import { bwAttachmentR2Key, mailR2Keys } from '../src/lib/r2-keys';
import { DEFAULT_VAPID_SUBJECT, resolveVapidSubject } from '../src/lib/webpush';
import {
  TEST_ORIGIN,
  api,
  createIdentity,
  env,
  readJson,
  resetState,
  seedOwner,
} from './helpers';

const STRONG_KEK = 'refactor-verification-kek-at-least-32-chars-2026';

describe('worker core architecture refactor invariants', () => {
  beforeEach(async () => {
    await resetState();
  });

  it('unifies EnvelopeWrapManager wrapped:v1: and managed:v1: formats with transactionSync safety', async () => {
    const gateway = env.GATEWAY.get(env.GATEWAY.idFromName('owner'));
    await runInDurableObject(gateway, async (_instance, state) => {
      const sql = new DoSql(state.storage.sql);
      sql.exec('CREATE TABLE IF NOT EXISTS gateway_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)');
      const txSpy = vi.spyOn(state.storage, 'transactionSync');

      const manager = new EnvelopeWrapManager({
        metaTable: 'gateway_meta',
        managedMetaKey: 'gateway_wrap_key_v1',
        domainSep: 'clavis:gateway-kek-wrap:v1',
        sql,
        storage: state.storage,
        label: 'Gateway credentials',
        managedLabel: 'Gateway',
      });

      const prodNoKekEnv: Env = { ...env, ENVIRONMENT: 'production', GATEWAY_KEK: undefined };
      const prodExternalEnv: Env = { ...env, ENVIRONMENT: 'production', GATEWAY_KEK: STRONG_KEK };
      const aad = utf8('clavis:gateway-kek:v1');
      const secretMaterial = utf8('0123456789abcdef0123456789abcdef');

      // 1. Zero-config production wrap uses managed:v1: and persists managed wrap key inside transactionSync
      const managedEncoded = await manager.wrapCombined(secretMaterial, aad, prodNoKekEnv);
      expect(managedEncoded.startsWith(MANAGED_PREFIX)).toBe(true);
      expect(sql.getMeta('gateway_meta', 'gateway_wrap_key_v1')).toBeTruthy();
      expect(txSpy).toHaveBeenCalledTimes(1);

      const unwrappedManaged = await manager.unwrapCombined(managedEncoded, aad, prodNoKekEnv);
      expect(new TextDecoder().decode(unwrappedManaged)).toBe('0123456789abcdef0123456789abcdef');

      // 2. Wrong AAD fails closed
      await expect(
        manager.unwrapCombined(managedEncoded, utf8('clavis:wrong-aad:v1'), prodNoKekEnv),
      ).rejects.toThrow();

      // 3. Providing external GATEWAY_KEK upgrades managed:v1: -> wrapped:v1: atomically inside transactionSync
      let upgradedValue = '';
      const unwrappedAndUpgraded = await manager.unwrapCombined(
        managedEncoded,
        aad,
        prodExternalEnv,
        (nextCombined) => {
          upgradedValue = nextCombined;
          sql.setMeta('gateway_meta', 'gateway_kek_v1', nextCombined);
          manager.deleteManagedWrapKey();
        },
      );
      expect(new TextDecoder().decode(unwrappedAndUpgraded)).toBe('0123456789abcdef0123456789abcdef');
      expect(upgradedValue.startsWith(WRAPPED_V2_PREFIX)).toBe(true);
      expect(sql.getMeta('gateway_meta', 'gateway_wrap_key_v1')).toBeNull();
      expect(txSpy).toHaveBeenCalledTimes(2);

      // 4. Removing external GATEWAY_KEK fails closed
      await expect(manager.unwrapCombined(upgradedValue, aad, prodNoKekEnv)).rejects.toThrow(
        /restore GATEWAY_KEK/i,
      );

      // 5. Concurrent cold-start SecretBox instances with storage converge on one persisted KEK
      sql.exec('DELETE FROM gateway_meta');
      const prodManagedKekEnv: Env = { ...prodNoKekEnv, ALLOW_MANAGED_KEK: 'true' };
      const boxA = new SecretBox(sql, prodManagedKekEnv, state.storage);
      const boxB = new SecretBox(sql, prodManagedKekEnv, state.storage);
      const [encA, encB] = await Promise.all([
        boxA.encryptSecret('cred-a', 'openai', 'sk-secret-a'),
        boxB.encryptSecret('cred-b', 'openai', 'sk-secret-b'),
      ]);
      const freshBox = new SecretBox(sql, prodManagedKekEnv, state.storage);
      expect(
        await freshBox.decryptSecret({
          id: 'cred-a',
          service: 'openai',
          secret_ciphertext: encA.ciphertext,
          secret_iv: encA.iv,
        } as Parameters<SecretBox['decryptSecret']>[0]),
      ).toBe('sk-secret-a');
      expect(
        await freshBox.decryptSecret({
          id: 'cred-b',
          service: 'openai',
          secret_ciphertext: encB.ciphertext,
          secret_iv: encB.iv,
        } as Parameters<SecretBox['decryptSecret']>[0]),
      ).toBe('sk-secret-b');
    });
  });

  it('builds canonical R2 keys for mail objects and Bitwarden attachments', () => {
    const idId = '11111111-1111-4111-8111-111111111111';
    const msgId = '22222222-2222-4222-8222-222222222222';
    expect(mailR2Keys(idId, msgId)).toEqual({
      raw: `mail/${idId}/${msgId}.eml`,
      html: `mail/${idId}/${msgId}.html`,
      imagesHtml: `mail/${idId}/${msgId}.images.html`,
    });

    const cipherId = '33333333-3333-4333-8333-333333333333';
    const attachId = '44444444-4444-4444-8444-444444444444';
    expect(bwAttachmentR2Key(cipherId, attachId)).toBe(
      `bw-attachments/${cipherId}/${attachId}`,
    );
  });

  it('writes exactly one identity.created audit row on alias-compat and attributes agent mail.manage alias updates', async () => {
    const { cookie } = await seedOwner({ domain: 'example.com' });

    const keyRes = await api('/api/v1/alias-keys', {
      method: 'POST',
      cookie,
      body: { label: 'Bitwarden Mobile' },
    });
    expect(keyRes.status).toBe(201);
    const aliasKey = await readJson<AliasKeyCreatedDTO>(keyRes);

    const slRes = await SELF.fetch(
      `${TEST_ORIGIN}/api/alias/random/new?hostname=acme.example.com`,
      {
        method: 'POST',
        headers: {
          Authentication: aliasKey.token,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ note: 'Acme login' }),
      },
    );
    expect(slRes.status).toBe(201);
    const createdAlias = await readJson<{ id: string; email: string }>(slRes);

    const auditAfterCreate = await readJson<{ items: AuditEntryDTO[] }>(
      await api('/api/v1/audit?limit=50', { cookie }),
    );
    const matchingCreates = auditAfterCreate.items.filter(
      (entry) =>
        entry.event === 'identity.created' && entry.detail.identityId === createdAlias.id,
    );
    expect(matchingCreates).toHaveLength(1);
    expect(matchingCreates[0]!.actor).toBe(`alias_key:${aliasKey.id}`);
    expect(matchingCreates[0]!.detail.via).toBe('alias_compat');

    // Create an AI agent with mail:manage permission and pause the alias via MCP clavis_mail_manage
    const agent = await readJson<AgentConnectionCreatedDTO>(
      await api('/api/v1/gateway/agents', {
        method: 'POST',
        cookie,
        body: { name: 'Mail Ops Bot', defaultTier: 'read' },
      }),
    );
    expect(
      (
        await api('/api/v1/gateway/rules', {
          method: 'PUT',
          cookie,
          body: {
            agentId: agent.id,
            targetKind: 'wildcard',
            targetPattern: '*',
            connectorFamily: 'mail',
            tier: 'manage',
          },
        })
      ).status,
    ).toBe(200);

    const manageRes = await api('/mcp', {
      method: 'POST',
      bearer: agent.token,
      body: {
        jsonrpc: '2.0',
        id: 1,
        method: 'tools/call',
        params: {
          name: 'clavis_mail_manage',
          arguments: {
            action: 'pause_alias',
            identityId: createdAlias.id,
          },
        },
      },
    });
    expect(manageRes.status).toBe(200);
    const manageRpc = await readJson<{ result: { isError: boolean } }>(manageRes);
    expect(manageRpc.result.isError).toBe(false);

    const auditAfterManage = await readJson<{ items: AuditEntryDTO[] }>(
      await api('/api/v1/audit?limit=50', { cookie }),
    );
    const matchingUpdates = auditAfterManage.items.filter(
      (entry) =>
        entry.event === 'identity.updated' && entry.detail.identityId === createdAlias.id,
    );
    expect(matchingUpdates).toHaveLength(1);
    expect(matchingUpdates[0]!.actor).toBe(`agent:${agent.id}`);
  });

  it('strictly rejects malformed UUID message IDs on routes/mail.ts', async () => {
    const { cookie } = await seedOwner({ domain: 'example.com' });
    const identity = await createIdentity(cookie, 'https://strict-uuid.example.com');

    // 36 hyphens previously bypassed the loose `/^[0-9a-f-]{36}$/i` regex
    const allHyphens = '-'.repeat(36);
    const badGet = await api(`/api/v1/mail/${allHyphens}?identityId=${identity.id}`, { cookie });
    expect(badGet.status).toBe(400);
    const badGetBody = await readJson<{ error: { code: string } }>(badGet);
    expect(badGetBody.error.code).toBe('invalid_message_id');

    // Non-RFC-4122 nil UUID (version 0 / variant 0) is rejected by strict isUuid
    const nilUuid = '00000000-0000-0000-0000-000000000000';
    const badRead = await api(`/api/v1/mail/${nilUuid}/read?identityId=${identity.id}`, {
      method: 'POST',
      cookie,
    });
    expect(badRead.status).toBe(400);
    expect((await readJson<{ error: { code: string } }>(badRead)).error.code).toBe(
      'invalid_message_id',
    );

    const badDelete = await api(`/api/v1/mail/not-a-uuid?identityId=${identity.id}`, {
      method: 'DELETE',
      cookie,
    });
    expect(badDelete.status).toBe(400);
    expect((await readJson<{ error: { code: string } }>(badDelete)).error.code).toBe(
      'invalid_message_id',
    );
  });

  it('enforces active credential status and tool attribution on GatewayDO /owner-unwrap', async () => {
    const { cookie } = await seedOwner({ domain: 'example.com' });

    const cred = await readJson<ServiceCredentialDTO>(
      await api('/api/v1/gateway/credentials', {
        method: 'POST',
        cookie,
        body: {
          service: 'Resend',
          label: 'Paused Resend Key',
          ownerMode: 'human',
          allowedDomains: ['api.resend.com'],
          allowedMethods: ['GET', 'POST'],
          probeUrl: 'https://api.resend.com/domains',
          secretValue: 're_secret_inactive_123456',
        },
      }),
    );

    expect(
      (
        await api(`/api/v1/gateway/credentials/${cred.id}`, {
          method: 'PATCH',
          cookie,
          body: { status: 'paused' },
        })
      ).status,
    ).toBe(200);

    // Owner probe route rejects paused credentials with 403 and preserves { ok: false, error } envelope
    const probeRes = await api(`/api/v1/gateway/credentials/${cred.id}/probe`, {
      method: 'POST',
      cookie,
      body: {},
    });
    expect(probeRes.status).toBe(403);
    const probeBody = await readJson<{ ok: boolean; error: string; auditId?: string }>(probeRes);
    expect(probeBody.ok).toBe(false);
    expect(probeBody.error).toContain('paused');
    expect(probeBody.auditId).toBeTruthy();

    // Direct /owner-unwrap for mail.send rejects paused credentials and attributes toolName=mail.send + POST
    const gateway = env.GATEWAY.get(env.GATEWAY.idFromName('owner'));
    const unwrapRes = await doPost<{
      authorized: boolean;
      status?: number;
      error?: string;
      auditId?: string;
    }>(gateway, '/owner-unwrap', {
      credentialId: cred.id,
      toolName: 'mail.send',
      httpMethod: 'POST',
      url: 'https://api.resend.com/emails',
      allowLocalhostHttp: true,
    });
    expect(unwrapRes.authorized).toBe(false);
    expect(unwrapRes.status).toBe(403);
    expect(unwrapRes.error).toContain('paused');

    const gwAudit = await readJson<{ items: CustodyAuditEntryDTO[] }>(
      await api('/api/v1/gateway/audit?limit=10', { cookie }),
    );
    const mailRefusal = gwAudit.items.find((row) => row.id === unwrapRes.auditId);
    expect(mailRefusal).toBeTruthy();
    expect(mailRefusal?.toolName).toBe('mail.send');
    expect(mailRefusal?.httpMethod).toBe('POST');
    expect(mailRefusal?.outcome).toBe('refused');
  });

  it('respects custom_domain_cleared_env in resolveVapidSubject', () => {
    expect(
      resolveVapidSubject({
        env: { APP_DOMAIN: 'clavis.example.com' },
        storedCustomDomain: null,
        customDomainClearedEnv: 'clavis.example.com',
        requestOrigin: 'https://clavis.workers.dev',
      }),
    ).toBe('https://clavis.workers.dev');

    expect(
      resolveVapidSubject({
        env: { APP_DOMAIN: 'clavis.example.com' },
        storedCustomDomain: null,
        customDomainClearedEnv: 'clavis.example.com',
        requestOrigin: 'http://127.0.0.1:8787',
      }),
    ).toBe(DEFAULT_VAPID_SUBJECT);
  });

  it('normalizes allowedDomains via Zod transform on credential create/update and rejects malformed patterns', async () => {
    const { cookie } = await seedOwner({ domain: 'example.com' });

    const createRes = await api('/api/v1/gateway/credentials', {
      method: 'POST',
      cookie,
      body: {
        service: 'Acme API',
        label: 'Normalized Domains Key',
        allowedDomains: ['  API.ACME.EXAMPLE. ', '*.Sub.Acme.EXAMPLE'],
        secretValue: 'sk_norm_test_123456',
      },
    });
    expect(createRes.status).toBe(201);
    const created = await readJson<ServiceCredentialDTO>(createRes);
    expect(created.allowedDomains).toEqual(['api.acme.example', '*.sub.acme.example']);

    const badCreate = await api('/api/v1/gateway/credentials', {
      method: 'POST',
      cookie,
      body: {
        service: 'Bad API',
        label: 'Malformed Domain',
        allowedDomains: ['https://api.acme.example/path'],
        secretValue: 'sk_bad_test_123456',
      },
    });
    expect(badCreate.status).toBe(400);

    const patchRes = await api(`/api/v1/gateway/credentials/${created.id}`, {
      method: 'PATCH',
      cookie,
      body: {
        allowedDomains: ['  *.RESEND.COM. '],
      },
    });
    expect(patchRes.status).toBe(200);
    const updated = await readJson<ServiceCredentialDTO>(patchRes);
    expect(updated.allowedDomains).toEqual(['*.resend.com']);

    const badPatch = await api(`/api/v1/gateway/credentials/${created.id}`, {
      method: 'PATCH',
      cookie,
      body: {
        allowedDomains: ['*'],
      },
    });
    expect(badPatch.status).toBe(400);
  });

  it('handles empty optional JSON bodies and preserves custom error codes via parseOptionalJson', async () => {
    const { cookie } = await seedOwner({ domain: 'example.com' });

    // Empty body defaults to purpose='register'
    const emptyChallenge = await SELF.fetch(`${TEST_ORIGIN}/api/v1/gateway/webauthn/challenges`, {
      method: 'POST',
      headers: { Cookie: cookie, Origin: TEST_ORIGIN },
    });
    expect(emptyChallenge.status).toBe(201);
    const challengeBody = await readJson<{ purpose: string; challenge: string }>(emptyChallenge);
    expect(challengeBody.purpose).toBe('register');
    expect(challengeBody.challenge.length).toBeGreaterThan(10);

    // Invalid payload rejected with 400 invalid_request
    const badChallenge = await api('/api/v1/gateway/webauthn/challenges', {
      method: 'POST',
      cookie,
      body: { purpose: 'invalid_purpose' },
    });
    expect(badChallenge.status).toBe(400);
    expect((await readJson<{ error: { code: string } }>(badChallenge)).error.code).toBe(
      'invalid_request',
    );

    // Empty body on /settings/domain/verify without configured domain returns custom_domain_missing
    const emptyVerify = await SELF.fetch(`${TEST_ORIGIN}/api/v1/settings/domain/verify`, {
      method: 'POST',
      headers: { Cookie: cookie, Origin: TEST_ORIGIN },
    });
    expect(emptyVerify.status).toBe(400);
    expect((await readJson<{ error: { code: string } }>(emptyVerify)).error.code).toBe(
      'custom_domain_missing',
    );

    // Invalid type on /settings/domain/verify preserves invalid_custom_domain code
    const badVerify = await api('/api/v1/settings/domain/verify', {
      method: 'POST',
      cookie,
      body: { customDomain: '' },
    });
    expect(badVerify.status).toBe(400);
    expect((await readJson<{ error: { code: string } }>(badVerify)).error.code).toBe(
      'invalid_custom_domain',
    );
  });
});
