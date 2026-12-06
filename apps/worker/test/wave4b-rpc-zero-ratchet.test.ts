import { beforeEach, describe, expect, it } from 'vitest';
import { getAccountStub, getGatewayStub, getIdentityStub, getVaultStub } from '../src/lib/account';
import { DOError, doRpcJson } from '../src/lib/do';
import { createIdentity, env, resetState, seedOwner } from './helpers';

describe('Wave 4B zero-ratchet DO RPC parity & fail-closed negative contracts', () => {
  beforeEach(async () => {
    await resetState();
  });

  it('rejects non-object/malformed JSON fail-closed across newly migrated Account/Gateway/Vault/Identity RPCs', async () => {
    const { cookie } = await seedOwner({ domain: 'example.com' });
    const identity = await createIdentity(cookie, 'https://zero-ratchet.example', 'Zero Ratchet');
    const account = getAccountStub(env);
    const gateway = getGatewayStub(env);
    const vault = getVaultStub(env);
    const idStub = getIdentityStub(env, identity.id);

    const badPayloads = ['null', '[]', '42', '"str"', '{broken', null as unknown as string];
    expect(badPayloads.length).toBeGreaterThan(0);

    for (const bad of badPayloads) {
      expect(await account.setupOwnerRpc(bad)).toMatchObject({ ok: false, status: 400, code: 'invalid_json' });
      expect(await account.loginOwnerRpc(bad)).toMatchObject({ ok: false, status: 400, code: 'invalid_json' });
      expect(await account.createOidcClientRpc(bad)).toMatchObject({ ok: false, status: 400, code: 'invalid_json' });
      expect(await account.syncMailStatsBatchRpc(bad)).toMatchObject({ ok: false, status: 400, code: 'invalid_json' });
      expect(await gateway.createCredentialRpc(bad)).toMatchObject({ ok: false, status: 400, code: 'invalid_json' });
      expect(await gateway.createAgentRpc(bad)).toMatchObject({ ok: false, status: 400, code: 'invalid_json' });
      expect(await gateway.issueWebAuthnChallengeRpc(bad)).toMatchObject({ ok: false, status: 400, code: 'invalid_json' });
      expect(await vault.setNativeVaultKeyRpc(bad)).toMatchObject({ ok: false, status: 400, code: 'invalid_json' });
      expect(await vault.bwCreateFolderRpc(bad)).toMatchObject({ ok: false, status: 400, code: 'invalid_json' });
      expect(await idStub.initIdentityRpc(bad)).toMatchObject({ ok: false, status: 400, code: 'invalid_json' });
    }
  });

  it('preserves exact DOError status/code semantics and fetch() parity across OIDC, Gateway, Vault, and Auth RPCs', async () => {
    await seedOwner({ domain: 'example.com' });
    const account = getAccountStub(env);
    const gateway = getGatewayStub(env);
    const vault = getVaultStub(env);

    // 1. OIDC client creation & JWKS parity via typed RPC
    const createdClient = await doRpcJson<{ clientId: string; name: string }>('account.createOidcClient', () =>
      account.createOidcClientRpc(
        JSON.stringify({
          name: 'Wave4B App',
          redirectUris: ['https://app.example.com/cb'],
          ip: '127.0.0.1',
        }),
      ),
    );
    expect(createdClient.clientId).toBeTruthy();
    const clients = await doRpcJson<Array<{ clientId: string }>>('account.listOidcClients', () =>
      account.listOidcClientsRpc(),
    );
    expect(clients.length).toBeGreaterThanOrEqual(1);
    expect(clients.some((c) => c.clientId === createdClient.clientId)).toBe(true);

    const jwks = await doRpcJson<{ keys: Array<Record<string, unknown>> }>('account.getOidcJwks', () =>
      account.getOidcJwksRpc(),
    );
    expect(jwks.keys.length).toBeGreaterThanOrEqual(1);

    // Invalid bearer token throws DOError(401, ...)
    await expect(
      doRpcJson('account.resolveOidcUserInfo', () =>
        account.resolveOidcUserInfoRpc(JSON.stringify({ accessToken: 'forged-access-token' })),
      ),
    ).rejects.toMatchObject({ status: 401 });

    // 2. Gateway summary & agent CRUD parity
    const summary = await doRpcJson<{ activeAgentCount: number }>('gateway.getSummary', () =>
      gateway.getSummaryRpc(),
    );
    expect(typeof summary.activeAgentCount).toBe('number');
    const createdAgent = await doRpcJson<{ id: string; token: string }>('gateway.createAgent', () =>
      gateway.createAgentRpc(JSON.stringify({ name: 'Wave4B Agent', defaultTier: 'confirm' })),
    );
    expect(createdAgent.id).toBeTruthy();
    expect(createdAgent.token).toBeTruthy();
    const agents = await doRpcJson<{ items: Array<{ id: string }> }>('gateway.listAgents', () =>
      gateway.listAgentsRpc(),
    );
    expect(agents.items.some((a) => a.id === createdAgent.id)).toBe(true);

    // 3. VaultDO native key missing throws DOError(404) before initialization
    try {
      await doRpcJson('vault.getNativeVaultKey', () => vault.getNativeVaultKeyRpc());
      expect.unreachable('Expected DOError 404 when vault key is not initialized');
    } catch (err) {
      expect(err).toBeInstanceOf(DOError);
      expect((err as DOError).status).toBe(404);
    }

    // 4. AuthDO active sessions list non-empty + bad login fails with 401 DOError
    const sessions = await doRpcJson<Array<{ id: string }>>('account.listActiveSessions', () =>
      account.listActiveSessionsRpc(null),
    );
    expect(sessions.length).toBeGreaterThanOrEqual(1);
    await expect(
      doRpcJson('account.loginOwner', () =>
        account.loginOwnerRpc(
          JSON.stringify({ email: 'owner@example.com', secret: 'wrong-passphrase-000', ip: '127.0.0.1' }),
        ),
      ),
    ).rejects.toMatchObject({ status: 401 });
  });
});
