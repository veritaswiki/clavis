import { runInDurableObject } from 'cloudflare:test';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import {
  bytesToBase64,
  bytesToBase64Url,
  createVaultKdf,
  deriveVaultKey,
  encryptVaultItem,
  utf8,
  vaultItemAad,
  type VaultItemPlaintext,
  type WebAuthnCredentialDTO,
} from '@clavis/shared';
import { createApp } from '../src/app';
import { consumeOwnerAuthProof, verifyOwnerPassphrase } from '../src/durable/account/auth';
import { migrateAccountSchema } from '../src/durable/account/schema';
import type { AccountStore } from '../src/durable/account/types';
import { ensureVapidRecord } from '../src/durable/account/vapid-keys';
import type { Env } from '../src/env';
import { DoSql, SlidingWindowRateLimiter } from '../src/lib/do-sql';
import {
  signPasskeyDeleteProof,
  verifyPasskeyDeleteProof,
  type OwnerAuthProof,
} from '../src/lib/owner-auth-proof';
import {
  TEST_ORIGIN,
  TEST_SECRET,
  api,
  createIdentity,
  env,
  readJson,
  resetState,
  seedOwner,
} from './helpers';

const STRONG_KEK = 'perf-sec-external-kek-at-least-32-characters-2026';
const OTHER_KEK = 'different-external-kek-at-least-32-characters-2026';

async function generateVapidRawPair(): Promise<{ publicKey: string; privateKey: string }> {
  const pair = (await crypto.subtle.generateKey(
    { name: 'ECDSA', namedCurve: 'P-256' },
    true,
    ['sign', 'verify'],
  )) as CryptoKeyPair;
  const rawPub = new Uint8Array(
    (await crypto.subtle.exportKey('raw', pair.publicKey)) as ArrayBuffer,
  );
  const jwk = (await crypto.subtle.exportKey('jwk', pair.privateKey)) as JsonWebKey;
  return {
    publicKey: bytesToBase64Url(rawPub),
    privateKey: jwk.d!,
  };
}

async function registerPasskey(cookie: string, label: string): Promise<WebAuthnCredentialDTO> {
  const pair = (await crypto.subtle.generateKey(
    { name: 'ECDSA', namedCurve: 'P-256' },
    true,
    ['sign', 'verify'],
  )) as CryptoKeyPair;
  const spki = bytesToBase64(
    new Uint8Array((await crypto.subtle.exportKey('spki', pair.publicKey)) as ArrayBuffer),
  );
  const chalRes = await api('/api/v1/gateway/webauthn/challenges', {
    method: 'POST',
    cookie,
    body: { purpose: 'register' },
  });
  expect(chalRes.status).toBe(201);
  const chal = await readJson<{ id: string; challenge: string }>(chalRes);
  const clientDataJSON = bytesToBase64(
    utf8(
      JSON.stringify({
        type: 'webauthn.create',
        challenge: bytesToBase64(utf8(chal.challenge)),
        origin: TEST_ORIGIN,
      }),
    ),
  );
  const regRes = await api('/api/v1/gateway/webauthn/credentials', {
    method: 'POST',
    cookie,
    body: {
      credentialId: `pk-${crypto.randomUUID()}`,
      label,
      publicKeySpki: spki,
      challengeId: chal.id,
      clientDataJSON,
    },
  });
  expect(regRes.status).toBe(201);
  return readJson<WebAuthnCredentialDTO>(regRes);
}

describe('Phase B Worker performance & security hardening', () => {
  beforeEach(async () => {
    await resetState();
  });

  // ------------------------------------------------------------------ PD-02: VAPID encryption at rest

  it('PD-02: encrypts VAPID private key at rest (managed:v1: -> wrapped:v1:) and fails closed when GATEWAY_KEK is removed', async () => {
    const account = env.ACCOUNT.get(env.ACCOUNT.idFromName('owner'));
    await runInDurableObject(account, async (_instance, state) => {
      const db = new DoSql(state.storage.sql);
      migrateAccountSchema(db);
      db.exec('DELETE FROM meta');

      const makeStore = (overrideEnv: Partial<Env>): AccountStore => ({
        db,
        storage: state.storage,
        rateLimiter: new SlidingWindowRateLimiter(db, 'rate_limits'),
        env: {
          ...env,
          VAPID_PUBLIC_KEY: undefined,
          VAPID_PRIVATE_KEY: undefined,
          VAPID_SUBJECT: undefined,
          ...overrideEnv,
        },
      });

      // Weak GATEWAY_KEK in production fails closed before writing any key material
      await expect(
        ensureVapidRecord(makeStore({ ENVIRONMENT: 'production', GATEWAY_KEK: 'too-short' })),
      ).rejects.toThrow(/at least 32 characters/i);
      expect(db.getMeta('meta', 'vapid_private_key_v1')).toBeNull();

      // Zero-config production deploy without GATEWAY_KEK wraps with managed:v1:
      const first = await ensureVapidRecord(
        makeStore({ ENVIRONMENT: 'production', GATEWAY_KEK: undefined }),
      );
      expect(first.source).toBe('managed');
      const storedManaged = db.getMeta('meta', 'vapid_private_key_v1');
      expect(storedManaged?.startsWith('managed:v1:')).toBe(true);
      expect(storedManaged).not.toContain(first.privateKey);
      expect(db.getMeta('meta', 'vapid_wrap_key_v1')).toBeTruthy();

      // Reload without GATEWAY_KEK unwraps identical keypair
      const reloaded = await ensureVapidRecord(
        makeStore({ ENVIRONMENT: 'production', GATEWAY_KEK: undefined }),
      );
      expect(reloaded.publicKey).toBe(first.publicKey);
      expect(reloaded.privateKey).toBe(first.privateKey);

      // Adding external GATEWAY_KEK transparently upgrades managed:v1: -> wrapped:v1: and deletes wrap key
      const upgraded = await ensureVapidRecord(
        makeStore({ ENVIRONMENT: 'production', GATEWAY_KEK: STRONG_KEK }),
      );
      expect(upgraded.publicKey).toBe(first.publicKey);
      expect(upgraded.privateKey).toBe(first.privateKey);

      const storedWrapped = db.getMeta('meta', 'vapid_private_key_v1');
      expect(storedWrapped?.startsWith('wrapped:v2:')).toBe(true);
      expect(storedWrapped).not.toContain(first.privateKey);
      expect(db.getMeta('meta', 'vapid_wrap_key_v1')).toBeNull();

      // Removing external GATEWAY_KEK after upgrade fails closed and preserves stored ciphertext
      await expect(
        ensureVapidRecord(makeStore({ ENVIRONMENT: 'production', GATEWAY_KEK: undefined })),
      ).rejects.toThrow(/restore GATEWAY_KEK/i);
      expect(db.getMeta('meta', 'vapid_private_key_v1')).toBe(storedWrapped);
    });
  });

  it('PD-02: transparently auto-upgrades legacy plaintext vapid_private_key_v1 in place without rotating keys', async () => {
    const account = env.ACCOUNT.get(env.ACCOUNT.idFromName('owner'));
    const legacyPair = await generateVapidRawPair();

    await runInDurableObject(account, async (_instance, state) => {
      const db = new DoSql(state.storage.sql);
      migrateAccountSchema(db);
      db.exec('DELETE FROM meta');

      // Seed legacy v0.1.x plaintext VAPID keypair directly in AccountDO.meta
      db.setMeta('meta', 'vapid_public_key_v1', legacyPair.publicKey);
      db.setMeta('meta', 'vapid_private_key_v1', legacyPair.privateKey);

      const makeStore = (overrideEnv: Partial<Env>): AccountStore => ({
        db,
        storage: state.storage,
        rateLimiter: new SlidingWindowRateLimiter(db, 'rate_limits'),
        env: {
          ...env,
          VAPID_PUBLIC_KEY: undefined,
          VAPID_PRIVATE_KEY: undefined,
          VAPID_SUBJECT: undefined,
          ...overrideEnv,
        },
      });

      // Reading under production without GATEWAY_KEK returns the exact legacy key and re-wraps to managed:v1:
      const resolved = await ensureVapidRecord(
        makeStore({ ENVIRONMENT: 'production', GATEWAY_KEK: undefined }),
      );
      expect(resolved.publicKey).toBe(legacyPair.publicKey);
      expect(resolved.privateKey).toBe(legacyPair.privateKey);

      const migratedStored = db.getMeta('meta', 'vapid_private_key_v1');
      expect(migratedStored?.startsWith('managed:v1:')).toBe(true);
      expect(migratedStored).not.toContain(legacyPair.privateKey);

      // Re-seed plaintext and verify direct upgrade under external GATEWAY_KEK -> wrapped:v1:
      db.setMeta('meta', 'vapid_private_key_v1', legacyPair.privateKey);
      db.deleteMeta('meta', 'vapid_wrap_key_v1');

      const externalResolved = await ensureVapidRecord(
        makeStore({ ENVIRONMENT: 'production', GATEWAY_KEK: STRONG_KEK }),
      );
      expect(externalResolved.publicKey).toBe(legacyPair.publicKey);
      expect(externalResolved.privateKey).toBe(legacyPair.privateKey);
      const externalStored = db.getMeta('meta', 'vapid_private_key_v1');
      expect(externalStored?.startsWith('wrapped:v2:')).toBe(true);
      expect(externalStored).not.toContain(legacyPair.privateKey);
      expect(db.getMeta('meta', 'vapid_wrap_key_v1')).toBeNull();
    });
  });

  it('PD-02: stores encrypted VAPID private key via HTTP push settings API (never plaintext)', async () => {
    const { cookie } = await seedOwner();
    const res = await api('/api/v1/settings/push/subscriptions', { cookie });
    expect(res.status).toBe(200);
    const body = await readJson<{ vapidPublicKey: string | null }>(res);
    expect(body.vapidPublicKey).toBeTruthy();

    const account = env.ACCOUNT.get(env.ACCOUNT.idFromName('owner'));
    const stored = await runInDurableObject(account, (_instance, state) => {
      const db = new DoSql(state.storage.sql);
      return {
        pub: db.getMeta('meta', 'vapid_public_key_v1'),
        priv: db.getMeta('meta', 'vapid_private_key_v1'),
      };
    });
    expect(stored.pub).toBe(body.vapidPublicKey);
    expect(
      stored.priv?.startsWith('wrapped:v2:') ||
        stored.priv?.startsWith('wrapped:v1:') ||
        stored.priv?.startsWith('managed:v1:'),
    ).toBe(true);
  });

  // ------------------------------------------------------------------ PD-03: Vault migration fast path

  it('PD-03: settles legacy_migration_complete in VaultDO, skips redundant RPCs on hot path, and still migrates legacy IdentityDO items', async () => {
    const { cookie } = await seedOwner();
    const identity = await createIdentity(cookie, 'https://legacy-fastpath.example');

    const kdf = createVaultKdf(100_000);
    const key = await deriveVaultKey('vault-fast-path-master-passphrase', kdf);
    const legacyItemId = crypto.randomUUID();
    const plaintext: VaultItemPlaintext = {
      label: 'Legacy FastPath Item',
      username: 'alice@example.com',
      password: 'FastPath!Password9',
      url: 'https://legacy-fastpath.example',
    };
    const legacyBlob = await encryptVaultItem(key, plaintext, vaultItemAad(identity.id, legacyItemId));

    // Seed legacy v0.1.0 item directly in IdentityDO before unscoped migration settles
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

    // First unscoped GET /api/v1/vault migrates legacy item AND settles legacy_migration_complete = '1'
    const firstListRes = await api('/api/v1/vault', { cookie });
    expect(firstListRes.status).toBe(200);
    const firstList = await readJson<Record<string, unknown>>(firstListRes);
    expect(Object.keys(firstList).sort()).toEqual(['items', 'revision']);
    expect((firstList.items as Array<{ id: string }>).map((i) => i.id)).toEqual([legacyItemId]);

    const settledFlag = await runInDurableObject(
      env.VAULT.get(env.VAULT.idFromName('owner')),
      (_instance, state) =>
        new DoSql(state.storage.sql).getMeta('vault_meta', 'legacy_migration_complete'),
    );
    expect(settledFlag).toBe('1');

    // Create a brand-new identity AFTER settling — steady-state calls must make 0 extra RPCs
    const secondIdentity = await createIdentity(cookie, 'https://post-settle.example');

    // Instrument DO namespaces to assert zero redundant RPCs on steady-state hot paths
    const accountPaths: string[] = [];
    const vaultPaths: string[] = [];
    const identityPaths: string[] = [];

    const wrapNamespace = <T extends Rpc.DurableObjectBranded | undefined>(
      ns: DurableObjectNamespace<T>,
      log: string[],
    ): DurableObjectNamespace<T> =>
      new Proxy(ns, {
        get(target, prop, receiver) {
          if (prop === 'get') {
            return (id: DurableObjectId) => {
              const stub = target.get(id);
              return new Proxy(stub, {
                get(stubTarget, stubProp) {
                  if (stubProp === 'fetch') {
                    return (input: RequestInfo | URL, init?: RequestInit) => {
                      const rawUrl =
                        typeof input === 'string'
                          ? input
                          : input instanceof URL
                            ? input.toString()
                            : input.url;
                      const parsed = new URL(rawUrl);
                      log.push(`${parsed.pathname}${parsed.search}`);
                      return stubTarget.fetch(input, init);
                    };
                  }
                  const val = Reflect.get(stubTarget, stubProp, stubTarget);
                  if (typeof val === 'function') {
                    return (...args: unknown[]) => {
                      if (stubProp === 'listNativeItemsRpc') {
                        log.push(args[0] ? `/native/items?identityId=${encodeURIComponent(String(args[0]))}` : '/native/items');
                      } else if (stubProp === 'deltaNativeItemsRpc') {
                        log.push(args[0] ? `/native/delta?${String(args[0])}` : '/native/delta');
                      } else if (stubProp === 'createNativeItemRpc') {
                        log.push('/native/items');
                      } else if (stubProp === 'pendingLegacyImportsRpc') {
                        log.push('/native/legacy-pending');
                      } else if (stubProp === 'importLegacyVaultRpc') {
                        log.push('/native/import-legacy');
                      } else if (stubProp === 'markLegacyMigrationCompleteRpc') {
                        log.push('/native/legacy-complete');
                      } else if (stubProp === 'listIdentitiesRpc') {
                        log.push('/identities');
                      } else if (stubProp === 'exportLegacyVaultRpc') {
                        log.push('/vault/export');
                      }
                      return Reflect.apply(val, stubTarget, args);
                    };
                  }
                  return val;
                },
              });
            };
          }
          const val = Reflect.get(target, prop, receiver);
          return typeof val === 'function' ? val.bind(target) : val;
        },
      });

    const spyEnv: Env = {
      ...env,
      ACCOUNT: wrapNamespace(env.ACCOUNT, accountPaths),
      VAULT: wrapNamespace(env.VAULT, vaultPaths),
      IDENTITY: wrapNamespace(env.IDENTITY, identityPaths),
    };
    const app = createApp();

    // Steady-state unscoped GET /api/v1/vault
    const hotListRes = await app.fetch(
      new Request(`${TEST_ORIGIN}/api/v1/vault`, {
        headers: { cookie, origin: TEST_ORIGIN },
      }),
      spyEnv,
    );
    expect(hotListRes.status).toBe(200);
    const hotList = await readJson<Record<string, unknown>>(hotListRes);
    expect(Object.keys(hotList).sort()).toEqual(['items', 'revision']);
    expect(accountPaths).not.toContain('/identities');
    expect(vaultPaths).toEqual(['/native/items']);
    expect(identityPaths).toEqual([]);

    // Steady-state GET /api/v1/vault/delta?since=0
    accountPaths.length = 0;
    vaultPaths.length = 0;
    identityPaths.length = 0;
    const hotDeltaRes = await app.fetch(
      new Request(`${TEST_ORIGIN}/api/v1/vault/delta?since=0`, {
        headers: { cookie, origin: TEST_ORIGIN },
      }),
      spyEnv,
    );
    expect(hotDeltaRes.status).toBe(200);
    const hotDelta = await readJson<Record<string, unknown>>(hotDeltaRes);
    expect('legacyMigrated' in hotDelta).toBe(false);
    expect(accountPaths).not.toContain('/identities');
    expect(vaultPaths).toEqual(['/native/delta?since=0']);
    expect(identityPaths).toEqual([]);

    // Steady-state POST /api/v1/vault for newly created identity skips /native/legacy-pending & IdentityDO
    accountPaths.length = 0;
    vaultPaths.length = 0;
    identityPaths.length = 0;
    const newItemId = crypto.randomUUID();
    const newBlob = await encryptVaultItem(
      key,
      { ...plaintext, label: 'Post-Settle Item' },
      vaultItemAad(secondIdentity.id, newItemId),
    );
    const hotCreateRes = await app.fetch(
      new Request(`${TEST_ORIGIN}/api/v1/vault`, {
        method: 'POST',
        headers: { cookie, origin: TEST_ORIGIN, 'content-type': 'application/json' },
        body: JSON.stringify({
          identityId: secondIdentity.id,
          id: newItemId,
          kind: 'password',
          blob: newBlob,
        }),
      }),
      spyEnv,
    );
    expect(hotCreateRes.status).toBe(201);
    expect(vaultPaths).toEqual(['/native/items']);
    expect(identityPaths).toEqual([]);

    // If a legacy item IS written directly to IdentityDO /vault afterwards, flag resets and item migrates
    const lateLegacyId = crypto.randomUUID();
    const lateBlob = await encryptVaultItem(
      key,
      { ...plaintext, label: 'Late Legacy' },
      vaultItemAad(secondIdentity.id, lateLegacyId),
    );
    const secondIdentityStub = env.IDENTITY.get(env.IDENTITY.idFromName(secondIdentity.id));
    expect(
      (
        await secondIdentityStub.fetch('https://do/vault', {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ id: lateLegacyId, kind: 'password', blob: lateBlob }),
        })
      ).status,
    ).toBe(201);

    const afterLateRes = await api(`/api/v1/vault?identityId=${secondIdentity.id}`, { cookie });
    expect(afterLateRes.status).toBe(200);
    const afterLate = await readJson<{ items: Array<{ id: string }> }>(afterLateRes);
    expect(afterLate.items.map((i) => i.id)).toContain(lateLegacyId);
    expect(afterLate.items.map((i) => i.id)).toContain(newItemId);
  });

  // ------------------------------------------------------------------ Security headers, Cache-Control, Sec-Fetch-Site, Indexes

  it('enforces hardened security headers, Cache-Control no-store on APIs, immutable on /assets/*, and Sec-Fetch-Site CSRF defense', async () => {
    const { cookie } = await seedOwner();

    // API default Cache-Control, CORP, tightened Permissions-Policy
    const health = await api('/api/v1/health');
    expect(health.status).toBe(200);
    expect(health.headers.get('cache-control')).toBe('no-store, private');
    expect(health.headers.get('pragma')).toBe('no-cache');
    expect(health.headers.get('cross-origin-resource-policy')).toBe('same-origin');
    expect(health.headers.get('permissions-policy')).toBe(
      'camera=(), microphone=(), geolocation=(), payment=(), usb=(), bluetooth=(), interest-cohort=()',
    );

    const identities = await api('/api/v1/identities', { cookie });
    expect(identities.status).toBe(200);
    expect(identities.headers.get('cache-control')).toBe('no-store, private');
    expect(identities.headers.get('pragma')).toBe('no-cache');
    expect(identities.headers.get('cross-origin-resource-policy')).toBe('same-origin');

    // Explicit route Cache-Control is preserved (vault ETag revalidation & OIDC public discovery)
    const vaultRes = await api('/api/v1/vault', { cookie });
    expect(vaultRes.status).toBe(200);
    expect(vaultRes.headers.get('cache-control')).toBe('private, no-cache');

    const oidcDiscovery = await api('/.well-known/openid-configuration');
    expect(oidcDiscovery.status).toBe(200);
    expect(oidcDiscovery.headers.get('cache-control')).toBe('public, max-age=300');
    expect(oidcDiscovery.headers.get('cross-origin-resource-policy')).toBe('cross-origin');

    // Extension CORS relaxes CORP to cross-origin without weakening same-origin defaults
    const pairing = await api('/api/v1/auth/pairing-token', { method: 'POST', cookie });
    const { code } = await readJson<{ code: string }>(pairing);
    const paired = await api('/api/v1/auth/pair', {
      method: 'POST',
      origin: 'chrome-extension://clavisunittestext',
      body: { code },
    });
    expect(paired.status).toBe(200);
    expect(paired.headers.get('cross-origin-resource-policy')).toBe('cross-origin');
    const { token: extToken } = await readJson<{ token: string }>(paired);

    // /assets/* served via ASSETS fallback gets immutable cache headers on 2xx only
    const app = createApp();
    const mockAssets: Fetcher = {
      fetch: vi.fn(async (req: RequestInfo | URL) => {
        const pathname = new URL(typeof req === 'string' ? req : req instanceof URL ? req.toString() : req.url).pathname;
        if (pathname === '/assets/index-abc123.js') {
          return new Response('console.log("ok");', {
            status: 200,
            headers: { 'content-type': 'application/javascript' },
          });
        }
        return new Response('Not Found', { status: 404 });
      }),
    } as unknown as Fetcher;

    const assetOk = await app.fetch(new Request(`${TEST_ORIGIN}/assets/index-abc123.js`), {
      ...env,
      ASSETS: mockAssets,
    });
    expect(assetOk.status).toBe(200);
    expect(assetOk.headers.get('cache-control')).toBe('public, max-age=31536000, immutable');
    expect(assetOk.headers.get('cross-origin-resource-policy')).toBe('same-origin');

    const assetMissing = await app.fetch(new Request(`${TEST_ORIGIN}/assets/missing.js`), {
      ...env,
      ASSETS: mockAssets,
    });
    expect(assetMissing.status).toBe(404);
    expect(assetMissing.headers.get('cache-control')).toBeNull();

    // Sec-Fetch-Site: cross-site rejected with 403 CSRF_FAILED even if Origin matches
    const crossSite = await api('/api/v1/identities', {
      method: 'POST',
      cookie,
      origin: TEST_ORIGIN,
      headers: { 'sec-fetch-site': 'cross-site' },
      body: { origin: 'https://cross-site-blocked.example' },
    });
    expect(crossSite.status).toBe(403);
    expect((await readJson<{ error: { code: string } }>(crossSite)).error.code).toBe('CSRF_FAILED');

    // same-origin, same-site, none, and absent Sec-Fetch-Site remain allowed
    for (const siteHeader of ['same-origin', 'same-site', 'none']) {
      const okRes = await api('/api/v1/identities', {
        method: 'POST',
        cookie,
        origin: TEST_ORIGIN,
        headers: { 'sec-fetch-site': siteHeader },
        body: { origin: `https://${siteHeader}.example` },
      });
      expect(okRes.status, `Sec-Fetch-Site: ${siteHeader} should be allowed`).toBe(201);
    }

    // Bearer-authenticated state-changing requests are not blocked by Sec-Fetch-Site
    const bearerRes = await api('/api/v1/identities', {
      method: 'POST',
      bearer: extToken,
      origin: null,
      headers: { 'sec-fetch-site': 'cross-site' },
      body: { origin: 'https://bearer-allowed.example' },
    });
    expect(bearerRes.status).toBe(201);

    // Hot-query SQLite indexes exist in both AccountDO and GatewayDO
    const accountIndexes = await runInDurableObject(
      env.ACCOUNT.get(env.ACCOUNT.idFromName('owner')),
      (_instance, state) =>
        new DoSql(state.storage.sql)
          .all<{ name: string }>("SELECT name FROM sqlite_master WHERE type = 'index'")
          .map((r) => r.name),
    );
    for (const idx of [
      'sessions_expires',
      'extension_tokens_expires',
      'extension_tokens_active',
      'rate_limits_window',
      'oauth_codes_expires',
      'oauth_access_tokens_expires',
      'owner_auth_proofs_expires',
    ]) {
      expect(accountIndexes, `AccountDO missing index ${idx}`).toContain(idx);
    }

    // Trigger GatewayDO schema initialization
    const gwSummary = await api('/api/v1/gateway/summary', { cookie });
    expect(gwSummary.status).toBe(200);
    const gatewayIndexes = await runInDurableObject(
      env.GATEWAY.get(env.GATEWAY.idFromName('owner')),
      (_instance, state) =>
        new DoSql(state.storage.sql)
          .all<{ name: string }>("SELECT name FROM sqlite_master WHERE type = 'index'")
          .map((r) => r.name),
    );
    for (const idx of [
      'idx_gw_tool_usage_cred',
      'idx_gw_approvals_status_expires',
      'idx_gw_approvals_agent_status',
      'idx_gw_wa_challenges_expires',
      'idx_gw_trust_agent_expires',
      'idx_gw_drafts_status_updated',
      'idx_gw_drafts_status_created',
    ]) {
      expect(gatewayIndexes, `GatewayDO missing index ${idx}`).toContain(idx);
    }
  });

  // ------------------------------------------------------------------ Signed Passkey-Delete Proof

  it('enforces HMAC-SHA256 passkey-delete proof in GatewayDO and eliminates boolean privilege bypass', async () => {
    const { cookie } = await seedOwner();
    const pkA = await registerPasskey(cookie, 'MacBook Touch ID');
    const pkB = await registerPasskey(cookie, 'iPhone Face ID');
    const gateway = env.GATEWAY.get(env.GATEWAY.idFromName('owner'));

    // 1. Legacy raw boolean { ownerPassphraseVerified: true } is completely ignored -> 403 reauth_required
    const rawBoolRes = await gateway.fetch(
      `https://do/webauthn/credentials/${encodeURIComponent(pkA.id)}`,
      {
        method: 'DELETE',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ ownerPassphraseVerified: true }),
      },
    );
    expect(rawBoolRes.status).toBe(403);
    expect((await readJson<{ error: { code: string } }>(rawBoolRes)).error.code).toBe('reauth_required');

    // 2. Mint valid proof for pkA via AccountDO
    const validProofA = await signPasskeyDeleteProof(env, pkA.id);
    expect(validProofA).toBeTruthy();

    // 3. Tampered signature -> 403 invalid_auth_proof
    const tamperedSigRes = await gateway.fetch(
      `https://do/webauthn/credentials/${encodeURIComponent(pkA.id)}`,
      {
        method: 'DELETE',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          ownerAuthProof: { ...validProofA!, sig: `${validProofA!.sig}tampered` },
        }),
      },
    );
    expect(tamperedSigRes.status).toBe(403);
    expect((await readJson<{ error: { code: string } }>(tamperedSigRes)).error.code).toBe(
      'invalid_auth_proof',
    );

    // 4. Proof for pkA cannot delete pkB (neither with original credentialId nor mutated credentialId)
    const wrongTargetRes = await gateway.fetch(
      `https://do/webauthn/credentials/${encodeURIComponent(pkB.id)}`,
      {
        method: 'DELETE',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ ownerAuthProof: validProofA }),
      },
    );
    expect(wrongTargetRes.status).toBe(403);
    expect((await readJson<{ error: { code: string } }>(wrongTargetRes)).error.code).toBe(
      'invalid_auth_proof',
    );

    const mutatedCredIdRes = await gateway.fetch(
      `https://do/webauthn/credentials/${encodeURIComponent(pkB.id)}`,
      {
        method: 'DELETE',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ ownerAuthProof: { ...validProofA!, credentialId: pkB.id } }),
      },
    );
    expect(mutatedCredIdRes.status).toBe(403);

    // 5. Expired proof -> 403 invalid_auth_proof
    const expiredProof = await signPasskeyDeleteProof(
      env,
      pkA.id,
      new Date(Date.now() - 5_000).toISOString(),
    );
    const expiredRes = await gateway.fetch(
      `https://do/webauthn/credentials/${encodeURIComponent(pkA.id)}`,
      {
        method: 'DELETE',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ ownerAuthProof: expiredProof }),
      },
    );
    expect(expiredRes.status).toBe(403);
    expect((await readJson<{ error: { code: string } }>(expiredRes)).error.code).toBe(
      'invalid_auth_proof',
    );

    // 6. Valid proof bound to pkA succeeds (200) and leaves pkB intact
    const validDelRes = await gateway.fetch(
      `https://do/webauthn/credentials/${encodeURIComponent(pkA.id)}`,
      {
        method: 'DELETE',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ ownerAuthProof: validProofA }),
      },
    );
    expect(validDelRes.status).toBe(200);

    // 7. End-to-end HTTP route DELETE /api/v1/gateway/webauthn/credentials/:id with ownerPassphrase deletes pkB
    const e2eDelRes = await api(`/api/v1/gateway/webauthn/credentials/${pkB.id}`, {
      method: 'DELETE',
      cookie,
      body: { ownerPassphrase: TEST_SECRET },
    });
    expect(e2eDelRes.status).toBe(200);
  });

  it('supports signed passkey-delete proofs both with external GATEWAY_KEK and zero-config production AccountDO single-use store', async () => {
    await seedOwner();

    // A. External GATEWAY_KEK verification & fail-closed mismatch
    const prodExternalEnv: Env = { ...env, ENVIRONMENT: 'production', GATEWAY_KEK: STRONG_KEK };
    const prodOtherKekEnv: Env = { ...env, ENVIRONMENT: 'production', GATEWAY_KEK: OTHER_KEK };
    const prodNoKekEnv: Env = { ...env, ENVIRONMENT: 'production', GATEWAY_KEK: undefined };

    const credId = crypto.randomUUID();
    const extProof = await signPasskeyDeleteProof(prodExternalEnv, credId);
    expect(extProof).toBeTruthy();
    expect(await verifyPasskeyDeleteProof(prodExternalEnv, credId, extProof)).toBe(true);
    expect(await verifyPasskeyDeleteProof(prodOtherKekEnv, credId, extProof)).toBe(false);
    expect(await verifyPasskeyDeleteProof(prodNoKekEnv, credId, extProof)).toBe(false);

    // B. Zero-config production (ENVIRONMENT: 'production', GATEWAY_KEK: undefined) -> AccountDO single-use proof
    const account = env.ACCOUNT.get(env.ACCOUNT.idFromName('owner'));
    let issuedProof: OwnerAuthProof | undefined;
    await runInDurableObject(account, async (_instance, state) => {
      const db = new DoSql(state.storage.sql);
      migrateAccountSchema(db);
      const store: AccountStore = {
        db,
        storage: state.storage,
        rateLimiter: new SlidingWindowRateLimiter(db, 'rate_limits'),
        env: prodNoKekEnv,
      };
      const verifyRes = await verifyOwnerPassphrase(store, {
        secret: TEST_SECRET,
        ip: '127.0.0.1',
        credentialId: credId,
      });
      expect(verifyRes.status).toBe(200);
      const payload = await readJson<{ valid: boolean; ownerAuthProof?: OwnerAuthProof }>(verifyRes);
      expect(payload.valid).toBe(true);
      expect(payload.ownerAuthProof).toBeTruthy();
      issuedProof = payload.ownerAuthProof;
      expect(db.getMeta('meta', 'owner_auth_proof_key_v1')).toBeTruthy();

      // Tampered credentialId fails without consuming the stored proof
      const wrongCredConsume = await consumeOwnerAuthProof(store, {
        ...issuedProof!,
        credentialId: crypto.randomUUID(),
      });
      expect((await readJson<{ valid: boolean }>(wrongCredConsume)).valid).toBe(false);

      // Valid proof consumes cleanly ONCE
      const firstConsume = await consumeOwnerAuthProof(store, issuedProof!);
      expect((await readJson<{ valid: boolean }>(firstConsume)).valid).toBe(true);

      // Replaying the exact same proof is rejected (single-use)
      const replayConsume = await consumeOwnerAuthProof(store, issuedProof!);
      expect((await readJson<{ valid: boolean }>(replayConsume)).valid).toBe(false);
    });
  });
});
