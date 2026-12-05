import { runInDurableObject } from 'cloudflare:test';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { base64UrlToBytes, bytesToBase64Url, randomBytes } from '@clavis/shared';
import { ensureOidcSigningKey, signEs256Jwt } from '../src/durable/account/oidc-keys';
import { migrateAccountSchema } from '../src/durable/account/schema';
import type { AccountStore } from '../src/durable/account/types';
import { deriveDefaultVapidSubject, ensureVapidRecord } from '../src/durable/account/vapid-keys';
import { SecretBox } from '../src/durable/gateway/secret-box';
import type { Env } from '../src/env';
import { DoSql, SlidingWindowRateLimiter } from '../src/lib/do-sql';
import {
  DEFAULT_VAPID_SUBJECT,
  decryptWebPushPayload,
  deliverWebPushToOwner,
  getVapidConfig,
  type WebPushPayload,
} from '../src/lib/webpush';
import { api, env, readJson, resetState, seedOwner } from './helpers';

const STRONG_KEK = 'external-hardening-kek-at-least-32-chars-long-2026';

describe('zero-friction one-click Cloudflare deploy key management', () => {
  beforeEach(async () => {
    await resetState();
  });

  it('auto-manages GatewayDO SecretBox key in production without GATEWAY_KEK, upgrades transparently, and fails closed if removed', async () => {
    const gateway = env.GATEWAY.get(env.GATEWAY.idFromName('owner'));
    await runInDurableObject(gateway, async (_instance, state) => {
      const sql = new DoSql(state.storage.sql);
      sql.exec('CREATE TABLE IF NOT EXISTS gateway_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)');

      const prodNoKekEnv: Env = {
        ...env,
        ENVIRONMENT: 'production',
        GATEWAY_KEK: undefined,
        ALLOW_MANAGED_KEK: 'true',
      };
      const prodWeakKekEnv: Env = { ...env, ENVIRONMENT: 'production', GATEWAY_KEK: 'too-short' };
      const prodExternalEnv: Env = { ...env, ENVIRONMENT: 'production', GATEWAY_KEK: STRONG_KEK };

      // Explicit weak secret is always rejected in production
      const weakBox = new SecretBox(sql, prodWeakKekEnv);
      await expect(weakBox.encryptSecret('cred-weak', 'openai', 'sk-secret')).rejects.toThrow(
        /at least 32 characters/i,
      );

      // Fresh production deploy with NO GATEWAY_KEK succeeds via DO-managed random wrapping key
      const managedBox = new SecretBox(sql, prodNoKekEnv);
      const encrypted = await managedBox.encryptSecret('cred-1', 'openai', 'sk-live-zero-friction');
      expect(encrypted.ciphertext).toBeTruthy();

      const storedKek = sql.one<{ value: string }>(
        'SELECT value FROM gateway_meta WHERE key = ?',
        'gateway_kek_v1',
      )?.value;
      const storedWrap = sql.one<{ value: string }>(
        'SELECT value FROM gateway_meta WHERE key = ?',
        'gateway_wrap_key_v1',
      )?.value;
      expect(storedKek?.startsWith('managed:v1:')).toBe(true);
      expect(storedWrap).toBeTruthy();

      // New cold-start SecretBox without GATEWAY_KEK decrypts cleanly
      const coldManagedBox = new SecretBox(sql, prodNoKekEnv);
      const row = {
        id: 'cred-1',
        service: 'openai',
        secret_ciphertext: encrypted.ciphertext,
        secret_iv: encrypted.iv,
      } as Parameters<SecretBox['decryptSecret']>[0];
      expect(await coldManagedBox.decryptSecret(row)).toBe('sk-live-zero-friction');

      // Adding external GATEWAY_KEK later transparently upgrades managed -> wrapped and erases DO wrap key
      const upgradedBox = new SecretBox(sql, prodExternalEnv);
      expect(await upgradedBox.decryptSecret(row)).toBe('sk-live-zero-friction');

      const upgradedKek = sql.one<{ value: string }>(
        'SELECT value FROM gateway_meta WHERE key = ?',
        'gateway_kek_v1',
      )?.value;
      const remainingWrap = sql.one<{ value: string }>(
        'SELECT value FROM gateway_meta WHERE key = ?',
        'gateway_wrap_key_v1',
      );
      expect(upgradedKek?.startsWith('wrapped:v2:')).toBe(true);
      expect(remainingWrap).toBeNull();

      // Once upgraded to external GATEWAY_KEK, removing it in production fails closed
      const missingKekBox = new SecretBox(sql, prodNoKekEnv);
      await expect(missingKekBox.decryptSecret(row)).rejects.toThrow(/restore GATEWAY_KEK/i);
    });
  });

  it('auto-manages AccountDO OIDC signing key in production without GATEWAY_KEK, upgrades transparently, and fails closed if removed', async () => {
    const account = env.ACCOUNT.get(env.ACCOUNT.idFromName('owner'));
    await runInDurableObject(account, async (_instance, state) => {
      const db = new DoSql(state.storage.sql);
      migrateAccountSchema(db);
      const makeStore = (overrideEnv: Env): AccountStore => ({
        db,
        storage: state.storage,
        rateLimiter: new SlidingWindowRateLimiter(db, 'rate_limits'),
        env: overrideEnv,
      });

      const prodNoKekEnv: Env = {
        ...env,
        ENVIRONMENT: 'production',
        GATEWAY_KEK: undefined,
        ALLOW_MANAGED_KEK: 'true',
      };
      const prodWeakKekEnv: Env = { ...env, ENVIRONMENT: 'production', GATEWAY_KEK: 'short' };
      const prodExternalEnv: Env = { ...env, ENVIRONMENT: 'production', GATEWAY_KEK: STRONG_KEK };

      await expect(ensureOidcSigningKey(makeStore(prodWeakKekEnv))).rejects.toThrow(
        /at least 32 characters/i,
      );

      // Fresh production deploy without GATEWAY_KEK auto-generates managed OIDC key
      const first = await ensureOidcSigningKey(makeStore(prodNoKekEnv));
      const jwt1 = await signEs256Jwt(first, { sub: 'owner', iss: 'https://clavis.example.com' });
      expect(jwt1.split('.')).toHaveLength(3);

      const managedRow = db.one<{ private_jwk_ct: string }>(
        'SELECT private_jwk_ct FROM oidc_keys WHERE kid = ?',
        first.kid,
      );
      expect(managedRow?.private_jwk_ct.startsWith('managed:v1:')).toBe(true);
      expect(db.getMeta('meta', 'oidc_wrap_key_v1')).toBeTruthy();

      // Reload without GATEWAY_KEK returns the same kid and signs cleanly
      const reloaded = await ensureOidcSigningKey(makeStore(prodNoKekEnv));
      expect(reloaded.kid).toBe(first.kid);

      // Adding external GATEWAY_KEK upgrades stored OIDC key in place and removes DO wrap key
      const upgraded = await ensureOidcSigningKey(makeStore(prodExternalEnv));
      expect(upgraded.kid).toBe(first.kid);
      const upgradedRow = db.one<{ private_jwk_ct: string }>(
        'SELECT private_jwk_ct FROM oidc_keys WHERE kid = ?',
        first.kid,
      );
      expect(upgradedRow?.private_jwk_ct.startsWith('managed:v1:')).toBe(false);
      expect(db.getMeta('meta', 'oidc_wrap_key_v1')).toBeNull();

      // Removing external GATEWAY_KEK after upgrade fails closed
      await expect(ensureOidcSigningKey(makeStore(prodNoKekEnv))).rejects.toThrow(
        /restore GATEWAY_KEK/i,
      );
    });
  });

  it('auto-provisions persistent P-256 VAPID keys inside AccountDO when VAPID_* secrets are unset', async () => {
    const { cookie } = await seedOwner({ domain: 'example.com' });

    // First call auto-provisions and persists VAPID keys without env secrets
    const res1 = await api('/api/v1/settings/push/subscriptions', { cookie });
    expect(res1.status).toBe(200);
    const body1 = await readJson<{
      items: unknown[];
      vapidPublicKey: string | null;
      webPushConfigured: boolean;
    }>(res1);
    expect(body1.webPushConfigured).toBe(true);
    expect(body1.vapidPublicKey).toBeTruthy();
    const pubBytes = base64UrlToBytes(body1.vapidPublicKey!);
    expect(pubBytes.length).toBe(65);
    expect(pubBytes[0]).toBe(0x04);

    // Second call returns the exact same persisted public key
    const res2 = await api('/api/v1/settings/push/subscriptions', { cookie });
    const body2 = await readJson<{ vapidPublicKey: string | null }>(res2);
    expect(body2.vapidPublicKey).toBe(body1.vapidPublicKey);

    // Subscribe a device and verify deliverWebPushToOwner succeeds using managed VAPID keys
    const subscriber = (await crypto.subtle.generateKey(
      { name: 'ECDH', namedCurve: 'P-256' },
      true,
      ['deriveBits'],
    )) as CryptoKeyPair;
    const subPubRaw = new Uint8Array(
      (await crypto.subtle.exportKey('raw', subscriber.publicKey)) as ArrayBuffer,
    );
    const auth = randomBytes(16);

    const subRes = await api('/api/v1/settings/push/subscriptions', {
      method: 'POST',
      cookie,
      body: {
        endpoint: 'https://fcm.googleapis.com/fcm/send/auto-vapid-device',
        keys: {
          p256dh: bytesToBase64Url(subPubRaw),
          auth: bytesToBase64Url(auth),
        },
      },
    });
    expect(subRes.status).toBe(201);

    let received: WebPushPayload | null = null;
    const mockFetch = vi.fn(async (_input: RequestInfo | URL, init?: RequestInit) => {
      const headers = new Headers(init?.headers);
      expect(headers.get('authorization')).toContain(`k=${body1.vapidPublicKey}`);
      received = await decryptWebPushPayload(
        new Uint8Array(init?.body as Uint8Array),
        subscriber.privateKey,
        subPubRaw,
        auth,
      );
      return new Response(null, { status: 201 });
    }) as unknown as typeof fetch;

    const noVapidEnv: Env = {
      ...env,
      VAPID_PUBLIC_KEY: undefined,
      VAPID_PRIVATE_KEY: undefined,
      VAPID_SUBJECT: undefined,
    };
    const delivery = await deliverWebPushToOwner(
      noVapidEnv,
      {
        title: 'Clavis · Auto VAPID',
        body: 'Zero-config encrypted Web Push works out of the box.',
        url: '/settings',
        tag: 'auto-vapid',
      },
      mockFetch,
    );
    expect(delivery.attempted).toBe(1);
    expect(delivery.delivered).toBe(1);
    expect(delivery.errors).toEqual([]);
    expect(received).toEqual({
      title: 'Clavis · Auto VAPID',
      body: 'Zero-config encrypted Web Push works out of the box.',
      url: '/settings',
      tag: 'auto-vapid',
    });
  });

  it('deduplicates concurrent cold-start ensureOidcSigningKey calls without inserting duplicate keys', async () => {
    const account = env.ACCOUNT.get(env.ACCOUNT.idFromName('owner'));
    await runInDurableObject(account, async (_instance, state) => {
      const db = new DoSql(state.storage.sql);
      migrateAccountSchema(db);
      db.exec('DELETE FROM oidc_keys');
      db.exec('DELETE FROM meta WHERE key = ?', 'oidc_wrap_key_v1');

      const prodNoKekEnv: Env = {
        ...env,
        ENVIRONMENT: 'production',
        GATEWAY_KEK: undefined,
        ALLOW_MANAGED_KEK: 'true',
      };
      const makeStore = (): AccountStore => ({
        db,
        storage: state.storage,
        rateLimiter: new SlidingWindowRateLimiter(db, 'rate_limits'),
        env: prodNoKekEnv,
      });

      // Same store instance (tests in-flight WeakMap deduplication)
      const sharedStore = makeStore();
      const sameStoreResults = await Promise.all([
        ensureOidcSigningKey(sharedStore),
        ensureOidcSigningKey(sharedStore),
        ensureOidcSigningKey(sharedStore),
      ]);
      expect(new Set(sameStoreResults.map((r) => r.kid)).size).toBe(1);
      expect(db.one<{ cnt: number }>('SELECT COUNT(*) AS cnt FROM oidc_keys')?.cnt).toBe(1);

      // Reset and test distinct store wrappers sharing the same DO storage (tests transactionSync check-before-insert)
      db.exec('DELETE FROM oidc_keys');
      db.exec('DELETE FROM meta WHERE key = ?', 'oidc_wrap_key_v1');
      const crossStoreResults = await Promise.all([
        ensureOidcSigningKey(makeStore()),
        ensureOidcSigningKey(makeStore()),
      ]);
      expect(crossStoreResults[0]!.kid).toBe(crossStoreResults[1]!.kid);
      expect(crossStoreResults[0]!.publicJwk).toEqual(crossStoreResults[1]!.publicJwk);
      expect(db.one<{ cnt: number }>('SELECT COUNT(*) AS cnt FROM oidc_keys')?.cnt).toBe(1);
    });
  });

  it('derives RFC-compliant non-.local VAPID subjects from configured domains or request origin', async () => {
    const account = env.ACCOUNT.get(env.ACCOUNT.idFromName('owner'));
    await runInDurableObject(account, async (_instance, state) => {
      const db = new DoSql(state.storage.sql);
      migrateAccountSchema(db);
      db.exec('DELETE FROM meta');

      const makeStore = (overrideEnv: Partial<Env> = {}): AccountStore => ({
        db,
        storage: state.storage,
        rateLimiter: new SlidingWindowRateLimiter(db, 'rate_limits'),
        env: {
          ...env,
          VAPID_PUBLIC_KEY: undefined,
          VAPID_PRIVATE_KEY: undefined,
          VAPID_SUBJECT: undefined,
          MAIL_DOMAIN: undefined,
          APP_DOMAIN: undefined,
          CUSTOM_DOMAIN: undefined,
          ...overrideEnv,
        },
      });

      // No domains, no origin -> RFC-compliant non-.local fallback
      const bareStore = makeStore();
      const bareRecord = await ensureVapidRecord(bareStore);
      expect(bareRecord.subject).toBe(DEFAULT_VAPID_SUBJECT);
      expect(bareRecord.subject).not.toContain('.local');

      // Non-local HTTPS request origin is used when domains are unset
      expect(deriveDefaultVapidSubject(bareStore, 'https://clavis.workers.dev')).toBe(
        'https://clavis.workers.dev',
      );
      // Local / HTTP origins are ignored in favor of non-.local fallback
      expect(deriveDefaultVapidSubject(bareStore, 'https://clavis.local')).toBe(
        DEFAULT_VAPID_SUBJECT,
      );
      expect(deriveDefaultVapidSubject(bareStore, 'http://localhost:8787')).toBe(
        DEFAULT_VAPID_SUBJECT,
      );

      // APP_DOMAIN takes precedence over request origin
      expect(
        deriveDefaultVapidSubject(makeStore({ APP_DOMAIN: 'clavis.example.com' }), 'https://clavis.workers.dev'),
      ).toBe('https://clavis.example.com');

      // MAIL_DOMAIN takes precedence over APP_DOMAIN
      expect(
        deriveDefaultVapidSubject(
          makeStore({ MAIL_DOMAIN: 'example.com', APP_DOMAIN: 'clavis.example.com' }),
        ),
      ).toBe('mailto:noreply@example.com');

      // Explicit VAPID_SUBJECT wins over everything
      expect(
        deriveDefaultVapidSubject(
          makeStore({ VAPID_SUBJECT: 'ops@example.org', MAIL_DOMAIN: 'example.com' }),
        ),
      ).toBe('mailto:ops@example.org');

      // getVapidConfig also never produces a .local subject
      const envConfig = getVapidConfig({
        VAPID_PUBLIC_KEY: bareRecord.publicKey,
        VAPID_PRIVATE_KEY: bareRecord.privateKey,
        VAPID_SUBJECT: undefined,
        MAIL_DOMAIN: undefined,
        APP_DOMAIN: undefined,
        CUSTOM_DOMAIN: undefined,
      });
      expect(envConfig?.subject).toBe(DEFAULT_VAPID_SUBJECT);
      expect(envConfig?.subject).not.toContain('.local');
    });
  });

  it('supports Cloudflare Secrets Store { get() } bindings for GATEWAY_KEK in GatewayDO SecretBox and AccountDO OIDC keys', async () => {
    const storeSecret = (value: string) => ({
      get: vi.fn(async () => value),
    });
    const failingStoreSecret = () => ({
      get: vi.fn(async () => {
        throw new Error('Secrets Store unavailable');
      }),
    });

    // 1. GatewayDO SecretBox with Secrets Store KEK binding
    const gateway = env.GATEWAY.get(env.GATEWAY.idFromName('owner'));
    await runInDurableObject(gateway, async (_instance, state) => {
      const sql = new DoSql(state.storage.sql);
      sql.exec('CREATE TABLE IF NOT EXISTS gateway_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)');

      const prodNoKekEnv: Env = {
        ...env,
        ENVIRONMENT: 'production',
        GATEWAY_KEK: undefined,
        ALLOW_MANAGED_KEK: 'true',
      };
      const emptyBinding = storeSecret('   ');
      const weakBinding = storeSecret('too-short-secret');
      const strongBinding = storeSecret(STRONG_KEK);
      const failingBinding = failingStoreSecret();

      // Empty Secrets Store binding fails closed on a fresh DO without creating managed:v1:
      await expect(
        new SecretBox(sql, { ...env, ENVIRONMENT: 'production', GATEWAY_KEK: emptyBinding }).encryptSecret(
          'cred-empty',
          'openai',
          'sk-secret',
        ),
      ).rejects.toThrow(/empty value/i);
      expect(emptyBinding.get).toHaveBeenCalledTimes(1);
      expect(
        sql.one<{ value: string }>('SELECT value FROM gateway_meta WHERE key = ?', 'gateway_kek_v1'),
      ).toBeNull();
      expect(
        sql.one<{ value: string }>('SELECT value FROM gateway_meta WHERE key = ?', 'gateway_wrap_key_v1'),
      ).toBeNull();

      // Rejects weak Secrets Store secret in production
      await expect(
        new SecretBox(sql, { ...env, ENVIRONMENT: 'production', GATEWAY_KEK: weakBinding }).encryptSecret(
          'cred-weak',
          'openai',
          'sk-secret',
        ),
      ).rejects.toThrow(/at least 32 characters/i);
      expect(weakBinding.get).toHaveBeenCalledTimes(1);

      // Start with zero-config DO-managed key
      const managedBox = new SecretBox(sql, prodNoKekEnv);
      const encrypted = await managedBox.encryptSecret('cred-ss', 'r2', 'r2-secret-value');
      const row = {
        id: 'cred-ss',
        service: 'r2',
        secret_ciphertext: encrypted.ciphertext,
        secret_iv: encrypted.iv,
      } as Parameters<SecretBox['decryptSecret']>[0];
      expect(
        sql.one<{ value: string }>('SELECT value FROM gateway_meta WHERE key = ?', 'gateway_kek_v1')?.value,
      ).toMatch(/^managed:v1:/);

      // Transparent one-way upgrade from managed -> external via Secrets Store { get() } binding
      const storeBox = new SecretBox(sql, {
        ...env,
        ENVIRONMENT: 'production',
        GATEWAY_KEK: strongBinding,
      });
      expect(await storeBox.decryptSecret(row)).toBe('r2-secret-value');
      expect(strongBinding.get).toHaveBeenCalledTimes(1);
      expect(
        sql.one<{ value: string }>('SELECT value FROM gateway_meta WHERE key = ?', 'gateway_kek_v1')?.value,
      ).toMatch(/^wrapped:v2:/);
      expect(
        sql.one<{ value: string }>('SELECT value FROM gateway_meta WHERE key = ?', 'gateway_wrap_key_v1'),
      ).toBeNull();

      // Interoperable with plain string GATEWAY_KEK holding the same key material
      const stringBox = new SecretBox(sql, {
        ...env,
        ENVIRONMENT: 'production',
        GATEWAY_KEK: STRONG_KEK,
      });
      expect(await stringBox.decryptSecret(row)).toBe('r2-secret-value');

      // Fails closed when Secrets Store binding errors or is removed
      const brokenBox = new SecretBox(sql, {
        ...env,
        ENVIRONMENT: 'production',
        GATEWAY_KEK: failingBinding,
      });
      await expect(brokenBox.decryptSecret(row)).rejects.toThrow(/Secrets Store unavailable/);
      await expect(new SecretBox(sql, prodNoKekEnv).decryptSecret(row)).rejects.toThrow(
        /restore GATEWAY_KEK/i,
      );
    });

    // 2. AccountDO OIDC signing keys with Secrets Store KEK binding
    const account = env.ACCOUNT.get(env.ACCOUNT.idFromName('owner'));
    await runInDurableObject(account, async (_instance, state) => {
      const db = new DoSql(state.storage.sql);
      migrateAccountSchema(db);
      db.exec('DELETE FROM oidc_keys');
      db.exec('DELETE FROM meta WHERE key = ?', 'oidc_wrap_key_v1');

      const makeStore = (kek: Env['GATEWAY_KEK']): AccountStore => ({
        db,
        storage: state.storage,
        rateLimiter: new SlidingWindowRateLimiter(db, 'rate_limits'),
        env: { ...env, ENVIRONMENT: 'production', GATEWAY_KEK: kek },
      });

      // Empty Secrets Store binding fails closed on a fresh AccountDO without creating managed:v1:
      const emptyOidcBinding = storeSecret('');
      await expect(ensureOidcSigningKey(makeStore(emptyOidcBinding))).rejects.toThrow(/empty value/i);
      expect(emptyOidcBinding.get).toHaveBeenCalledTimes(1);
      expect(db.one<{ cnt: number }>('SELECT COUNT(*) AS cnt FROM oidc_keys')?.cnt).toBe(0);
      expect(db.getMeta('meta', 'oidc_wrap_key_v1')).toBeNull();

      // Start with managed OIDC key
      const first = await ensureOidcSigningKey(makeStore(undefined));
      expect(
        db.one<{ private_jwk_ct: string }>('SELECT private_jwk_ct FROM oidc_keys WHERE kid = ?', first.kid)
          ?.private_jwk_ct,
      ).toMatch(/^managed:v1:/);

      // Upgrade transparently via Secrets Store binding
      const oidcBinding = storeSecret(STRONG_KEK);
      const upgraded = await ensureOidcSigningKey(makeStore(oidcBinding));
      expect(upgraded.kid).toBe(first.kid);
      expect(oidcBinding.get).toHaveBeenCalledTimes(1);
      expect(
        db.one<{ private_jwk_ct: string }>('SELECT private_jwk_ct FROM oidc_keys WHERE kid = ?', first.kid)
          ?.private_jwk_ct,
      ).not.toMatch(/^managed:v1:/);
      expect(db.getMeta('meta', 'oidc_wrap_key_v1')).toBeNull();

      // Failing or removed Secrets Store binding fails closed
      await expect(ensureOidcSigningKey(makeStore(failingStoreSecret()))).rejects.toThrow(
        /Secrets Store unavailable/,
      );
      await expect(ensureOidcSigningKey(makeStore(undefined))).rejects.toThrow(
        /restore GATEWAY_KEK/i,
      );
    });
  });
});
