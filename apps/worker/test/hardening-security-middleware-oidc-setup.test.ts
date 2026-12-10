import { runInDurableObject } from 'cloudflare:test';
import { beforeEach, describe, expect, it } from 'vitest';
import { base64UrlToBytes } from '@clavis/shared';
import {
  OidcKeyManager,
  ensureOidcSigningKey,
  getOidcJwks,
  signEs256Jwt,
  type PublicJwk,
} from '../src/durable/account/oidc-keys';
import { migrateAccountSchema } from '../src/durable/account/schema';
import type { AccountStore } from '../src/durable/account/types';
import type { Env } from '../src/env';
import { DoSql, SlidingWindowRateLimiter } from '../src/lib/do-sql';
import { isExtensionOrigin } from '../src/middleware';
import { buildSecurityPosture } from '../src/lib/security-posture';
import {
  TEST_EMAIL,
  TEST_ORIGIN,
  TEST_SECRET,
  api,
  env,
  readJson,
  resetState,
  seedOwner,
} from './helpers';

const VALID_VAULT = {
  kdf: {
    name: 'Argon2id' as const,
    memoryKiB: 65536,
    iterations: 3,
    parallelism: 4,
    salt: 'AAAAAAAAAAAAAAAAAAAAAA==',
  },
  check: {
    v: 1 as const,
    alg: 'AES-256-GCM' as const,
    iv: 'AAAAAAAAAAAAAAAA',
    ciphertext: 'AAAAAAAAAAAAAAAAAAAAAAAA',
  },
};

beforeEach(async () => {
  await resetState();
});

describe('middleware.ts adversarial hardening', () => {
  it.each([
    'chrome-extension://',
    'moz-extension://',
    'chrome-extension://abcdefghijklmnop/evil',
    'chrome-extension://abcdefghijklmnop/',
    'chrome-extension://abcdefghijklmnop?x=1',
    'chrome-extension://abcdefghijklmnop#frag',
    'chrome-extension://user:pass@abcdefghijklmnop',
    ' chrome-extension://abcdefghijklmnop',
    'chrome-extension://abcdefghijklmnop ',
    'chrome-extension://abcdefghijklmnop\n',
    'chrome-extension://abc\r\ndef',
    'chrome-extension://-leading-dash',
    'chrome-extension://abc:8080',
    'CHROME-EXTENSION://abcdefghijklmnop',
    'https://chrome-extension.evil.test',
    'null',
    '',
  ])('rejects malformed extension origin: %j', (origin) => {
    expect(isExtensionOrigin(origin)).toBe(false);
  });

  it('accepts strictly well-formed chrome and moz extension origins', () => {
    expect(isExtensionOrigin('chrome-extension://clavistestextension')).toBe(true);
    expect(isExtensionOrigin('moz-extension://550e8400-e29b-41d4-a716-446655440000')).toBe(true);
  });

  it('rejects empty shareId and nested share claim paths on CSRF-enforced POST', async () => {
    const emptyId = await api('/api/v1/shares//claim', {
      method: 'POST',
      origin: null,
      body: {},
    });
    expect(emptyId.status).toBe(403);

    const nested = await api('/api/v1/shares/a/b/claim', {
      method: 'POST',
      origin: null,
      body: {},
    });
    expect(nested.status).toBe(403);
  });

  it('rejects Sec-Fetch-Site: cross-site even when Origin matches same origin', async () => {
    const { cookie } = await seedOwner();
    const res = await api('/api/v1/security/flags', {
      method: 'PUT',
      cookie,
      origin: TEST_ORIGIN,
      headers: { 'sec-fetch-site': 'cross-site' },
      body: { overrides: {} },
    });
    expect(res.status).toBe(403);
    const body = await readJson<{ error?: { code?: string } }>(res);
    expect(body.error?.code).toBe('CSRF_FAILED');
  });

  it('rejects foreign or malformed Origin on POST /api/v1/auth/pair even with x-clavis-client: extension', async () => {
    const foreign = await api('/api/v1/auth/pair', {
      method: 'POST',
      origin: 'https://evil.example',
      headers: { 'x-clavis-client': 'extension' },
      body: { code: '123456' },
    });
    expect(foreign.status).toBe(403);

    const malformedExt = await api('/api/v1/auth/pair', {
      method: 'POST',
      origin: 'chrome-extension://',
      headers: { 'x-clavis-client': 'extension' },
      body: { code: '123456' },
    });
    expect(malformedExt.status).toBe(403);
  });

  it('enforces CSP, CORP, and Cache-Control surface boundaries', async () => {
    const jwks = await api('/oauth/jwks');
    expect(jwks.status).toBe(200);
    expect(jwks.headers.get('x-content-type-options')).toBe('nosniff');
    expect(jwks.headers.get('cross-origin-resource-policy')).toBe('cross-origin');

    const health = await api('/api/v1/health');
    expect(health.headers.get('cache-control')).toContain('no-store');
    expect(health.headers.get('content-security-policy')).toBeNull();
    expect(health.headers.get('cross-origin-resource-policy')).toBe('same-origin');

    const consent = await api('/oauth/consent');
    expect(consent.headers.get('content-security-policy')).toContain("frame-ancestors 'none'");
    expect(consent.headers.get('cache-control')).toContain('no-store');
    expect(consent.headers.get('cross-origin-resource-policy')).toBe('same-origin');

    const mcp = await api('/mcp', { method: 'POST', body: {} });
    expect(mcp.headers.get('cache-control')).toContain('no-store');
    expect(mcp.headers.get('cross-origin-resource-policy')).toBe('same-origin');
  });

  it('rejects malformed Authorization headers with 401 on protected routes', async () => {
    for (const authHeader of ['', 'Bearer', 'Bearer ', 'Basic dGVzdDp0ZXN0']) {
      const res = await api('/api/v1/security/posture', {
        headers: { authorization: authHeader },
      });
      expect(res.status).toBe(401);
    }
  });
});

describe('routes/security.ts & security-posture.ts hardening', () => {
  it('buildSecurityPosture handles TLS downgrade, KEK modes, Vault KDF matrix, and VAPID plaintext', () => {
    const posture = buildSecurityPosture({
      generatedAt: '2026-12-10T00:00:00.000Z',
      https: false,
      tlsProtocol: 'TLSv1.3',
      tlsCipher: null,
      hostCookiePrefix: false,
      vaultKdf: null,
      accountSummary: {
        activeSessions: 1,
        accountChainedEntries: 2,
        hybridSigningReady: false,
        signatureKeyId: null,
        vapidEncrypted: false,
      },
      gatewaySummary: { passkeyCount: 0, gatewayChainedEntries: 0 },
      kekPosture: { kekMode: 'managed', kekVersion: 'v1', kekRotationReady: false },
    });

    expect(posture.tls.pqEdgeSupported).toBe(false);
    const byId = new Map(posture.checks.map((c) => [c.id, c]));
    expect(byId.get('transport-https-hsts')?.status).toBe('warn');
    expect(byId.get('pqc-hybrid-audit-sig')?.status).toBe('warn');
    expect(byId.get('crypto-kek-mode')?.status).toBe('info');
    expect(byId.get('crypto-vault-kdf')?.status).toBe('warn');
    expect(byId.get('crypto-vault-kdf')?.detail?.vaultKdf).toBe('none');
    expect(byId.get('crypto-vapid-at-rest')?.status).toBe('warn');
    expect(byId.get('crypto-vapid-at-rest')?.detail).toBeUndefined();
    expect(byId.get('auth-host-cookie')?.status).toBe('warn');
    expect(byId.get('auth-passkeys')?.status).toBe('info');
  });

  it.each([
    { overrides: null },
    { overrides: [] },
    { overrides: 'true' },
    { overrides: 42 },
    { overrides: { nonexistent_flag_key: true } },
    JSON.parse('{"overrides":{"__proto__":true}}'),
    { overrides: { constructor: true } },
    { overrides: { prototype: true } },
  ])('PUT /api/v1/security/flags rejects malformed overrides payload: %j', async (payload) => {
    const { cookie } = await seedOwner();
    const res = await api('/api/v1/security/flags', {
      method: 'PUT',
      cookie,
      body: payload,
    });
    expect(res.status).toBe(400);
    expect(({} as Record<string, unknown>).polluted).toBeUndefined();
  });

  it('PUT /api/v1/security/flags rejects non-boolean/non-object flag values and honors merge vs replace', async () => {
    const { cookie } = await seedOwner();
    const listRes = await api('/api/v1/security/flags', { cookie });
    expect(listRes.status).toBe(200);
    const initial = await readJson<{ flags: Record<string, { enabled: boolean }> }>(listRes);
    const [flagA, flagB] = Object.keys(initial.flags);
    expect(flagA).toBeTruthy();
    expect(flagB).toBeTruthy();

    for (const badVal of [123, 'yes', [true]]) {
      const bad = await api('/api/v1/security/flags', {
        method: 'PUT',
        cookie,
        body: { overrides: { [flagA]: badVal } },
      });
      expect(bad.status).toBe(400);
    }

    const r1 = await api('/api/v1/security/flags', {
      method: 'PUT',
      cookie,
      body: { overrides: { [flagA]: true }, replace: false },
    });
    expect(r1.status).toBe(200);

    const r2 = await api('/api/v1/security/flags', {
      method: 'PUT',
      cookie,
      body: { overrides: { [flagB]: false }, replace: false },
    });
    expect(r2.status).toBe(200);
    const merged = await readJson<{ overrides: Record<string, unknown> }>(r2);
    expect(merged.overrides[flagA]).toBe(true);
    expect(merged.overrides[flagB]).toBe(false);

    const r3 = await api('/api/v1/security/flags', {
      method: 'PUT',
      cookie,
      body: { overrides: { [flagB]: true }, replace: true },
    });
    expect(r3.status).toBe(200);
    const replaced = await readJson<{ overrides: Record<string, unknown> }>(r3);
    expect(replaced.overrides[flagA]).toBeUndefined();
    expect(replaced.overrides[flagB]).toBe(true);
  });

  it('GET /api/v1/audit/verify verifies clean audit ledgers and hybrid signature', async () => {
    const { cookie } = await seedOwner();
    const res = await api('/api/v1/audit/verify', { cookie });
    expect(res.status).toBe(200);
    const body = await readJson<{ verified: boolean; signature: unknown; publicKey: unknown }>(res);
    expect(body.verified).toBe(true);
    expect(body.signature).toBeTruthy();
    expect(body.publicKey).toBeTruthy();
  });
});

describe('durable/account/oidc-keys.ts concurrency, crypto, and atomicity', () => {
  it('coalesces concurrent ensureOidcSigningKey calls, recovers after failure, and verifies ES256 JWT', async () => {
    const stub = env.ACCOUNT.get(env.ACCOUNT.idFromName('oidc-hardening-test'));
    await runInDurableObject(stub, async (_instance, state) => {
      const db = new DoSql(state.storage.sql);
      migrateAccountSchema(db);
      const makeStore = (overrideEnv: Env): AccountStore => ({
        db,
        storage: state.storage,
        rateLimiter: new SlidingWindowRateLimiter(db, 'rate_limits'),
        env: overrideEnv,
      });

      const brokenEnv: Env = {
        ...env,
        ENVIRONMENT: 'production',
        GATEWAY_KEK: 'too-short',
        ALLOW_MANAGED_KEK: 'false',
      };
      const brokenStore = makeStore(brokenEnv);
      await expect(ensureOidcSigningKey(brokenStore)).rejects.toThrow();

      const validStore = makeStore({
        ...env,
        ENVIRONMENT: 'production',
        GATEWAY_KEK: 'external-hardening-kek-at-least-32-chars-long-2026',
      });
      const keys = await Promise.all([
        ensureOidcSigningKey(validStore),
        ensureOidcSigningKey(validStore),
        ensureOidcSigningKey(validStore),
        new OidcKeyManager(validStore).ensureSigningKey(),
      ]);
      expect(new Set(keys.map((k) => k.kid)).size).toBe(1);
      const rowCount = db.one<{ cnt: number }>('SELECT COUNT(*) AS cnt FROM oidc_keys');
      expect(rowCount?.cnt).toBe(1);

      const signingKey = keys[0];
      expect(signingKey.privateKey.extractable).toBe(false);
      expect(signingKey.privateKey.usages).toEqual(['sign']);

      const jwksRes = await getOidcJwks(validStore);
      const jwks = (await jwksRes.json()) as { keys: PublicJwk[] };
      expect(jwks.keys).toHaveLength(1);
      expect((jwks.keys[0] as unknown as Record<string, unknown>).d).toBeUndefined();

      const jwt = await signEs256Jwt(signingKey, { sub: 'owner', iss: TEST_ORIGIN });
      const parts = jwt.split('.');
      expect(parts).toHaveLength(3);

      const pubKey = await crypto.subtle.importKey(
        'jwk',
        jwks.keys[0],
        { name: 'ECDSA', namedCurve: 'P-256' },
        false,
        ['verify'],
      );
      const sigBytes = base64UrlToBytes(parts[2]);
      expect(sigBytes.byteLength).toBe(64);
      const valid = await crypto.subtle.verify(
        { name: 'ECDSA', hash: 'SHA-256' },
        pubKey,
        sigBytes,
        new TextEncoder().encode(`${parts[0]}.${parts[1]}`),
      );
      expect(valid).toBe(true);

      const tampered = await crypto.subtle.verify(
        { name: 'ECDSA', hash: 'SHA-256' },
        pubKey,
        sigBytes,
        new TextEncoder().encode(`${parts[0]}.${parts[1]}x`),
      );
      expect(tampered).toBe(false);

      db.exec('UPDATE oidc_keys SET kid = ? WHERE kid = ?', 'clv-es256-tampered', signingKey.kid);
      await expect(ensureOidcSigningKey(validStore)).rejects.toThrow();
    });
  });
});

describe('routes/setup.ts boundary validation & fail-fast atomicity', () => {
  it.each([
    'https://evil.example',
    'https://user:pass@clavis.test',
    'https://clavis.test/admin',
    'https://clavis.test/?next=https://evil.example',
    'https://clavis.test/#redirect',
  ])('rejects invalid consoleUrl %s without creating owner', async (consoleUrl) => {
    const res = await api('/api/v1/setup', {
      method: 'POST',
      body: {
        email: TEST_EMAIL,
        secret: TEST_SECRET,
        consoleUrl,
      },
    });
    expect(res.status).toBe(400);
    const err = await readJson<{ error?: { code?: string } }>(res);
    expect(err.error?.code).toBe('invalid_console_url');

    const status = await readJson<{ setup: { ownerCreated: boolean } }>(
      await api('/api/v1/setup/status'),
    );
    expect(status.setup.ownerCreated).toBe(false);
  });

  it('fails fast before creating owner when bundled vault payload is invalid', async () => {
    const res = await api('/api/v1/setup', {
      method: 'POST',
      body: {
        email: TEST_EMAIL,
        secret: TEST_SECRET,
        vault: {
          ...VALID_VAULT,
          check: { v: 1, alg: 'AES-256-GCM', iv: 'short', ciphertext: 'bad' },
        },
      },
    });
    expect(res.status).toBe(400);
    const status = await readJson<{ setup: { ownerCreated: boolean } }>(
      await api('/api/v1/setup/status'),
    );
    expect(status.setup.ownerCreated).toBe(false);
  });

  it('respects complete: false when bundled domain and vault are supplied', async () => {
    const res = await api('/api/v1/setup', {
      method: 'POST',
      body: {
        email: TEST_EMAIL,
        secret: TEST_SECRET,
        domain: 'example.com',
        vault: VALID_VAULT,
        complete: false,
      },
    });
    expect(res.status).toBe(201);
    const body = await readJson<{ setup?: unknown; session: { setup: { completed: boolean } } }>(
      res,
    );
    expect(body.session.setup.completed).toBe(false);
  });

  it('rejects unauthenticated and malformed domain requests on /domain and /verify-domain', async () => {
    expect((await api('/api/v1/setup/domain', { method: 'POST', body: { domain: 'example.com' } })).status).toBe(401);
    expect((await api('/api/v1/setup/verify-domain', { method: 'POST', body: { domain: 'example.com' } })).status).toBe(401);

    const { cookie } = await seedOwner();
    for (const badDomain of ['not-a-domain', 'https://example.com', '*.example.com']) {
      const r1 = await api('/api/v1/setup/domain', {
        method: 'POST',
        cookie,
        body: { domain: badDomain },
      });
      expect(r1.status).toBe(400);

      const r2 = await api('/api/v1/setup/verify-domain', {
        method: 'POST',
        cookie,
        body: { domain: badDomain },
      });
      expect(r2.status).toBe(400);
    }
  });
});
