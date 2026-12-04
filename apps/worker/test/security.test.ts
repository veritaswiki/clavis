import { beforeEach, describe, expect, it } from 'vitest';
import { sanitizeEmailHtml } from '../src/email/sanitize';
import {
  TEST_EMAIL,
  api,
  cookieFrom,
  createIdentity,
  readJson,
  resetState,
  seedOwner,
} from './helpers';

beforeEach(async () => {
  await resetState();
});

describe('security boundaries', () => {
  it('sets hardened session cookies and security headers', async () => {
    const setup = await api('/api/v1/setup', {
      method: 'POST',
      body: {
        email: TEST_EMAIL,
        secret: 'correct-horse-battery-staple',
      },
    });
    const setCookie = setup.headers.get('set-cookie') ?? '';
    expect(setCookie).toContain('__Host-clavis_session=');
    expect(setCookie).toContain('HttpOnly');
    expect(setCookie).toContain('Secure');
    expect(setCookie).toContain('SameSite=Strict');

    const health = await api('/api/v1/health');
    expect(health.headers.get('x-content-type-options')).toBe('nosniff');
    expect(health.headers.get('x-frame-options')).toBe('DENY');
    expect(health.headers.get('referrer-policy')).toBe('no-referrer');
    expect(health.headers.get('strict-transport-security')).toContain('max-age=');
    expect(health.headers.get('content-security-policy')).toBeNull();
  });

  it('rejects cookie-authenticated cross-origin state changes', async () => {
    const { cookie } = await seedOwner();
    const foreign = await api('/api/v1/identities', {
      method: 'POST',
      cookie,
      origin: 'https://evil.example',
      body: { origin: 'https://github.com' },
    });
    expect(foreign.status).toBe(403);

    const noOrigin = await api('/api/v1/identities', {
      method: 'POST',
      cookie,
      origin: null,
      body: { origin: 'https://github.com' },
    });
    expect(noOrigin.status).toBe(403);

    const sameOrigin = await api('/api/v1/identities', {
      method: 'POST',
      cookie,
      body: { origin: 'https://github.com' },
    });
    expect(sameOrigin.status).toBe(201);
  });

  it('allows extension origins with CORS but never with credentials', async () => {
    const preflight = await api('/api/v1/identities', {
      method: 'OPTIONS',
      origin: 'chrome-extension://clavistestextension',
      headers: {
        'access-control-request-method': 'POST',
        'access-control-request-headers': 'authorization,content-type',
      },
    });
    expect(preflight.status).toBe(204);
    expect(preflight.headers.get('access-control-allow-origin')).toBe(
      'chrome-extension://clavistestextension',
    );
    expect(preflight.headers.get('access-control-allow-credentials')).toBeNull();

    const foreign = await api('/api/v1/identities', {
      method: 'OPTIONS',
      origin: 'https://evil.example',
    });
    expect(foreign.status).toBe(403);
  });

  it('requires authentication on every private surface', async () => {
    const paths = [
      '/api/v1/identities',
      '/api/v1/vault?identityId=00000000-0000-4000-8000-000000000000',
      '/api/v1/mail?identityId=00000000-0000-4000-8000-000000000000',
      '/api/v1/audit',
      '/api/v1/auth/tokens',
    ];
    for (const path of paths) {
      const response = await api(path);
      expect(response.status).toBe(401);
    }
  });

  it('keeps the extension scope out of web-only controls', async () => {
    const { cookie } = await seedOwner();
    const pairing = await api('/api/v1/auth/pairing-token', { method: 'POST', cookie });
    const { code } = await readJson<{ code: string }>(pairing);
    const paired = await api('/api/v1/auth/pair', {
      method: 'POST',
      origin: 'chrome-extension://clavistestextension',
      body: { code },
    });
    const { token } = await readJson<{ token: string }>(paired);

    const audit = await api('/api/v1/audit', { bearer: token });
    expect(audit.status).toBe(403);
    const tokens = await api('/api/v1/auth/tokens', { bearer: token });
    expect(tokens.status).toBe(403);
    const identities = await api('/api/v1/identities', { bearer: token });
    expect(identities.status).toBe(200);
  });

  it('rejects malformed JSON and unknown routes with JSON errors', async () => {
    const { cookie } = await seedOwner();
    const malformed = await api('/api/v1/identities', {
      method: 'POST',
      cookie,
      headers: { 'content-type': 'application/json' },
      body: undefined,
    });
    expect([400, 422]).toContain(malformed.status);

    const unknown = await api('/api/v1/does-not-exist');
    expect(unknown.status).toBe(404);
    const body = await readJson<{ error: { code: string } }>(unknown);
    expect(body.error.code).toBe('not_found');
  });

  it('exposes active OIDC discovery, ES256 JWKS, and validates authorize requests', async () => {
    const discovery = await api('/.well-known/openid-configuration');
    expect(discovery.status).toBe(200);
    const body = await readJson<{
      issuer: string;
      authorization_endpoint: string;
      jwks_uri: string;
      code_challenge_methods_supported: string[];
      'clavis:idp_status': string;
    }>(discovery);
    expect(body.issuer).toBe('https://clavis.test');
    expect(body.authorization_endpoint).toBe('https://clavis.test/oauth/authorize');
    expect(body.jwks_uri).toBe('https://clavis.test/oauth/jwks');
    expect(body.code_challenge_methods_supported).toEqual(['S256']);
    expect(body['clavis:idp_status']).toBe('active');

    const authorize = await api('/oauth/authorize');
    expect(authorize.status).toBe(400);
    const jwks = await api('/oauth/jwks');
    const jwksBody = await readJson<{ keys: Array<{ kty: string; crv: string; alg: string }> }>(jwks);
    expect(jwksBody.keys).toHaveLength(1);
    expect(jwksBody.keys[0]?.kty).toBe('EC');
    expect(jwksBody.keys[0]?.crv).toBe('P-256');
    expect(jwksBody.keys[0]?.alg).toBe('ES256');
  });

  it('does not expose the owner email on the public setup status', async () => {
    await seedOwner();
    const status = await api('/api/v1/setup/status');
    const text = await status.text();
    expect(text).not.toContain(TEST_EMAIL);
    expect(text).not.toContain('owner@');
  });

  it('normalizes explicit default ports before binding an alias', async () => {
    const { cookie } = await seedOwner();
    const identity = await createIdentity(cookie, 'https://github.com:443/');
    expect(identity.origin).toBe('https://github.com');
    const lookup = await api('/api/v1/identities/lookup?origin=https%3A%2F%2Fgithub.com', {
      cookie,
    });
    expect((await readJson<{ match: string }>(lookup)).match).toBe('exact');
  });

  it('enforces single-owner initialization and rejects a second setup request', async () => {
    await seedOwner();
    const response = await api('/api/v1/setup', {
      method: 'POST',
      body: {
        email: 'second-owner@example.com',
        secret: 'correct-horse-battery-staple',
      },
    });
    expect(response.status).toBe(409);
    expect(response.headers.get('set-cookie')).toBeNull();
  });

  it('does not issue a session for a bad login', async () => {
    await seedOwner();
    const response = await api('/api/v1/auth/login', {
      method: 'POST',
      body: { email: TEST_EMAIL, secret: 'wrong-secret-value' },
    });
    expect(response.status).toBe(401);
    expect(response.headers.get('set-cookie')).toBeNull();
  });

  it('restricts extension CSRF exemptions strictly to POST /api/v1/auth/pair (P0-2)', async () => {
    const { cookie } = await seedOwner();

    // Third-party extension origin with session cookie must NOT bypass CSRF on admin routes
    const chromeForged = await api('/api/v1/identities', {
      method: 'POST',
      cookie,
      origin: 'chrome-extension://unrelatedthirdpartyext',
      body: { origin: 'https://evil.example' },
    });
    expect(chromeForged.status).toBe(403);

    const mozForged = await api('/api/v1/identities', {
      method: 'POST',
      cookie,
      origin: 'moz-extension://unrelatedthirdpartyext',
      body: { origin: 'https://evil.example' },
    });
    expect(mozForged.status).toBe(403);

    // Missing Origin + x-clavis-client: extension must NOT bypass CSRF on non-pair cookie routes
    const headerForged = await api('/api/v1/identities', {
      method: 'POST',
      cookie,
      origin: null,
      headers: { 'x-clavis-client': 'extension' },
      body: { origin: 'https://evil.example' },
    });
    expect(headerForged.status).toBe(403);

    // Pairing endpoint still accepts both extension Origin and SW x-clavis-client: extension
    const p1 = await api('/api/v1/auth/pairing-token', { method: 'POST', cookie });
    const { code: code1 } = await readJson<{ code: string }>(p1);
    const pairedByHeader = await api('/api/v1/auth/pair', {
      method: 'POST',
      origin: null,
      headers: { 'x-clavis-client': 'extension' },
      body: { code: code1 },
    });
    expect(pairedByHeader.status).toBe(200);
  });

  it('validates message id on POST /api/v1/mail/:id/read (P1-3) and rejects CSS backslash escapes in email sanitizer (P2-1)', async () => {
    const { cookie } = await seedOwner();
    const identity = await createIdentity(cookie);

    const badRead = await api(`/api/v1/mail/not-a-uuid/read?identityId=${identity.id}`, {
      method: 'POST',
      cookie,
    });
    expect(badRead.status).toBe(400);
    expect((await readJson<{ error: { code: string } }>(badRead)).error.code).toBe(
      'invalid_message_id',
    );

    const sanitized = await sanitizeEmailHtml(
      '<div style="background-image: \\75rl(https://evil.example/pixel.png)">hi</div>',
      { allowRemoteImages: true },
    );
    expect(sanitized).not.toContain('75rl');
    expect(sanitized).not.toContain('evil.example');

    // Unknown GET /api/* routes outside /api/v1/* must return 404 JSON instead of SPA index.html
    const unknownApi = await api('/api/config');
    expect(unknownApi.status).toBe(404);
    expect((await readJson<{ error: { code: string } }>(unknownApi)).error.code).toBe('not_found');
  });
});
