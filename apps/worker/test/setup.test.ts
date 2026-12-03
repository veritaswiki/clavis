import { createExecutionContext, runInDurableObject } from 'cloudflare:test';
import { beforeEach, describe, expect, it } from 'vitest';
import { base64ToBytes } from '@clavis/shared';
import worker from '../src';
import { migrateAccountSchema } from '../src/durable/account/schema';
import { buildWelcomeHandoverEmail } from '../src/email/welcome';
import type { Env } from '../src/env';
import { DoSql } from '../src/lib/do-sql';
import {
  env,
  resetState,
  TEST_EMAIL,
  TEST_ORIGIN,
  TEST_SECRET,
  api,
  cookieFrom,
  readJson,
  seedOwner,
} from './helpers';

beforeEach(async () => {
  await resetState();
});

describe('owner setup and auth', () => {
  it('reports a fresh instance with runtime suggestedDomain without leaking owner data', async () => {
    const response = await api('/api/v1/setup/status');
    expect(response.status).toBe(200);
    const body = await readJson<{
      setup: { ownerCreated: boolean; domain: string | null; suggestedDomain: string | null };
    }>(response);
    expect(body.setup.ownerCreated).toBe(false);
    expect(body.setup.domain).toBeNull();
    expect(body.setup.suggestedDomain).toBe('clavis.test');
  });

  it('supports one-step setup with bundled domain + vault and fails fast on invalid domain', async () => {
    const invalidDomain = await api('/api/v1/setup', {
      method: 'POST',
      body: {
        email: 'admin@example.com',
        secret: TEST_SECRET,
        domain: 'not-a-domain',
      },
    });
    expect(invalidDomain.status).toBe(400);

    // Owner must not have been created after failed pre-validation
    const statusAfterBad = await api('/api/v1/setup/status');
    expect(
      (await readJson<{ setup: { ownerCreated: boolean } }>(statusAfterBad)).setup.ownerCreated,
    ).toBe(false);

    const response = await api('/api/v1/setup', {
      method: 'POST',
      body: {
        email: 'admin@example.com',
        secret: TEST_SECRET,
        domain: 'example.com',
        vault: {
          kdf: {
            name: 'Argon2id',
            memoryKiB: 65536,
            iterations: 3,
            parallelism: 4,
            salt: 'AAAAAAAAAAAAAAAAAAAAAA==',
          },
          check: {
            v: 1,
            alg: 'AES-256-GCM',
            iv: 'AAAAAAAAAAAAAAAA',
            ciphertext: 'AAAAAAAAAAAAAAAAAAAAAAAA',
          },
        },
        complete: true,
      },
    });
    expect(response.status).toBe(201);
    const body = await readJson<{
      session: {
        authenticated: boolean;
        owner: { email: string };
        setup: {
          ownerCreated: boolean;
          domain: string | null;
          vaultConfigured: boolean;
          completed: boolean;
        };
      };
    }>(response);
    expect(body.session.authenticated).toBe(true);
    expect(body.session.owner.email).toBe('admin@example.com');
    expect(body.session.setup.ownerCreated).toBe(true);
    expect(body.session.setup.domain).toBe('example.com');
    expect(body.session.setup.vaultConfigured).toBe(true);
    expect(body.session.setup.completed).toBe(true);
  });

  it('rejects a short passphrase during setup', async () => {
    const weak = await api('/api/v1/setup', {
      method: 'POST',
      body: { email: TEST_EMAIL, secret: 'too-short' },
    });
    expect(weak.status).toBe(400);
  });

  it('creates the owner once without a setup token and issues a session cookie', async () => {
    const response = await api('/api/v1/setup', {
      method: 'POST',
      body: { email: TEST_EMAIL, secret: TEST_SECRET },
    });
    expect(response.status).toBe(201);
    const cookie = cookieFrom(response);
    const body = await readJson<{ session: { authenticated: boolean; owner: { email: string } } }>(
      response,
    );
    expect(body.session.authenticated).toBe(true);
    expect(body.session.owner.email).toBe(TEST_EMAIL);

    const session = await api('/api/v1/auth/session', { cookie });
    expect(session.status).toBe(200);
    const sessionBody = await readJson<{
      authenticated: boolean;
      owner: { email: string } | null;
      setup: { ownerCreated: boolean };
    }>(session);
    expect(sessionBody.authenticated).toBe(true);
    expect(sessionBody.owner?.email).toBe(TEST_EMAIL);
    expect(sessionBody.setup.ownerCreated).toBe(true);

    const duplicate = await api('/api/v1/setup', {
      method: 'POST',
      body: { email: 'other@example.com', secret: TEST_SECRET },
    });
    expect(duplicate.status).toBe(409);
  });

  it('logs in, rejects bad credentials, and revokes on logout', async () => {
    const { cookie } = await seedOwner();
    const wrong = await api('/api/v1/auth/login', {
      method: 'POST',
      body: { email: TEST_EMAIL, secret: 'definitely-not-it' },
    });
    expect(wrong.status).toBe(401);

    const login = await api('/api/v1/auth/login', {
      method: 'POST',
      body: { email: TEST_EMAIL, secret: TEST_SECRET },
    });
    expect(login.status).toBe(200);
    const loginCookie = cookieFrom(login);
    expect(loginCookie).not.toBe(cookie);

    const logout = await api('/api/v1/auth/logout', { method: 'POST', cookie: loginCookie });
    expect(logout.status).toBe(200);
    const session = await api('/api/v1/auth/session', { cookie: loginCookie });
    const body = await readJson<{ authenticated: boolean }>(session);
    expect(body.authenticated).toBe(false);
  });

  it('rate-limits repeated bad logins', async () => {
    await seedOwner();
    for (let attempt = 0; attempt < 8; attempt += 1) {
      const response = await api('/api/v1/auth/login', {
        method: 'POST',
        body: { email: TEST_EMAIL, secret: `wrong-secret-${attempt}` },
      });
      expect(response.status).toBe(401);
    }
    const blocked = await api('/api/v1/auth/login', {
      method: 'POST',
      body: { email: TEST_EMAIL, secret: TEST_SECRET },
    });
    expect(blocked.status).toBe(429);
  });

  it('pairs an extension once and supports token revocation', async () => {
    const { cookie } = await seedOwner();
    const pairing = await api('/api/v1/auth/pairing-token', { method: 'POST', cookie });
    expect(pairing.status).toBe(200);
    const { code } = JSON.parse(await pairing.text()) as { code: string; expiresAt: string };
    expect(code).toMatch(/^[A-Z2-9]{4}-[A-Z2-9]{4}$/);

    const paired = await api('/api/v1/auth/pair', {
      method: 'POST',
      origin: 'chrome-extension://clavistestextension',
      body: { code, label: 'Test Chrome' },
    });
    expect(paired.status).toBe(200);
    const pairBody = JSON.parse(await paired.text()) as { token: string; apiBaseUrl: string; ownerEmail: string };
    expect(pairBody.apiBaseUrl).toBe('https://clavis.test');
    expect(pairBody.ownerEmail).toBe(TEST_EMAIL);

    const identities = await api('/api/v1/identities', { bearer: pairBody.token });
    expect(identities.status).toBe(200);

    const reuse = await api('/api/v1/auth/pair', {
      method: 'POST',
      origin: 'chrome-extension://clavistestextension',
      body: { code, label: 'Replay' },
    });
    expect(reuse.status).toBe(401);

    const tokens = await api('/api/v1/auth/tokens', { cookie });
    const tokenList = JSON.parse(await tokens.text()) as { items: Array<{ id: string; label: string }> };
    expect(tokenList.items).toHaveLength(1);
    expect(tokenList.items[0].label).toBe('Test Chrome');

    const revoked = await api(`/api/v1/auth/tokens/${tokenList.items[0].id}`, {
      method: 'DELETE',
      cookie,
    });
    expect(revoked.status).toBe(200);
    const afterRevoke = await api('/api/v1/identities', { bearer: pairBody.token });
    expect(afterRevoke.status).toBe(401);
  });

  it('does not let an extension token manage pairing tokens', async () => {
    const { cookie } = await seedOwner();
    const pairing = await api('/api/v1/auth/pairing-token', { method: 'POST', cookie });
    const { code } = await readJson<{ code: string }>(pairing);
    const paired = await api('/api/v1/auth/pair', {
      method: 'POST',
      origin: 'chrome-extension://clavistestextension',
      body: { code },
    });
    const { token } = await readJson<{ token: string }>(paired);
    const response = await api('/api/v1/auth/pairing-token', { method: 'POST', bearer: token });
    expect(response.status).toBe(403);
  });

  it('changes owner login passphrase, rotates current session, revokes other sessions, and audits', async () => {
    const { cookie: firstSession } = await seedOwner();
    const secondLogin = await api('/api/v1/auth/login', {
      method: 'POST',
      body: { email: TEST_EMAIL, secret: TEST_SECRET },
    });
    const secondSession = cookieFrom(secondLogin);

    // Wrong current password rejected
    const badCurrent = await api('/api/v1/auth/password', {
      method: 'POST',
      cookie: firstSession,
      body: { currentSecret: 'wrong-current-secret', newSecret: 'new-strong-passphrase-2026!' },
    });
    expect(badCurrent.status).toBe(401);

    // Same password rejected
    const samePass = await api('/api/v1/auth/password', {
      method: 'POST',
      cookie: firstSession,
      body: { currentSecret: TEST_SECRET, newSecret: TEST_SECRET },
    });
    expect(samePass.status).toBe(400);

    // Valid password change rotates session and revokes all older sessions
    const nextSecret = 'new-strong-passphrase-2026!';
    const changed = await api('/api/v1/auth/password', {
      method: 'POST',
      cookie: firstSession,
      body: { currentSecret: TEST_SECRET, newSecret: nextSecret },
    });
    expect(changed.status).toBe(200);
    const rotatedCookie = cookieFrom(changed);
    expect(rotatedCookie).not.toBe(firstSession);

    // Previous sessions are invalidated
    const oldSessionCheck = await api('/api/v1/auth/session', { cookie: secondSession });
    expect((await readJson<{ authenticated: boolean }>(oldSessionCheck)).authenticated).toBe(false);

    // Rotated session remains authenticated
    const newSessionCheck = await api('/api/v1/auth/session', { cookie: rotatedCookie });
    expect((await readJson<{ authenticated: boolean }>(newSessionCheck)).authenticated).toBe(true);

    // Old password fails login; new password succeeds
    const oldLogin = await api('/api/v1/auth/login', {
      method: 'POST',
      body: { email: TEST_EMAIL, secret: TEST_SECRET },
    });
    expect(oldLogin.status).toBe(401);

    const newLogin = await api('/api/v1/auth/login', {
      method: 'POST',
      body: { email: TEST_EMAIL, secret: nextSecret },
    });
    expect(newLogin.status).toBe(200);

    // Audit log recorded password change
    const auditRes = await api('/api/v1/audit?limit=10', { cookie: rotatedCookie });
    const audit = await readJson<{ items: Array<{ event: string }> }>(auditRes);
    expect(audit.items.some((e) => e.event === 'auth.password_changed')).toBe(true);
  });

  it('builds escaped English RFC 5322 welcome handover email and sends once during fresh setup only', async () => {
    const built = buildWelcomeHandoverEmail({
      to: 'owner@example.org',
      fromDomain: 'example.com',
      consoleUrl: 'https://clavis.example.com',
      adminEmail: 'admin@example.com',
      initialPassword: 'Temp<Pass>&2026!Secret',
      mailDomain: 'example.com',
      vaultInitialized: false,
    });
    expect(built.from).toBe('noreply@example.com');
    expect(built.to).toBe('owner@example.org');
    expect(built.subject).toContain('Clavis Deployed');
    expect(built.raw).toContain('From: "Clavis" <noreply@example.com>');
    expect(built.raw).toContain('To: <owner@example.org>');
    expect(built.raw).toContain('Content-Type: multipart/alternative;');
    expect(built.raw).toContain('Content-Type: text/plain; charset="utf-8"');
    expect(built.raw).toContain('Content-Type: text/html; charset="utf-8"');

    // Decode base64 MIME parts to verify English copy and HTML escaping of credentials
    const htmlPartMatch = built.raw.match(
      /Content-Type: text\/html; charset="utf-8"\r\nContent-Transfer-Encoding: base64\r\n\r\n([\s\S]+?)\r\n--clavis-handover-/,
    );
    expect(htmlPartMatch).toBeTruthy();
    const decodedHtml = new TextDecoder().decode(
      base64ToBytes(htmlPartMatch![1]!.replace(/\r\n/g, '')),
    );
    expect(decodedHtml).toContain('<html lang="en">');
    expect(decodedHtml).toContain('Admin Credentials');
    expect(decodedHtml).toContain('Temp&lt;Pass&gt;&amp;2026!Secret');

    const res = await api('/api/v1/setup', {
      method: 'POST',
      body: {
        email: 'admin@example.com',
        secret: TEST_SECRET,
        domain: 'example.com',
        notifyEmail: 'owner@example.org',
        consoleUrl: TEST_ORIGIN,
      },
    });
    expect(res.status).toBe(201);
    const cookie = cookieFrom(res);
    const body = await readJson<{
      session: { authenticated: boolean; owner: { email: string } };
      welcomeEmail?: { attempted: boolean; sent: boolean; to: string; from: string };
    }>(res);
    expect(body.session.owner.email).toBe('admin@example.com');
    expect(body.welcomeEmail?.attempted).toBe(true);
    expect(body.welcomeEmail?.sent).toBe(true);
    expect(body.welcomeEmail?.to).toBe('owner@example.org');
    expect(body.welcomeEmail?.from).toBe('noreply@example.com');

    // Audit log records metadata only (never the password)
    const auditRes = await api('/api/v1/audit?limit=10', { cookie });
    const auditText = await auditRes.text();
    expect(auditText).toContain('setup.welcome_email_sent');
    expect(auditText).not.toContain(TEST_SECRET);

    // Subsequent setup calls are permanently blocked (409) so SEND_EMAIL cannot be abused
    const replay = await api('/api/v1/setup', {
      method: 'POST',
      body: {
        email: 'attacker@evil.example',
        secret: TEST_SECRET,
        notifyEmail: 'victim@evil.example',
      },
    });
    expect(replay.status).toBe(409);
  });

  it('rejects arbitrary external consoleUrl values and allows configured APP_DOMAIN', async () => {
    const evilRes = await api('/api/v1/setup', {
      method: 'POST',
      body: {
        email: 'admin@example.com',
        secret: TEST_SECRET,
        domain: 'example.com',
        notifyEmail: 'owner@example.org',
        consoleUrl: 'https://evil.phishing.example',
      },
    });
    expect(evilRes.status).toBe(400);
    expect((await readJson<{ error: { code: string } }>(evilRes)).error.code).toBe(
      'invalid_console_url',
    );

    const badPathRes = await api('/api/v1/setup', {
      method: 'POST',
      body: {
        email: 'admin@example.com',
        secret: TEST_SECRET,
        consoleUrl: `${TEST_ORIGIN}/phish`,
      },
    });
    expect(badPathRes.status).toBe(400);

    // Owner must remain uninitialized after failed consoleUrl validation
    const statusAfter = await readJson<{ setup: { ownerCreated: boolean } }>(
      await api('/api/v1/setup/status'),
    );
    expect(statusAfter.setup.ownerCreated).toBe(false);

    // Configured APP_DOMAIN is accepted even when setup arrives on a workers.dev origin
    const customDomainEnv: Env = { ...env, APP_DOMAIN: 'clavis.example.com' };
    const workersDevOrigin = 'https://clavis-demo.workers.dev';
    const appDomainRes = await worker.fetch(
      new Request(`${workersDevOrigin}/api/v1/setup`, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          origin: workersDevOrigin,
        },
        body: JSON.stringify({
          email: 'admin@example.com',
          secret: TEST_SECRET,
          domain: 'example.com',
          notifyEmail: 'owner@example.org',
          consoleUrl: 'https://clavis.example.com',
        }),
      }),
      customDomainEnv,
      createExecutionContext(),
    );
    expect(appDomainRes.status).toBe(201);
  });

  it('enforces single-owner invariant atomically under concurrent setup requests and legacy migration', async () => {
    const [resA, resB] = await Promise.all([
      api('/api/v1/setup', {
        method: 'POST',
        body: { email: 'first@example.com', secret: TEST_SECRET },
      }),
      api('/api/v1/setup', {
        method: 'POST',
        body: { email: 'second@example.com', secret: TEST_SECRET },
      }),
    ]);

    const statuses = [resA.status, resB.status].sort((a, b) => a - b);
    expect(statuses).toEqual([201, 409]);

    const account = env.ACCOUNT.get(env.ACCOUNT.idFromName('owner'));
    await runInDurableObject(account, async (_instance, state) => {
      const db = new DoSql(state.storage.sql);
      const ownerCount = db.one<{ cnt: number }>('SELECT COUNT(*) AS cnt FROM owner')?.cnt;
      const sessionCount = db.one<{ cnt: number }>('SELECT COUNT(*) AS cnt FROM sessions')?.cnt;
      expect(ownerCount).toBe(1);
      expect(sessionCount).toBe(1);

      // Direct second insert must be rejected by the DB-level singleton constraint
      expect(() =>
        db.exec(
          'INSERT INTO owner (id, email, password_hash, created_at) VALUES (?, ?, ?, ?)',
          crypto.randomUUID(),
          'bypass@example.com',
          'hash',
          new Date().toISOString(),
        ),
      ).toThrow();
    });

    // Verify safe migration of a legacy owner table without the singleton column
    const legacyAccount = env.ACCOUNT.get(env.ACCOUNT.idFromName('legacy-singleton-test'));
    await runInDurableObject(legacyAccount, async (_instance, state) => {
      const db = new DoSql(state.storage.sql);
      db.exec('DROP TABLE IF EXISTS owner');
      db.exec(
        `CREATE TABLE owner (
          id TEXT PRIMARY KEY,
          email TEXT NOT NULL UNIQUE,
          password_hash TEXT NOT NULL,
          created_at TEXT NOT NULL,
          webauthn_user_id TEXT
        )`,
      );
      db.exec(
        'INSERT INTO owner (id, email, password_hash, created_at) VALUES (?, ?, ?, ?)',
        'legacy-id-1',
        'legacy@example.com',
        'hash-1',
        new Date().toISOString(),
      );

      migrateAccountSchema(db);

      expect(() =>
        db.exec(
          'INSERT INTO owner (id, email, password_hash, created_at) VALUES (?, ?, ?, ?)',
          'legacy-id-2',
          'second-legacy@example.com',
          'hash-2',
          new Date().toISOString(),
        ),
      ).toThrow();
    });
  });
});
