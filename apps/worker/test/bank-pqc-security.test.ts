import { runInDurableObject } from 'cloudflare:test';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import {
  bytesToBase64,
  createVaultKdf,
  deriveVaultKey,
  encryptVaultItem,
  HOST_SESSION_COOKIE,
  randomBytes,
  SESSION_COOKIE,
  SESSION_IDLE_TTL_SECONDS,
  utf8,
  vaultItemAad,
  type ActiveSessionDTO,
  type AgentConnectionCreatedDTO,
  type AuditVerificationDTO,
  type SecurityPostureDTO,
  type ServiceCredentialDTO,
  type VaultItemPlaintext,
  type VaultSyncDeltaDTO,
} from '@clavis/shared';
import { canonicalAuditCheckpointMessage } from '@clavis/shared/audit-chain';
import { verifyHybridAuditPayload } from '@clavis/shared/pq';
import { createApp } from '../src/app';
import {
  MAX_OWNER_PBKDF2_ITERATIONS,
  OWNER_PBKDF2_ITERATIONS,
  hashPassword,
  verifyPassword,
} from '../src/lib/owner-auth';
import { ApprovalService } from '../src/durable/gateway/approvals';
import { SecretBox } from '../src/durable/gateway/secret-box';
import type { Env } from '../src/env';
import { DoSql } from '../src/lib/do-sql';
import {
  EnvelopeWrapManager,
  getKekPosture,
  MANAGED_PREFIX,
  WRAPPED_PREFIX,
  WRAPPED_V2_PREFIX,
} from '../src/lib/kek-wrap';
import { signPasskeyDeleteProof } from '../src/lib/owner-auth-proof';
import {
  TEST_EMAIL,
  TEST_ORIGIN,
  TEST_SECRET,
  api,
  cookieFrom,
  createIdentity,
  env,
  readJson,
  resetState,
  seedOwner,
} from './helpers';

const KEK_V1_OLD = 'legacy-kek-rotation-source-at-least-32-chars-2025';
const KEK_V2_NEW = 'rotated-kek-target-hkdf-sha512-at-least-32-chars-2026';
const KEK_WRONG = 'completely-unrelated-wrong-kek-at-least-32-chars-9999';

async function wrapLegacyV1(
  material: string,
  domainSep: string,
  plaintext: Uint8Array<ArrayBuffer>,
  aad: Uint8Array<ArrayBuffer>,
): Promise<string> {
  const derived = await crypto.subtle.digest('SHA-256', utf8(`${domainSep}:${material}`));
  const key = await crypto.subtle.importKey('raw', derived, { name: 'AES-GCM', length: 256 }, false, [
    'encrypt',
  ]);
  const iv = randomBytes(12);
  const ct = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv, additionalData: aad, tagLength: 128 },
    key,
    plaintext,
  );
  return `${WRAPPED_PREFIX}${bytesToBase64(iv)}.${bytesToBase64(new Uint8Array(ct))}`;
}

describe('Phase PQ-2: Bank-grade KEK rotation, SHA-512 + ML-DSA-65 audit ledger, __Host- sessions & security posture', () => {
  beforeEach(async () => {
    await resetState();
  });

  // ---------------------------------------------------------------- 1. KEK HKDF-SHA-512 & Rotation

  it('derives wrapped:v2: via HKDF-SHA-512, upgrades legacy wrapped:v1:/managed:v1:, and rotates via GATEWAY_KEK_PREVIOUS', async () => {
    const gateway = env.GATEWAY.get(env.GATEWAY.idFromName('owner'));
    await runInDurableObject(gateway, async (_instance, state) => {
      const sql = new DoSql(state.storage.sql);
      sql.exec('CREATE TABLE IF NOT EXISTS gateway_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)');
      const txSpy = vi.spyOn(state.storage, 'transactionSync');

      const domainSep = 'clavis:gateway-kek-wrap:v1';
      const aad = utf8('clavis:gateway-kek:v1');
      const secret = utf8('bank-grade-dek-material-32-bytes!');

      const manager = new EnvelopeWrapManager({
        metaTable: 'gateway_meta',
        managedMetaKey: 'gateway_wrap_key_v1',
        domainSep,
        sql,
        storage: state.storage,
        label: 'Gateway credentials',
        managedLabel: 'Gateway',
      });

      const prodOld: Env = { ...env, ENVIRONMENT: 'production', GATEWAY_KEK: KEK_V1_OLD, GATEWAY_KEK_PREVIOUS: undefined };
      const prodRotate: Env = {
        ...env,
        ENVIRONMENT: 'production',
        GATEWAY_KEK: KEK_V2_NEW,
        GATEWAY_KEK_PREVIOUS: KEK_V1_OLD,
      };
      const prodNewOnly: Env = {
        ...env,
        ENVIRONMENT: 'production',
        GATEWAY_KEK: KEK_V2_NEW,
        GATEWAY_KEK_PREVIOUS: undefined,
      };
      const prodWrong: Env = {
        ...env,
        ENVIRONMENT: 'production',
        GATEWAY_KEK: KEK_WRONG,
        GATEWAY_KEK_PREVIOUS: KEK_WRONG,
      };

      // A. Fresh wrap emits wrapped:v2: (HKDF-SHA-512)
      const v2Encoded = await manager.wrapCombined(secret, aad, prodOld);
      expect(v2Encoded.startsWith(WRAPPED_V2_PREFIX)).toBe(true);
      expect(new TextDecoder().decode(await manager.unwrapCombined(v2Encoded, aad, prodOld))).toBe(
        'bank-grade-dek-material-32-bytes!',
      );

      // B. Legacy wrapped:v1: (SHA-256) unwraps under same key and upgrades -> wrapped:v2: inside transactionSync
      const legacyV1 = await wrapLegacyV1(KEK_V1_OLD, domainSep, secret, aad);
      expect(legacyV1.startsWith(WRAPPED_PREFIX)).toBe(true);
      let upgradedFromV1 = '';
      txSpy.mockClear();
      const plainFromV1 = await manager.unwrapCombined(legacyV1, aad, prodOld, (next) => {
        upgradedFromV1 = next;
      });
      expect(new TextDecoder().decode(plainFromV1)).toBe('bank-grade-dek-material-32-bytes!');
      expect(upgradedFromV1.startsWith(WRAPPED_V2_PREFIX)).toBe(true);
      expect(txSpy).toHaveBeenCalledTimes(1);

      // C. Zero-downtime rotation: wrapped:v2: under KEK_V1_OLD unwraps via GATEWAY_KEK_PREVIOUS and re-wraps under KEK_V2_NEW
      let rotatedFromV2 = '';
      txSpy.mockClear();
      const rotatedPlain = await manager.unwrapCombined(v2Encoded, aad, prodRotate, (next) => {
        rotatedFromV2 = next;
      });
      expect(new TextDecoder().decode(rotatedPlain)).toBe('bank-grade-dek-material-32-bytes!');
      expect(rotatedFromV2.startsWith(WRAPPED_V2_PREFIX)).toBe(true);
      expect(txSpy).toHaveBeenCalledTimes(1);

      // Once re-wrapped, KEK_V2_NEW alone unlocks without GATEWAY_KEK_PREVIOUS
      expect(
        new TextDecoder().decode(await manager.unwrapCombined(rotatedFromV2, aad, prodNewOnly)),
      ).toBe('bank-grade-dek-material-32-bytes!');

      // D. Rotation directly from legacy wrapped:v1: (SHA-256 under KEK_V1_OLD) -> wrapped:v2: (HKDF-SHA-512 under KEK_V2_NEW)
      let rotatedFromV1 = '';
      const rotatedV1Plain = await manager.unwrapCombined(legacyV1, aad, prodRotate, (next) => {
        rotatedFromV1 = next;
      });
      expect(new TextDecoder().decode(rotatedV1Plain)).toBe('bank-grade-dek-material-32-bytes!');
      expect(rotatedFromV1.startsWith(WRAPPED_V2_PREFIX)).toBe(true);
      expect(
        new TextDecoder().decode(await manager.unwrapCombined(rotatedFromV1, aad, prodNewOnly)),
      ).toBe('bank-grade-dek-material-32-bytes!');

      // E. Wrong current + wrong previous fails closed
      await expect(manager.unwrapCombined(rotatedFromV2, aad, prodWrong)).rejects.toThrow();

      // F. SecretBox end-to-end rotation across cold restarts
      sql.exec('DELETE FROM gateway_meta');
      const oldBox = new SecretBox(sql, prodOld, state.storage);
      const enc = await oldBox.encryptSecret('cred-rot', 'stripe', 'sk_live_rotation_secret');
      const credRow = {
        id: 'cred-rot',
        service: 'stripe',
        secret_ciphertext: enc.ciphertext,
        secret_iv: enc.iv,
      } as Parameters<SecretBox['decryptSecret']>[0];
      expect(sql.getMeta('gateway_meta', 'gateway_kek_v1')?.startsWith(WRAPPED_V2_PREFIX)).toBe(true);

      const rotatingBox = new SecretBox(sql, prodRotate, state.storage);
      expect(await rotatingBox.decryptSecret(credRow)).toBe('sk_live_rotation_secret');

      // Now remove GATEWAY_KEK_PREVIOUS; cold box with ONLY KEK_V2_NEW succeeds!
      const finalBox = new SecretBox(sql, prodNewOnly, state.storage);
      expect(await finalBox.decryptSecret(credRow)).toBe('sk_live_rotation_secret');

      // G. getKekPosture accuracy
      expect(await getKekPosture(prodRotate)).toEqual({
        kekMode: 'external',
        kekVersion: 'v2-hkdf-sha512',
        kekRotationReady: true,
      });
      expect(await getKekPosture(prodNewOnly)).toEqual({
        kekMode: 'external',
        kekVersion: 'v2-hkdf-sha512',
        kekRotationReady: false,
      });
      expect(
        await getKekPosture({ ENVIRONMENT: 'production', GATEWAY_KEK: undefined }),
      ).toEqual({
        kekMode: 'managed',
        kekVersion: 'v2-hkdf-sha512',
        kekRotationReady: false,
      });
      expect(await getKekPosture({ ENVIRONMENT: 'test', GATEWAY_KEK: undefined })).toEqual({
        kekMode: 'dev-fallback',
        kekVersion: 'v2-hkdf-sha512',
        kekRotationReady: false,
      });
    });
  });

  // ---------------------------------------------------------------- 2. SHA-512 Audit Chain + ML-DSA-65 Verification

  it('chains AccountDO & GatewayDO audits with SHA-512, signs checkpoints with ECDSA-P256+ML-DSA-65, and detects tampering', async () => {
    const { cookie } = await seedOwner({ vault: true });
    await createIdentity(cookie, 'https://bank-audit.example');

    // Trigger at least 1 GatewayDO custody_audit row (agent invokes missing credential -> refused audit row)
    const agent = await readJson<AgentConnectionCreatedDTO>(
      await api('/api/v1/gateway/agents', {
        method: 'POST',
        cookie,
        body: { name: 'AuditTestAgent', clientType: 'mcp', defaultTier: 'full' },
      }),
    );
    const cred = await readJson<ServiceCredentialDTO>(
      await api('/api/v1/gateway/credentials', {
        method: 'POST',
        cookie,
        body: {
          service: 'AuditSvc',
          label: 'Audit Key',
          ownerMode: 'human',
          allowedDomains: ['api.audit.example'],
          secretValue: 'sk-audit-test-secret-12345',
        },
      }),
    );
    expect(cred.id).toBeTruthy();
    const refused = await api('/api/v1/gateway/invoke', {
      method: 'POST',
      bearer: agent.token,
      body: { service: 'AuditSvc', method: 'GET', url: 'https://api.audit.example/ping' },
    });
    expect(refused.status).toBe(403);

    // 1. Verify intact chains & independently verify CNSA 2.0 ECDSA-P384+ML-DSA-87 checkpoint signature
    const verifyRes = await api('/api/v1/audit/verify', { cookie });
    expect(verifyRes.status).toBe(200);
    const verified = await readJson<AuditVerificationDTO>(verifyRes);
    expect(verified.verified).toBe(true);
    expect(verified.hashAlgorithm).toBe('SHA-512');
    expect(verified.signatureAlgorithm).toBe('ECDSA-P384+ML-DSA-87');
    expect(verified.accountLedger.ok).toBe(true);
    expect(verified.accountLedger.chainedEntries).toBeGreaterThanOrEqual(3);
    expect(verified.accountLedger.headSeq).toBe(verified.accountLedger.chainedEntries);
    expect(verified.accountLedger.headHash).toMatch(/^[0-9a-f]{128}$/);
    expect(verified.gatewayLedger.ok).toBe(true);
    expect(verified.gatewayLedger.chainedEntries).toBeGreaterThanOrEqual(1);
    expect(verified.gatewayLedger.headHash).toMatch(/^[0-9a-f]{128}$/);

    // Independent offline verification using @clavis/shared/pq + canonical message
    expect(
      await verifyHybridAuditPayload(verified.checkpoint, verified.signature, verified.publicKey),
    ).toBe(true);
    expect(
      await verifyHybridAuditPayload(
        canonicalAuditCheckpointMessage(verified.checkpoint),
        verified.signature,
        verified.publicKey,
      ),
    ).toBe(true);
    // Tampering with checkpoint or ML-DSA-65 signature fails closed
    expect(
      await verifyHybridAuditPayload(
        { ...verified.checkpoint, accountHeadSeq: verified.checkpoint.accountHeadSeq + 1 },
        verified.signature,
        verified.publicKey,
      ),
    ).toBe(false);
    expect(
      await verifyHybridAuditPayload(
        verified.checkpoint,
        {
          ...verified.signature,
          mlDsaSigB64u: `${verified.signature.mlDsaSigB64u.slice(0, -2)}AA`,
        },
        verified.publicKey,
      ),
    ).toBe(false);

    // Verify private PQ signing key is encrypted at rest in AccountDO.meta
    const accountStub = env.ACCOUNT.get(env.ACCOUNT.idFromName('owner'));
    const storedPqPriv = await runInDurableObject(accountStub, (_inst, state) =>
      new DoSql(state.storage.sql).getMeta('meta', 'audit_pq_signing_key_v1'),
    );
    expect(
      storedPqPriv?.startsWith(WRAPPED_V2_PREFIX) || storedPqPriv?.startsWith(MANAGED_PREFIX),
    ).toBe(true);

    // 2. Legacy unchained row is counted cleanly without breaking chained entries
    await runInDurableObject(accountStub, (_inst, state) => {
      new DoSql(state.storage.sql).exec(
        `INSERT INTO audit_log (id, event, actor, detail_json, ip, created_at, seq, prev_hash, entry_hash)
         VALUES (?, 'legacy.pre_chain', 'owner', '{}', NULL, '2025-01-01T00:00:00.000Z', NULL, NULL, NULL)`,
        crypto.randomUUID(),
      );
    });
    const withLegacy = await readJson<AuditVerificationDTO>(
      await api('/api/v1/audit/verify', { cookie }),
    );
    expect(withLegacy.verified).toBe(true);
    expect(withLegacy.accountLedger.legacyUnchainedEntries).toBe(1);

    // 3. Tamper with an AccountDO audit row -> detected at exact seq
    const originalDetail = await runInDurableObject(accountStub, (_inst, state) => {
      const db = new DoSql(state.storage.sql);
      const row = db.one<{ detail_json: string }>('SELECT detail_json FROM audit_log WHERE seq = 1')!;
      db.exec(`UPDATE audit_log SET detail_json = '{"tampered":true}' WHERE seq = 1`);
      return row.detail_json;
    });
    const tamperedAccount = await readJson<AuditVerificationDTO>(
      await api('/api/v1/audit/verify', { cookie }),
    );
    expect(tamperedAccount.verified).toBe(false);
    expect(tamperedAccount.accountLedger.ok).toBe(false);
    expect(tamperedAccount.accountLedger.brokenAtSeq).toBe(1);

    // Restore AccountDO row, then tamper with GatewayDO custody_audit row -> detected
    await runInDurableObject(accountStub, (_inst, state) => {
      new DoSql(state.storage.sql).exec(
        'UPDATE audit_log SET detail_json = ? WHERE seq = 1',
        originalDetail,
      );
    });
    const gwStub = env.GATEWAY.get(env.GATEWAY.idFromName('owner'));
    await runInDurableObject(gwStub, (_inst, state) => {
      new DoSql(state.storage.sql).exec(
        "UPDATE custody_audit SET action_summary = 'forged-summary' WHERE seq = 1",
      );
    });
    const tamperedGateway = await readJson<AuditVerificationDTO>(
      await api('/api/v1/audit/verify', { cookie }),
    );
    expect(tamperedGateway.verified).toBe(false);
    expect(tamperedGateway.accountLedger.ok).toBe(true);
    expect(tamperedGateway.gatewayLedger.ok).toBe(false);
    expect(tamperedGateway.gatewayLedger.brokenAtSeq).toBe(1);
  });

  // ---------------------------------------------------------------- 3. __Host- Cookie on HTTPS + HTTP Localhost Fallback

  it('issues __Host-clavis_session with SameSite=Strict on HTTPS and falls back to clavis_session on HTTP localhost', async () => {
    // HTTPS setup sets __Host-clavis_session (HttpOnly; Secure; SameSite=Strict; Path=/; no Domain)
    const setupRes = await api('/api/v1/setup', {
      method: 'POST',
      body: { email: TEST_EMAIL, secret: TEST_SECRET },
    });
    expect(setupRes.status).toBe(201);
    const httpsSetCookie = setupRes.headers.get('set-cookie') ?? '';
    expect(httpsSetCookie).toContain(`${HOST_SESSION_COOKIE}=`);
    expect(httpsSetCookie).toContain('HttpOnly');
    expect(httpsSetCookie).toContain('Secure');
    expect(httpsSetCookie).toContain('SameSite=Strict');
    expect(httpsSetCookie).toContain('Path=/');
    expect(httpsSetCookie).not.toMatch(/;\s*Domain=/i);

    const hostCookie = cookieFrom(setupRes);
    expect(hostCookie.startsWith(`${HOST_SESSION_COOKIE}=`)).toBe(true);
    const rawToken = hostCookie.slice(`${HOST_SESSION_COOKIE}=`.length);

    // Legacy clavis_session cookie with the same valid token is still accepted smoothly
    const legacyAuthRes = await api('/api/v1/auth/session', {
      cookie: `${SESSION_COOKIE}=${rawToken}`,
    });
    expect((await readJson<{ authenticated: boolean }>(legacyAuthRes)).authenticated).toBe(true);

    // HTTP localhost login sets clavis_session without Secure or __Host- prefix
    const app = createApp();
    const httpLogin = await app.fetch(
      new Request('http://localhost:8787/api/v1/auth/login', {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          origin: 'http://localhost:8787',
        },
        body: JSON.stringify({ email: TEST_EMAIL, secret: TEST_SECRET }),
      }),
      env,
    );
    expect(httpLogin.status).toBe(200);
    const httpSetCookie = httpLogin.headers.get('set-cookie') ?? '';
    expect(httpSetCookie).toContain(`${SESSION_COOKIE}=`);
    expect(httpSetCookie).not.toContain(HOST_SESSION_COOKIE);
    expect(httpSetCookie).toContain('HttpOnly');
    expect(httpSetCookie).toContain('SameSite=Strict');
    expect(httpSetCookie).not.toContain('Secure');
  });

  // ---------------------------------------------------------------- 4. Idle Timeout, Active Sessions & Panic Revoke

  it('enforces 2h idle session timeout, lists active sessions, revokes individual sessions, and panic-revokes others + extensions', async () => {
    const { cookie: cookie1 } = await seedOwner();

    // Login twice more from distinct clients
    const login2 = await api('/api/v1/auth/login', {
      method: 'POST',
      headers: {
        'cf-connecting-ip': '198.51.100.20',
        'user-agent': 'ClavisTestBrowser/2.0 (macOS)',
      },
      body: { email: TEST_EMAIL, secret: TEST_SECRET },
    });
    expect(login2.status).toBe(200);
    const cookie2 = cookieFrom(login2);

    const login3 = await api('/api/v1/auth/login', {
      method: 'POST',
      headers: {
        'cf-connecting-ip': '198.51.100.30',
        'user-agent': 'ClavisTestBrowser/3.0 (iPhone)',
      },
      body: { email: TEST_EMAIL, secret: TEST_SECRET },
    });
    expect(login3.status).toBe(200);
    const cookie3 = cookieFrom(login3);

    // Pair an extension token and verify extension cannot access web-only security endpoints
    const { code } = await readJson<{ code: string }>(
      await api('/api/v1/auth/pairing-token', { method: 'POST', cookie: cookie1 }),
    );
    const { token: extToken } = await readJson<{ token: string }>(
      await api('/api/v1/auth/pair', {
        method: 'POST',
        origin: 'chrome-extension://clavistestextension',
        body: { code, label: 'Test Ext' },
      }),
    );
    expect((await api('/api/v1/security/posture', { bearer: extToken })).status).toBe(403);
    expect((await api('/api/v1/audit/verify', { bearer: extToken })).status).toBe(403);
    expect((await api('/api/v1/auth/sessions', { bearer: extToken })).status).toBe(403);

    // List active sessions from cookie1
    const listRes = await api('/api/v1/auth/sessions', { cookie: cookie1 });
    expect(listRes.status).toBe(200);
    const { items } = await readJson<{ items: ActiveSessionDTO[] }>(listRes);
    expect(items).toHaveLength(3);
    expect(items.filter((s) => s.current)).toHaveLength(1);
    const session2 = items.find((s) => s.ip === '198.51.100.20');
    expect(session2).toBeTruthy();
    expect(session2?.userAgent).toBe('ClavisTestBrowser/2.0 (macOS)');
    expect(session2?.reauthenticatedAt).toBeTruthy();

    // DELETE /api/v1/auth/sessions/:id revokes session2 only
    const del2 = await api(`/api/v1/auth/sessions/${session2!.id}`, {
      method: 'DELETE',
      cookie: cookie1,
    });
    expect(del2.status).toBe(200);
    expect((await api('/api/v1/auth/sessions', { cookie: cookie2 })).status).toBe(401);
    expect((await api('/api/v1/auth/sessions', { cookie: cookie3 })).status).toBe(200);

    // POST /api/v1/auth/sessions/revoke-others with includeExtensions: true
    const panicRes = await api('/api/v1/auth/sessions/revoke-others', {
      method: 'POST',
      cookie: cookie1,
      body: { includeExtensions: true },
    });
    expect(panicRes.status).toBe(200);
    const panic = await readJson<{
      ok: boolean;
      revokedSessions: number;
      revokedExtensions: number;
    }>(panicRes);
    expect(panic).toEqual({ ok: true, revokedSessions: 1, revokedExtensions: 1 });
    expect((await api('/api/v1/auth/sessions', { cookie: cookie3 })).status).toBe(401);
    expect((await api('/api/v1/identities', { bearer: extToken })).status).toBe(401);
    expect((await api('/api/v1/auth/sessions', { cookie: cookie1 })).status).toBe(200);

    // Idle timeout expiration: backdate last_used_at beyond SESSION_IDLE_TTL_SECONDS while expires_at stays future
    const accountStub = env.ACCOUNT.get(env.ACCOUNT.idFromName('owner'));
    const staleIso = new Date(Date.now() - (SESSION_IDLE_TTL_SECONDS + 120) * 1000).toISOString();
    await runInDurableObject(accountStub, (_inst, state) => {
      new DoSql(state.storage.sql).exec('UPDATE sessions SET last_used_at = ?', staleIso);
    });
    const idleExpired = await api('/api/v1/auth/sessions', { cookie: cookie1 });
    expect(idleExpired.status).toBe(401);
    const remainingRows = await runInDurableObject(
      accountStub,
      (_inst, state) =>
        new DoSql(state.storage.sql).one<{ count: number }>('SELECT COUNT(*) AS count FROM sessions')
          ?.count ?? 0,
    );
    expect(remainingRows).toBe(0);
  });

  // ---------------------------------------------------------------- 5. Exponential Backoff Lockout

  it('escalates login lockout windows exponentially (60s -> 5m -> 15m -> 60m) and resets on valid login', async () => {
    await seedOwner();
    const attackerIp = '203.0.113.77';
    const accountStub = env.ACCOUNT.get(env.ACCOUNT.idFromName('owner'));

    const failLogin = () =>
      api('/api/v1/auth/login', {
        method: 'POST',
        headers: { 'cf-connecting-ip': attackerIp },
        body: { email: TEST_EMAIL, secret: 'wrong-passphrase-value' },
      });

    const parseRetrySeconds = async (res: Response): Promise<number> => {
      const body = await readJson<{ error: { code: string; message: string } }>(res);
      expect(body.error.code).toBe('rate_limited');
      const match = body.error.message.match(/(\d+)\s+seconds/);
      expect(match).toBeTruthy();
      return Number(match![1]);
    };

    const expireLockInSql = async () => {
      const past = new Date(Date.now() - 5_000).toISOString();
      await runInDurableObject(accountStub, (_inst, state) => {
        new DoSql(state.storage.sql).exec(
          'UPDATE rate_limits SET locked_until = ? WHERE key = ?',
          past,
          `login:${attackerIp}`,
        );
      });
    };

    // 8 failures trigger Tier 1 lockout (60s)
    for (let i = 0; i < 8; i += 1) {
      expect((await failLogin()).status).toBe(401);
    }
    const lock1 = await failLogin();
    expect(lock1.status).toBe(429);
    const retry1 = await parseRetrySeconds(lock1);
    expect(retry1).toBeGreaterThan(30);
    expect(retry1).toBeLessThanOrEqual(60);

    // Expire lock -> 1 more failure escalates to Tier 2 (300s / 5m)
    await expireLockInSql();
    expect((await failLogin()).status).toBe(401);
    const lock2 = await failLogin();
    expect(lock2.status).toBe(429);
    const retry2 = await parseRetrySeconds(lock2);
    expect(retry2).toBeGreaterThan(240);
    expect(retry2).toBeLessThanOrEqual(300);

    // Expire lock -> 1 more failure escalates to Tier 3 (900s / 15m)
    await expireLockInSql();
    expect((await failLogin()).status).toBe(401);
    const lock3 = await failLogin();
    expect(lock3.status).toBe(429);
    const retry3 = await parseRetrySeconds(lock3);
    expect(retry3).toBeGreaterThan(840);
    expect(retry3).toBeLessThanOrEqual(900);

    // Expire lock -> 1 more failure escalates to Tier 4 (3600s / 60m cap)
    await expireLockInSql();
    expect((await failLogin()).status).toBe(401);
    const lock4 = await failLogin();
    expect(lock4.status).toBe(429);
    const retry4 = await parseRetrySeconds(lock4);
    expect(retry4).toBeGreaterThan(3540);
    expect(retry4).toBeLessThanOrEqual(3600);

    // Expire lock -> valid login resets lockout strikes completely
    await expireLockInSql();
    const okLogin = await api('/api/v1/auth/login', {
      method: 'POST',
      headers: { 'cf-connecting-ip': attackerIp },
      body: { email: TEST_EMAIL, secret: TEST_SECRET },
    });
    expect(okLogin.status).toBe(200);

    // Subsequent single failure does NOT lock immediately (back to full threshold)
    expect((await failLogin()).status).toBe(401);
    expect((await failLogin()).status).toBe(401);
  });

  // ---------------------------------------------------------------- 6. Single-Use jti Replay Protection

  it('rejects replayed ownerAuthProof jti even when external GATEWAY_KEK stateless HMAC mode is active', async () => {
    const prodExternalEnv: Env = {
      ...env,
      ENVIRONMENT: 'production',
      GATEWAY_KEK: KEK_V2_NEW,
    };

    const gwStub = env.GATEWAY.get(env.GATEWAY.idFromName('owner'));
    await runInDurableObject(gwStub, async (_inst, state) => {
      const sql = new DoSql(state.storage.sql);
      const approvals = new ApprovalService(sql, prodExternalEnv, state.storage);

      const passkeyId = crypto.randomUUID();
      const seedPasskey = () => {
        sql.exec(
          `INSERT INTO webauthn_credentials (
            id, credential_id, label, public_key_spki, algorithm, transports_json, sign_count, created_at
          ) VALUES (?, ?, 'Replay Test Passkey', 'AAAA', 'ES256', '["internal"]', 0, ?)`,
          passkeyId,
          `cred-${passkeyId}`,
          new Date().toISOString(),
        );
      };
      seedPasskey();

      const proof = await signPasskeyDeleteProof(prodExternalEnv, passkeyId);
      expect(proof).toBeTruthy();
      expect(proof!.jti.length).toBeGreaterThanOrEqual(16);

      // First consumption succeeds (200)
      const firstRes = await approvals.deleteWebAuthnCredential(passkeyId, {
        ownerAuthProof: proof,
      });
      expect(firstRes.status).toBe(200);
      const consumedRows = sql.one<{ count: number }>(
        'SELECT COUNT(*) AS count FROM consumed_auth_proofs',
      )?.count;
      expect(consumedRows).toBe(1);

      // Re-seed target passkey with same id and replay exact same proof within TTL -> 403 invalid_auth_proof!
      seedPasskey();
      const replayRes = await approvals.deleteWebAuthnCredential(passkeyId, {
        ownerAuthProof: proof,
      });
      expect(replayRes.status).toBe(403);
      expect((await readJson<{ error: { code: string } }>(replayRes)).error.code).toBe(
        'invalid_auth_proof',
      );
    });
  });

  // ---------------------------------------------------------------- 7. Security Posture & Hardened Headers

  it('serves hardened HSTS preload + isolation headers and live SecurityPostureDTO without leaking secrets', async () => {
    const { cookie } = await seedOwner({ vault: true });

    const postureRes = await api('/api/v1/security/posture', { cookie });
    expect(postureRes.status).toBe(200);
    expect(postureRes.headers.get('strict-transport-security')).toBe(
      'max-age=63072000; includeSubDomains; preload',
    );
    expect(postureRes.headers.get('x-permitted-cross-domain-policies')).toBe('none');
    expect(postureRes.headers.get('origin-agent-cluster')).toBe('?1');
    expect(postureRes.headers.get('cache-control')).toContain('no-store');

    const postureText = await postureRes.text();
    expect(postureText).not.toContain(TEST_SECRET);
    const posture = JSON.parse(postureText) as SecurityPostureDTO;
    expect(posture.tls.https).toBe(true);
    expect(posture.crypto.symmetricCipher).toBe('AES-256-GCM');
    expect(posture.crypto.kekVersion).toBe('v2-hkdf-sha512');
    expect(posture.crypto.vapidEncrypted).toBe(true);
    expect(posture.crypto.vaultKdf).toBe('PBKDF2-SHA256');
    expect(posture.crypto.pqKemAlgorithm).toBe('ECDH-P384+ML-KEM-1024');
    expect(posture.crypto.pqSigAlgorithm).toBe('ECDSA-P384+ML-DSA-87');
    expect(posture.auth.hostCookiePrefix).toBe(true);
    expect(posture.auth.idleTimeoutSeconds).toBe(SESSION_IDLE_TTL_SECONDS);
    expect(posture.auth.activeSessions).toBe(1);
    expect(posture.auth.backoffLockoutEnabled).toBe(true);
    expect(posture.auth.singleUseProofEnabled).toBe(true);
    expect(posture.audit.hashAlgorithm).toBe('SHA-512');
    expect(posture.audit.hybridSigningReady).toBe(true);
    expect(posture.audit.signatureKeyId).toMatch(/^cnsa2sig_/);
    expect(posture.audit.accountChainedEntries).toBeGreaterThanOrEqual(2);
    expect(posture.checks.length).toBeGreaterThanOrEqual(7);

    // Simulated production TLSv1.3 + external dual-key KEK rotation posture via app.fetch
    const app = createApp();
    const prodEnv: Env = {
      ...env,
      ENVIRONMENT: 'production',
      GATEWAY_KEK: KEK_V2_NEW,
      GATEWAY_KEK_PREVIOUS: KEK_V1_OLD,
    };
    const req = new Request(`${TEST_ORIGIN}/api/v1/security/posture`, {
      headers: { cookie, origin: TEST_ORIGIN },
    });
    Object.defineProperty(req, 'cf', {
      value: { tlsVersion: 'TLSv1.3', tlsCipher: 'AEAD-AES256-GCM-SHA384' },
    });
    const prodRes = await app.fetch(req, prodEnv);
    expect(prodRes.status).toBe(200);
    const prodText = await prodRes.text();
    expect(prodText).not.toContain(KEK_V2_NEW);
    expect(prodText).not.toContain(KEK_V1_OLD);
    const prodPosture = JSON.parse(prodText) as SecurityPostureDTO;
    expect(prodPosture.tls).toEqual({
      protocol: 'TLSv1.3',
      cipher: 'AEAD-AES256-GCM-SHA384',
      pqEdgeSupported: true,
      https: true,
    });
    expect(prodPosture.crypto.kekMode).toBe('external');
    expect(prodPosture.crypto.kekRotationReady).toBe(true);
  });

  // ---------------------------------------------------------------- 8. Concurrent Vault Cold-Start & Audit Chain Serialization

  it('prevents empty snapshots during concurrent cold-start vault reads and serializes concurrent audit chain appends', async () => {
    const { cookie } = await seedOwner();
    const identity = await createIdentity(cookie, 'https://cold-start-race.example');

    // Seed a legacy item in IdentityDO before VaultDO has settled legacy migration
    const kdf = createVaultKdf(100_000);
    const key = await deriveVaultKey('cold-start-race-master-passphrase', kdf);
    const legacyId = crypto.randomUUID();
    const plain: VaultItemPlaintext = {
      label: 'Race Safe Item',
      username: 'user@example.com',
      password: 'RaceSafe!Password1',
      url: 'https://cold-start-race.example',
    };
    const blob = await encryptVaultItem(key, plain, vaultItemAad(identity.id, legacyId));
    const identityStub = env.IDENTITY.get(env.IDENTITY.idFromName(identity.id));
    expect(
      (
        await identityStub.fetch('https://do/vault', {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ id: legacyId, kind: 'password', blob }),
        })
      ).status,
    ).toBe(201);

    // Fire concurrent cold-start GET /vault and GET /vault/delta simultaneously
    const [listResA, listResB, deltaRes] = await Promise.all([
      api('/api/v1/vault', { cookie }),
      api('/api/v1/vault', { cookie }),
      api('/api/v1/vault/delta?since=0', { cookie }),
    ]);
    expect(listResA.status).toBe(200);
    expect(listResB.status).toBe(200);
    expect(deltaRes.status).toBe(200);

    const listA = await readJson<{ items: Array<{ id: string }> }>(listResA);
    const listB = await readJson<{ items: Array<{ id: string }> }>(listResB);
    const delta = await readJson<VaultSyncDeltaDTO>(deltaRes);
    expect(listA.items.map((i) => i.id)).toEqual([legacyId]);
    expect(listB.items.map((i) => i.id)).toEqual([legacyId]);
    expect(delta.items.map((i) => i.id)).toEqual([legacyId]);

    // Fire 5 concurrent identity creations -> every audit_log row must have contiguous seq & valid SHA-512 chain
    const concurrentCreates = await Promise.all(
      [1, 2, 3, 4, 5].map((n) =>
        api('/api/v1/identities', {
          method: 'POST',
          cookie,
          body: { origin: `https://concurrent-${n}.example` },
        }),
      ),
    );
    for (const res of concurrentCreates) {
      expect(res.status).toBe(201);
    }

    const verify = await readJson<AuditVerificationDTO>(
      await api('/api/v1/audit/verify', { cookie }),
    );
    expect(verify.verified).toBe(true);
    expect(verify.accountLedger.ok).toBe(true);
    expect(verify.accountLedger.headSeq).toBe(verify.accountLedger.chainedEntries);
    expect(verify.accountLedger.chainedEntries).toBeGreaterThanOrEqual(8);
  });

  it('caps server-side PBKDF2-SHA256 at 100,000 iterations for Cloudflare Workers WebCrypto compatibility', async () => {
    expect(OWNER_PBKDF2_ITERATIONS).toBe(100_000);
    expect(MAX_OWNER_PBKDF2_ITERATIONS).toBe(100_000);

    const hash = await hashPassword('BankGradePassphrase!2026');
    expect(hash.startsWith('pbkdf2-sha256$100000$')).toBe(true);
    expect(await verifyPassword('BankGradePassphrase!2026', hash)).toBe(true);
    expect(await verifyPassword('WrongPassphrase!2026', hash)).toBe(false);

    // Iteration counts above Cloudflare Workers WebCrypto cap (100,000) fail closed instead of throwing NotSupportedError
    const unsupportedHash = hash.replace('pbkdf2-sha256$100000$', 'pbkdf2-sha256$310000$');
    expect(await verifyPassword('BankGradePassphrase!2026', unsupportedHash)).toBe(false);
  });
});
