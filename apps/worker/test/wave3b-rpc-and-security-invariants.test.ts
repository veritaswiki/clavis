import { runInDurableObject } from 'cloudflare:test';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import {
  bytesToBase64,
  bytesToBase64Url,
  randomBytes,
  timingSafeEqual,
  timingSafeEqualAsync,
  timingSafeEqualBytes,
  utf8,
  type IdentityDTO,
  type MailSummaryDTO,
  type OtpForwardingSettingsDTO,
  type PageDTO,
  type ServiceCredentialDTO,
} from '@clavis/shared';
import { SecretBox } from '../src/durable/gateway/secret-box';
import type { InboundMailRecord } from '../src/email/types';
import { getAccountStub, getGatewayStub, getIdentityStub, getVaultStub } from '../src/lib/account';
import { doRpcJson } from '../src/lib/do';
import { DoSql } from '../src/lib/do-sql';
import { WRAPPED_V2_PREFIX } from '../src/lib/kek-wrap';
import { deleteR2KeysBatch } from '../src/lib/mail-ops';
import { hashPassword, verifyPassword } from '../src/lib/owner-auth';
import {
  signPasskeyDeleteProofWithSecret,
  verifyPasskeyDeleteProofWithSecret,
} from '../src/lib/owner-auth-proof';
import {
  resolveGatewayKekPreviousSecret,
  resolveGatewayKekSecret,
} from '../src/lib/secret-env';
import { api, createIdentity, env, readJson, resetState, seedOwner } from './helpers';

function makeInboundMail(
  identityId: string,
  alias: string,
  overrides: Partial<InboundMailRecord> = {},
): InboundMailRecord {
  return {
    id: crypto.randomUUID(),
    identityId,
    messageIdHash: `hash-${crypto.randomUUID()}`,
    rfcMessageId: `<${crypto.randomUUID()}@example.com>`,
    fromAddress: 'noreply@example.com',
    fromName: 'Example',
    replyTo: null,
    toAddress: alias,
    subject: 'Wave 3B mail',
    receivedAt: '2026-06-02T10:00:00.000Z',
    auth: {
      present: true,
      trusted: true,
      authservId: 'mx.cloudflare.net',
      spf: 'pass',
      spfDomain: 'example.com',
      dkim: 'pass',
      dkimDomain: 'example.com',
      dmarc: 'pass',
      dmarcDomain: 'example.com',
      untrustedHeaderCount: 0,
      raw: null,
    },
    trust: 'verified',
    senderAlignment: 'aligned',
    otpCode: null,
    otpConfidence: null,
    links: [],
    attachments: [],
    r2Key: `mail/${identityId}/${crypto.randomUUID()}.eml`,
    imagesKey: null,
    size: 256,
    snippet: 'Hello Wave 3B',
    hasHtml: false,
    textBody: 'Hello Wave 3B',
    ...overrides,
  };
}

describe('Wave 3B security invariants & DO RPC coverage', () => {
  beforeEach(async () => {
    await resetState();
  });

  describe('GATEWAY_KEK fail-closed boundary matrix', () => {
    it('fails closed on missing, whitespace, <32-char, and failing/empty Secrets Store bindings in production', async () => {
      // Missing / non-true ALLOW_MANAGED_KEK in production
      const gateway = getGatewayStub(env);
      await runInDurableObject(gateway, async (_instance, state) => {
        const sql = new DoSql(state.storage.sql);
        sql.exec(`CREATE TABLE IF NOT EXISTS gateway_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)`);

        for (const allowVal of [undefined, '', 'false', '1', 'yes']) {
          const box = new SecretBox(
            sql,
            { ...env, ENVIRONMENT: 'production', GATEWAY_KEK: undefined, ALLOW_MANAGED_KEK: allowVal },
            state.storage,
          );
          await expect(box.encryptSecret('c-1', 'openai', 'val-1')).rejects.toThrow(/GATEWAY_KEK/i);
        }

        // Invalid length (<32 chars) fails closed even if ALLOW_MANAGED_KEK=true
        for (const badKek of ['a', 'x'.repeat(31), `  ${'k'.repeat(31)}  `]) {
          await expect(
            resolveGatewayKekSecret({ ENVIRONMENT: 'production', GATEWAY_KEK: badKek }),
          ).rejects.toThrow(/at least 32 characters/i);

          const box = new SecretBox(
            sql,
            { ...env, ENVIRONMENT: 'production', GATEWAY_KEK: badKek, ALLOW_MANAGED_KEK: 'true' },
            state.storage,
          );
          await expect(box.encryptSecret('c-short', 'openai', 'val-2')).rejects.toThrow(
            /at least 32 characters/i,
          );
        }

        // Secrets Store binding: empty, whitespace, <32, or throwing -> fail closed
        for (const badBinding of [
          { get: async () => '' },
          { get: async () => '   ' },
          { get: async () => 's'.repeat(31) },
          {
            get: async () => {
              throw new Error('secrets store unavailable');
            },
          },
        ]) {
          await expect(
            resolveGatewayKekSecret({ ENVIRONMENT: 'production', GATEWAY_KEK: badBinding }),
          ).rejects.toThrow();
        }

        // GATEWAY_KEK_PREVIOUS enforces the same fail-closed validation
        await expect(
          resolveGatewayKekPreviousSecret({
            ENVIRONMENT: 'production',
            GATEWAY_KEK_PREVIOUS: 'p'.repeat(31),
          }),
        ).rejects.toThrow(/at least 32 characters/i);
        await expect(
          resolveGatewayKekPreviousSecret({
            ENVIRONMENT: 'production',
            GATEWAY_KEK_PREVIOUS: { get: async () => '  ' },
          }),
        ).rejects.toThrow(/empty value/i);

        // Exact 32-char boundary succeeds with wrapped:v2: and writes zero managed wrap key
        const exact32 = 'k'.repeat(32);
        const okRes = await resolveGatewayKekSecret({
          ENVIRONMENT: 'production',
          GATEWAY_KEK: exact32,
        });
        expect(okRes).toEqual({ configured: exact32, hasExternal: true, isNonProd: false });

        const okBox = new SecretBox(
          sql,
          { ...env, ENVIRONMENT: 'production', GATEWAY_KEK: exact32, ALLOW_MANAGED_KEK: undefined },
          state.storage,
        );
        const enc = await okBox.encryptSecret('c-32', 'openai', 'secret-32');
        expect(sql.getMeta('gateway_meta', 'gateway_kek_v1')?.startsWith(WRAPPED_V2_PREFIX)).toBe(true);
        expect(sql.getMeta('gateway_meta', 'gateway_wrap_key_v1') ?? null).toBeNull();
        const decrypted = await okBox.decryptSecret({
          id: 'c-32',
          service: 'openai',
          secret_ciphertext: enc.ciphertext,
          secret_iv: enc.iv,
        } as unknown as Parameters<SecretBox['decryptSecret']>[0]);
        expect(decrypted).toBe('secret-32');
      });
    });
  });

  describe('Constant-time comparison boundaries (workerd crypto.subtle.timingSafeEqual)', () => {
    it('rejects mismatched lengths, prefix/suffix collisions, null-byte padding, and single-bit flips', async () => {
      expect(typeof (crypto.subtle as { timingSafeEqual?: unknown }).timingSafeEqual).toBe('function');

      const unequalStringPairs: Array<[string, string]> = [
        ['', 'a'],
        ['a', ''],
        ['secret', 'secret!'],
        ['ecret', 'secret'],
        ['abc', 'abc\0'],
        ['a'.repeat(32), 'a'.repeat(33)],
        ['clavis-密钥', 'clavis-密钥!'],
        ['0123456789abcdef', '1123456789abcdef'],
        ['0123456789abcdef', '0123456799abcdef'],
        ['0123456789abcdef', '0123456789abcdee'],
      ];

      for (const [a, b] of unequalStringPairs) {
        expect(timingSafeEqual(a, b)).toBe(false);
        expect(timingSafeEqualBytes(utf8(a), utf8(b))).toBe(false);
        await expect(timingSafeEqualAsync(a, b)).resolves.toBe(false);
        await expect(timingSafeEqualAsync(utf8(a), utf8(b))).resolves.toBe(false);
      }

      // Exact matches across empty, ASCII, UTF-8, large buffer, and offset subarray view
      const large = 'z'.repeat(4096);
      const padded = new Uint8Array([0xff, 0x01, 0x02, 0x03, 0xee]);
      const slice = padded.subarray(1, 4);
      expect(timingSafeEqual('', '')).toBe(true);
      expect(timingSafeEqual(large, large)).toBe(true);
      expect(timingSafeEqualBytes(slice, new Uint8Array([0x01, 0x02, 0x03]))).toBe(true);
      await expect(timingSafeEqualAsync('', '')).resolves.toBe(true);
      await expect(timingSafeEqualAsync(large, large)).resolves.toBe(true);
      await expect(timingSafeEqualAsync(slice, new Uint8Array([0x01, 0x02, 0x03]))).resolves.toBe(true);
      await expect(timingSafeEqualAsync('clavis-密钥', utf8('clavis-密钥'))).resolves.toBe(true);

      // Single-bit flip at first, middle, and last byte of a 32-byte digest
      const base = new Uint8Array(32).fill(0x5a);
      for (const idx of [0, 15, 31]) {
        const flipped = new Uint8Array(base);
        flipped[idx] ^= 0x01;
        expect(timingSafeEqualBytes(base, flipped)).toBe(false);
        await expect(timingSafeEqualAsync(base, flipped)).resolves.toBe(false);
      }
    });
  });

  describe('R2 >1000 key batch delete boundary matrix', () => {
    it('enforces <=1000 chunking with exact key order preservation across 0/1/999/1000/1001/2000/2501 keys', async () => {
      const cases: Array<{ count: number; expectedChunks: number[] }> = [
        { count: 0, expectedChunks: [] },
        { count: 1, expectedChunks: [1] },
        { count: 999, expectedChunks: [999] },
        { count: 1000, expectedChunks: [1000] },
        { count: 1001, expectedChunks: [1000, 1] },
        { count: 2000, expectedChunks: [1000, 1000] },
        { count: 2501, expectedChunks: [1000, 1000, 501] },
      ];

      for (const tc of cases) {
        const observedChunks: string[][] = [];
        const deleteMock = vi.fn(async (keys: string | string[]) => {
          const arr = Array.isArray(keys) ? keys : [keys];
          expect(arr.length).toBeLessThanOrEqual(1000);
          observedChunks.push([...arr]);
        });
        const bucket = { delete: deleteMock } as unknown as R2Bucket;
        const inputKeys = Array.from({ length: tc.count }, (_, i) => `mail/id-batch/${i}.eml`);

        const deleted = await deleteR2KeysBatch(bucket, inputKeys);
        expect(deleted).toBe(tc.count);
        expect(observedChunks.map((c) => c.length)).toEqual(tc.expectedChunks);
        expect(observedChunks.flat()).toEqual(inputKeys);
      }
    });
  });

  describe('Wave 3B newly migrated DO RPC semantic parity & fail-closed boundaries', () => {
    it('AccountDO: listIdentitiesRpc, recordVaultCountRpc, getOtpForwardingRpc, consumeRealtimeTicketRpc, and idempotency RPCs', async () => {
      const { cookie } = await seedOwner({ domain: 'example.com' });
      const account = getAccountStub(env);

      // listIdentitiesRpc parity (empty & populated)
      expect(await account.listIdentitiesRpc()).toEqual([]);
      const id1 = await createIdentity(cookie, 'https://alpha.example', 'Alpha');
      const id2 = await createIdentity(cookie, 'https://beta.example', 'Beta');
      const listRpc = await account.listIdentitiesRpc();
      const listFetch = await readJson<IdentityDTO[]>(await account.fetch('https://do/identities'));
      expect(listRpc).toEqual(listFetch);
      expect(listRpc.map((i) => i.id).sort()).toEqual([id1.id, id2.id].sort());

      // recordVaultCountRpc fail-closed & clamping parity
      expect(await account.recordVaultCountRpc('', 3)).toEqual({ ok: false });
      expect(await account.recordVaultCountRpc(null as unknown as string, 3)).toEqual({ ok: false });
      expect(await account.recordVaultCountRpc(id1.id, 4)).toEqual({ ok: true });
      expect((await account.getIdentityRpc(id1.id))?.vaultItemCount).toBe(4);
      expect(await account.recordVaultCountRpc(id1.id, -5)).toEqual({ ok: true });
      expect((await account.getIdentityRpc(id1.id))?.vaultItemCount).toBe(0);

      // getOtpForwardingRpc parity before & after update
      const fwdBeforeRpc = await account.getOtpForwardingRpc();
      const fwdBeforeFetch = await readJson<OtpForwardingSettingsDTO>(
        await account.fetch('https://do/settings/otp-forwarding'),
      );
      expect(fwdBeforeRpc).toEqual(fwdBeforeFetch);
      expect(fwdBeforeRpc).toEqual({ enabled: false, destination: null });

      const putFwd = await account.fetch('https://do/settings/otp-forwarding', {
        method: 'PUT',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ enabled: true, destination: 'alerts@example.com' }),
      });
      expect(putFwd.status).toBe(200);
      expect(await account.getOtpForwardingRpc()).toEqual({
        enabled: true,
        destination: 'alerts@example.com',
      });

      // consumeRealtimeTicketRpc fail-closed + single-use replay rejection
      expect(await account.consumeRealtimeTicketRpc('')).toEqual({ ok: false });
      expect(await account.consumeRealtimeTicketRpc('t'.repeat(257))).toEqual({ ok: false });
      expect(await account.consumeRealtimeTicketRpc(null as unknown as string)).toEqual({ ok: false });
      expect(await account.consumeRealtimeTicketRpc('nonexistent-ticket')).toEqual({ ok: false });

      const ticketRes = await account.fetch('https://do/realtime/ticket', { method: 'POST' });
      expect(ticketRes.status).toBe(200);
      const { ticket } = await readJson<{ ticket: string }>(ticketRes);
      expect(await account.consumeRealtimeTicketRpc(ticket)).toEqual({ ok: true });
      // Replay rejected via both RPC and fetch()
      expect(await account.consumeRealtimeTicketRpc(ticket)).toEqual({ ok: false });
      const replayFetch = await account.fetch('https://do/realtime/consume', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ ticket }),
      });
      expect(replayFetch.status).toBe(401);

      // Idempotency RPCs: fail-closed + full lifecycle + fetch() parity
      expect(await account.beginIdempotencyRpc({ key: '', fingerprint: 'fp' })).toEqual({
        ok: false,
        error: 'key and fingerprint are required',
      });
      expect(await account.completeIdempotencyRpc({ key: '', fingerprint: 'fp' })).toEqual({
        ok: false,
      });
      expect(await account.abortIdempotencyRpc('')).toEqual({ ok: false });

      const key = 'POST:/api/v1/identities:idem-rpc-1';
      expect(await account.beginIdempotencyRpc({ key, fingerprint: 'fp-1' })).toEqual({
        ok: true,
        state: 'acquired',
      });
      expect(await account.beginIdempotencyRpc({ key, fingerprint: 'fp-1' })).toEqual({
        ok: true,
        state: 'in_flight',
      });
      expect(await account.abortIdempotencyRpc(key)).toEqual({ ok: true });
      expect(await account.beginIdempotencyRpc({ key, fingerprint: 'fp-1' })).toEqual({
        ok: true,
        state: 'acquired',
      });
      expect(
        await account.completeIdempotencyRpc({
          key,
          fingerprint: 'fp-1',
          responseStatus: 201,
          responseBody: '{"id":"ok"}',
          responseContentType: 'application/json',
        }),
      ).toEqual({ ok: true });

      const replayRpc = await account.beginIdempotencyRpc({ key, fingerprint: 'fp-1' });
      const replayFetchIdem = await readJson<Record<string, unknown>>(
        await account.fetch('https://do/idempotency/begin', {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ key, fingerprint: 'fp-1' }),
        }),
      );
      expect(replayRpc).toEqual({ ok: true, ...replayFetchIdem });
      expect(replayRpc.state).toBe('replay');
      expect(await account.beginIdempotencyRpc({ key, fingerprint: 'fp-different' })).toEqual({
        ok: true,
        state: 'fingerprint_mismatch',
      });
    });

    it('GatewayDO: listCredentialsRpc and ownerUnwrapRpc match fetch() and fail closed', async () => {
      const { cookie } = await seedOwner();
      const gateway = getGatewayStub(env);

      // Missing credential fail-closed parity
      expect(await gateway.ownerUnwrapRpc({ credentialId: '' })).toEqual({
        authorized: false,
        status: 404,
        code: 'credential_not_found',
        error: 'Service credential not found',
      });
      expect(
        (
          await gateway.fetch('https://do/owner-unwrap', {
            method: 'POST',
            headers: { 'content-type': 'application/json' },
            body: JSON.stringify({ credentialId: 'missing-id' }),
          })
        ).status,
      ).toBe(404);

      const credRes = await api('/api/v1/gateway/credentials', {
        method: 'POST',
        cookie,
        body: {
          service: 'Resend',
          groupName: 'mail',
          label: 'Resend RPC',
          ownerMode: 'shared',
          allowedDomains: ['api.resend.com'],
          allowedMethods: ['POST', 'GET'],
          authInjection: { mode: 'bearer', envVarName: 'RESEND_API_KEY' },
          probeUrl: 'https://api.resend.com/domains',
          secretValue: 'wave3b-resend-test-secret-0123456789',
        },
      });
      expect(credRes.status).toBe(201);
      const cred = await readJson<ServiceCredentialDTO>(credRes);

      // listCredentialsRpc parity
      const listRpc = await gateway.listCredentialsRpc();
      const listFetch = await readJson<{ items: ServiceCredentialDTO[] }>(
        await gateway.fetch('https://do/credentials'),
      );
      expect(listRpc).toEqual(listFetch);
      expect(listRpc.items.map((c) => c.id)).toEqual([cred.id]);

      // ownerUnwrapRpc refuses off-whitelist/SSRF target URL
      const ssrfRpc = await gateway.ownerUnwrapRpc({
        credentialId: cred.id,
        toolName: 'credential.probe',
        url: 'http://169.254.169.254/latest/meta-data',
        allowLocalhostHttp: false,
      });
      expect(ssrfRpc.authorized).toBe(false);
      expect(ssrfRpc.status).toBe(403);
      expect(ssrfRpc.auditId).toBeTruthy();

      // ownerUnwrapRpc valid unwrap matches POST /owner-unwrap
      const okRpc = await gateway.ownerUnwrapRpc({
        credentialId: cred.id,
        toolName: 'credential.probe',
        httpMethod: 'GET',
        url: 'https://api.resend.com/domains',
        allowLocalhostHttp: false,
      });
      const okFetch = await readJson<typeof okRpc>(
        await gateway.fetch('https://do/owner-unwrap', {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({
            credentialId: cred.id,
            toolName: 'credential.probe',
            httpMethod: 'GET',
            url: 'https://api.resend.com/domains',
            allowLocalhostHttp: false,
          }),
        }),
      );
      expect(okRpc.authorized).toBe(true);
      expect(okRpc.secretValue).toBe('wave3b-resend-test-secret-0123456789');
      expect(okRpc.secretValue).toBe(okFetch.secretValue);
      expect(okRpc.targetHost).toBe('api.resend.com');
      expect(okRpc.targetHost).toBe(okFetch.targetHost);
    });

    it('IdentityDO: listMailRpc and markReadRpc match fetch() across pagination, views, and fail-closed bounds', async () => {
      const { cookie } = await seedOwner({ domain: 'example.com' });
      const created = await createIdentity(cookie, 'https://example.com', 'Example');
      const stub = getIdentityStub(env, created.id);

      // markReadRpc fail-closed on blank/unknown
      expect(await stub.markReadRpc('')).toEqual({
        ok: false,
        status: 400,
        code: 'invalid_request',
        error: 'Message id is required',
      });
      expect(await stub.markReadRpc(crypto.randomUUID())).toEqual({
        ok: false,
        status: 404,
        code: 'mail_not_found',
        error: 'Message not found',
      });

      const m1 = makeInboundMail(created.id, created.alias, {
        subject: 'Msg 1',
        receivedAt: '2026-06-02T10:00:00.000Z',
      });
      const m2 = makeInboundMail(created.id, created.alias, {
        subject: 'Msg 2',
        receivedAt: '2026-06-02T11:00:00.000Z',
      });
      const m3 = makeInboundMail(created.id, created.alias, {
        subject: 'Msg 3',
        receivedAt: '2026-06-02T12:00:00.000Z',
      });
      expect((await stub.insertMailRpc(m1)).ok).toBe(true);
      expect((await stub.insertMailRpc(m2)).ok).toBe(true);
      expect((await stub.insertMailRpc(m3)).ok).toBe(true);

      // listMailRpc cursor pagination + malformed cursor tolerance + fetch() parity
      const page1Rpc = await stub.listMailRpc({ limit: 2, view: 'inbox' });
      const page1Fetch = await readJson<PageDTO<MailSummaryDTO>>(
        await stub.fetch('https://do/mail?limit=2&view=inbox'),
      );
      expect(page1Rpc).toEqual(page1Fetch);
      expect(page1Rpc.items.map((m) => m.id)).toEqual([m3.id, m2.id]);
      expect(page1Rpc.nextCursor).toBeTruthy();

      const page2Rpc = await stub.listMailRpc({
        limit: 2,
        cursor: page1Rpc.nextCursor,
        view: 'inbox',
      });
      expect(page2Rpc.items.map((m) => m.id)).toEqual([m1.id]);
      expect(page2Rpc.nextCursor).toBeNull();

      // Malformed cursor gracefully falls back to first page without throwing
      const badCursorPage = await stub.listMailRpc({ limit: 2, cursor: '!!!not-base64!!!' });
      expect(badCursorPage.items.map((m) => m.id)).toEqual([m3.id, m2.id]);

      // markReadRpc idempotent parity with POST /mail/:id/read
      const readRpc = await stub.markReadRpc(m3.id);
      expect(readRpc.ok).toBe(true);
      expect(readRpc.message?.readAt).toBeTruthy();
      const readFetch = await readJson<MailSummaryDTO>(
        await stub.fetch(`https://do/mail/${encodeURIComponent(m3.id)}/read`, { method: 'POST' }),
      );
      expect(readRpc.message).toEqual(readFetch);
    });
  });

  describe('Timing-safe Web Crypto auth & secret-verification regressions', () => {
    it('verifyPassword and verifyPasskeyDeleteProofWithSecret accept valid inputs and reject empty, wrong-length, or tampered values', async () => {
      const secret = `owner-pass-${crypto.randomUUID()}`;
      const stored = await hashPassword(secret);
      await expect(verifyPassword(secret, stored)).resolves.toBe(true);
      await expect(verifyPassword('', stored)).resolves.toBe(false);
      await expect(verifyPassword(`${secret}-extra`, stored)).resolves.toBe(false);
      await expect(verifyPassword(secret.slice(0, -1), stored)).resolves.toBe(false);

      const storedParts = stored.split('$');
      const tamperedDigest = new Uint8Array(32).fill(0x42);
      const tamperedStored = `${storedParts[0]}$${storedParts[1]}$${storedParts[2]}$${bytesToBase64(tamperedDigest)}`;
      await expect(verifyPassword(secret, tamperedStored)).resolves.toBe(false);

      const proofSecret = `${crypto.randomUUID()}-${crypto.randomUUID()}`;
      const credentialId = `cred-${crypto.randomUUID()}`;
      const proof = await signPasskeyDeleteProofWithSecret(proofSecret, credentialId);
      await expect(verifyPasskeyDeleteProofWithSecret(proofSecret, credentialId, proof)).resolves.toBe(true);
      await expect(
        verifyPasskeyDeleteProofWithSecret(proofSecret, credentialId, { ...proof, sig: '' }),
      ).resolves.toBe(false);
      await expect(
        verifyPasskeyDeleteProofWithSecret(proofSecret, credentialId, { ...proof, sig: `${proof.sig}A` }),
      ).resolves.toBe(false);
      const flippedChar = proof.sig[0] === 'A' ? 'B' : 'A';
      await expect(
        verifyPasskeyDeleteProofWithSecret(proofSecret, credentialId, {
          ...proof,
          sig: `${flippedChar}${proof.sig.slice(1)}`,
        }),
      ).resolves.toBe(false);
      await expect(
        verifyPasskeyDeleteProofWithSecret(`${proofSecret}-wrong`, credentialId, proof),
      ).resolves.toBe(false);
    });

    it('OIDC redeemOidcToken rejects wrong client_secret, wrong code_verifier, mismatched redirect_uri, and revokes access tokens on replay', async () => {
      await seedOwner();
      const account = getAccountStub(env);
      const redirectUri = 'https://rp.example/callback';
      const created = await doRpcJson<{ clientId: string; clientSecret: string | null }>(
        'account.createOidcClient',
        () =>
          account.createOidcClientRpc(
            JSON.stringify({
              name: 'Timing Safe OIDC Client',
              redirectUris: [redirectUri],
              confidential: true,
              allowedScopes: ['openid', 'email'],
            }),
          ),
      );
      expect(created.clientSecret).toBeTruthy();

      const codeVerifier = `pkce-${crypto.randomUUID()}-${crypto.randomUUID()}`;
      const challengeDigest = await crypto.subtle.digest('SHA-256', utf8(codeVerifier));
      const codeChallenge = bytesToBase64Url(new Uint8Array(challengeDigest));
      const approved = await doRpcJson<{ code: string; redirectUri: string; state: string | null }>(
        'account.approveOidcAuthorize',
        () =>
          account.approveOidcAuthorizeRpc(
            JSON.stringify({
              clientId: created.clientId,
              redirectUri,
              responseType: 'code',
              scope: 'openid email',
              codeChallenge,
              codeChallengeMethod: 'S256',
            }),
          ),
      );

      const wrongSecretRes = await api('/oauth/token', {
        method: 'POST',
        body: {
          grant_type: 'authorization_code',
          code: approved.code,
          redirect_uri: redirectUri,
          client_id: created.clientId,
          client_secret: `${created.clientSecret}-tampered`,
          code_verifier: codeVerifier,
        },
      });
      expect(wrongSecretRes.status).toBe(401);

      const wrongVerifierRes = await api('/oauth/token', {
        method: 'POST',
        body: {
          grant_type: 'authorization_code',
          code: approved.code,
          redirect_uri: redirectUri,
          client_id: created.clientId,
          client_secret: created.clientSecret,
          code_verifier: `wrong-${crypto.randomUUID()}-${crypto.randomUUID()}`,
        },
      });
      expect(wrongVerifierRes.status).toBe(400);

      const wrongRedirectRes = await api('/oauth/token', {
        method: 'POST',
        body: {
          grant_type: 'authorization_code',
          code: approved.code,
          redirect_uri: 'https://rp.example/other',
          client_id: created.clientId,
          client_secret: created.clientSecret,
          code_verifier: codeVerifier,
        },
      });
      expect(wrongRedirectRes.status).toBe(400);

      const okRes = await api('/oauth/token', {
        method: 'POST',
        body: {
          grant_type: 'authorization_code',
          code: approved.code,
          redirect_uri: redirectUri,
          client_id: created.clientId,
          client_secret: created.clientSecret,
          code_verifier: codeVerifier,
        },
      });
      expect(okRes.status).toBe(200);
      const tokenBody = await readJson<{ access_token: string; id_token: string }>(okRes);
      expect(tokenBody.access_token).toBeTruthy();

      const userInfoBefore = await api('/oauth/userinfo', {
        method: 'GET',
        bearer: tokenBody.access_token,
      });
      expect(userInfoBefore.status).toBe(200);

      const replayRes = await api('/oauth/token', {
        method: 'POST',
        body: {
          grant_type: 'authorization_code',
          code: approved.code,
          redirect_uri: redirectUri,
          client_id: created.clientId,
          client_secret: created.clientSecret,
          code_verifier: codeVerifier,
        },
      });
      expect(replayRes.status).toBe(400);

      const userInfoAfter = await api('/oauth/userinfo', {
        method: 'GET',
        bearer: tokenBody.access_token,
      });
      expect(userInfoAfter.status).toBe(401);
    });

    it('Bitwarden issueToken, verifyJwt, and rotateCredentials reject wrong hashes/tampered JWTs and succeed on valid credentials', async () => {
      const vault = getVaultStub(env);
      const makeCipherKey = () =>
        `2.${bytesToBase64(randomBytes(16))}|${bytesToBase64(randomBytes(32))}|${bytesToBase64(randomBytes(32))}`;
      const email = `bw-${crypto.randomUUID().slice(0, 8)}@example.com`;
      const hash1 = bytesToBase64(randomBytes(32));
      const hash2 = bytesToBase64(randomBytes(32));

      const configured = await vault.configureBitwardenRpc(
        JSON.stringify({
          email,
          masterPasswordHash: hash1,
          key: makeCipherKey(),
        }),
      );
      expect(configured.ok).toBe(true);

      const wrongPass = await vault.bwIssueTokenRpc(
        JSON.stringify({
          grantType: 'password',
          username: email,
          password: `${hash1}X`,
          ip: '198.51.100.11',
        }),
      );
      expect(wrongPass.status).toBe(400);

      const wrongEmail = await vault.bwIssueTokenRpc(
        JSON.stringify({
          grantType: 'password',
          username: 'other@example.com',
          password: hash1,
          ip: '198.51.100.12',
        }),
      );
      expect(wrongEmail.status).toBe(400);

      const issued = await vault.bwIssueTokenRpc(
        JSON.stringify({
          grantType: 'password',
          username: email,
          password: hash1,
          ip: '198.51.100.13',
        }),
      );
      expect(issued.status).toBe(200);
      const issuedBody = JSON.parse(issued.dataJson ?? '{}') as { access_token: string };
      expect(issuedBody.access_token).toBeTruthy();

      const verified = await vault.verifyTokenRpc(issuedBody.access_token);
      expect(verified.valid).toBe(true);

      const jwtParts = issuedBody.access_token.split('.');
      const flippedSigChar = jwtParts[2]![0] === 'A' ? 'B' : 'A';
      const tamperedJwt = `${jwtParts[0]}.${jwtParts[1]}.${flippedSigChar}${jwtParts[2]!.slice(1)}`;
      const truncatedJwt = `${jwtParts[0]}.${jwtParts[1]}.${jwtParts[2]!.slice(0, -2)}`;
      expect((await vault.verifyTokenRpc(tamperedJwt)).valid).toBe(false);
      expect((await vault.verifyTokenRpc(truncatedJwt)).valid).toBe(false);

      const badRotate = await vault.rotateBitwardenRpc(
        JSON.stringify({
          currentMasterPasswordHash: `${hash1}-bad`,
          newMasterPasswordHash: hash2,
          key: makeCipherKey(),
        }),
      );
      expect(badRotate.ok).toBe(false);
      expect(badRotate.status).toBe(401);

      const okRotate = await vault.rotateBitwardenRpc(
        JSON.stringify({
          currentMasterPasswordHash: hash1,
          newMasterPasswordHash: hash2,
          key: makeCipherKey(),
        }),
      );
      expect(okRotate.ok).toBe(true);

      expect((await vault.verifyTokenRpc(issuedBody.access_token)).valid).toBe(false);

      const oldHashLogin = await vault.bwIssueTokenRpc(
        JSON.stringify({
          grantType: 'password',
          username: email,
          password: hash1,
          ip: '198.51.100.14',
        }),
      );
      expect(oldHashLogin.status).toBe(400);

      const newHashLogin = await vault.bwIssueTokenRpc(
        JSON.stringify({
          grantType: 'password',
          username: email,
          password: hash2,
          ip: '198.51.100.15',
        }),
      );
      expect(newHashLogin.status).toBe(200);
      const newBody = JSON.parse(newHashLogin.dataJson ?? '{}') as { access_token: string };
      expect((await vault.verifyTokenRpc(newBody.access_token)).valid).toBe(true);
    });
  });
});
