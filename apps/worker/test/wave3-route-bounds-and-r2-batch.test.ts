import { Hono } from 'hono';
import { describe, expect, it, vi } from 'vitest';
import { z } from 'zod';
import { MAX_RAW_EMAIL_BYTES } from '@clavis/shared';
import type { AppEnv, Env } from '../src/env';
import {
  DOError,
  MAX_DO_TIMEOUT_MS,
  doRawFetch,
  doRpc,
  doRpcJson,
  doUpgrade,
  type AnyDurableObjectStub,
} from '../src/lib/do';
import { ApiError } from '../src/lib/http';
import {
  MAX_OAUTH_FORM_BYTES,
  parseJson,
  parseOAuthFormOrJson,
  parseOptionalJson,
  readBoundedRequestBytes,
} from '../src/lib/validate';
import { bitwardenApiRoutes } from '../src/routes/bitwarden-protocol';
import { gatewayDraftsSharesRoutes, publicShareRoutes } from '../src/routes/gateway-drafts-shares';
import mailRoutes from '../src/routes/mail';
import vaultRoutes from '../src/routes/vault';

function makeNamespace(stub: Record<string, unknown>) {
  return {
    idFromName: (name: string) => name as unknown as DurableObjectId,
    get: () => stub,
  };
}

function buildTestApp() {
  const app = new Hono<AppEnv>();
  app.route('/vault', vaultRoutes);
  app.route('/bw', bitwardenApiRoutes);
  app.route('/gateway', gatewayDraftsSharesRoutes);
  app.route('/shares', publicShareRoutes);
  app.route('/mail', mailRoutes);
  app.onError((error, c) => {
    if (error instanceof ApiError || error instanceof DOError) {
      return c.json({ error: { code: error.code, message: error.message } }, error.status as 400);
    }
    return c.json({ error: { code: 'internal_error', message: 'Unhandled error' } }, 500);
  });
  return app;
}

function makeStreamingRequest(
  url: string,
  chunkSize: number,
  chunkCount: number,
  headers: Record<string, string> = {},
): { request: Request; state: { pulled: number; cancelled: boolean } } {
  const state = { pulled: 0, cancelled: false };
  const stream = new ReadableStream<Uint8Array>({
    pull(controller) {
      if (state.pulled >= chunkCount) {
        controller.close();
        return;
      }
      state.pulled += 1;
      controller.enqueue(new Uint8Array(chunkSize).fill(65));
    },
    cancel() {
      state.cancelled = true;
    },
  });
  const request = new Request(url, {
    method: 'POST',
    headers,
    body: stream,
  });
  return { request, state };
}

describe('wave3 DO hygiene', () => {
  it('clamps non-positive, NaN, and oversized timeouts in doRpc, doRawFetch, and doUpgrade', async () => {
    const okStub: AnyDurableObjectStub = {
      fetch: async () => new Response('ok', { status: 200 }),
    };

    for (const timeoutMs of [0, -5, Number.NaN, Number.POSITIVE_INFINITY, MAX_DO_TIMEOUT_MS + 99_999]) {
      await expect(doRpc('test.clamp', async () => 'done', timeoutMs)).resolves.toBe('done');
      const fetchRes = await doRawFetch(okStub, '/ping', { timeoutMs });
      expect(fetchRes.status).toBe(200);
      const upgradeRes = await doUpgrade(okStub, '/ws', { upgrade: 'websocket' }, timeoutMs);
      expect(upgradeRes.status).toBe(200);
    }
  });

  it('enforces bounded timeout in doUpgrade and maps DeadlineExceededError to DOError 504 do_timeout', async () => {
    const slowStub: AnyDurableObjectStub = {
      fetch: () => new Promise<Response>(() => undefined),
    };

    await expect(
      doUpgrade(slowStub, '/ws', { upgrade: 'websocket' }, 15),
    ).rejects.toMatchObject({
      name: 'DOError',
      status: 504,
      code: 'do_timeout',
    });
  });

  it('maps malformed res.dataJson in doRpcJson to DOError 502 invalid_do_json', async () => {
    await expect(
      doRpcJson('test.badJson', async () => ({
        ok: true,
        status: 200,
        dataJson: '{broken-json',
      })),
    ).rejects.toMatchObject({
      name: 'DOError',
      status: 502,
      code: 'invalid_do_json',
    });
  });
});

describe('wave3 bounded request body parsing', () => {
  it('rejects oversized Content-Length and oversized streaming bodies while cancelling streams', async () => {
    const clState = { cancelled: false };
    const clStream = new ReadableStream<Uint8Array>({
      start(controller) {
        controller.enqueue(new Uint8Array(16).fill(66));
      },
      cancel() {
        clState.cancelled = true;
      },
    });
    const clReq = new Request('https://clavis.test/cl', {
      method: 'POST',
      headers: { 'content-length': '2048' },
      body: clStream,
    });
    const clResult = await readBoundedRequestBytes(clReq, 1024);
    expect(clResult.exceeded).toBe(true);
    expect(clResult.bytes.byteLength).toBe(0);
    expect(clState.cancelled).toBe(true);

    const { request: streamReq, state: streamState } = makeStreamingRequest(
      'https://clavis.test/stream',
      256,
      20,
    );
    const streamResult = await readBoundedRequestBytes(streamReq, 600);
    expect(streamResult.exceeded).toBe(true);
    expect(streamResult.bytes.byteLength).toBe(0);
    expect(streamState.cancelled).toBe(true);
    expect(streamState.pulled).toBeLessThan(20);
  });

  it('enforces payload_too_large in parseJson, parseOptionalJson, and parseOAuthFormOrJson', async () => {
    const schema = z.object({ value: z.string().optional() });
    const app = new Hono<AppEnv>();
    app.post('/json', async (c) => c.json(await parseJson(c, schema, { maxBytes: 32 })));
    app.post('/opt', async (c) => c.json(await parseOptionalJson(c, schema, { maxBytes: 32 })));
    app.post('/oauth', async (c) => c.json(await parseOAuthFormOrJson(c)));
    app.onError((error, c) => {
      if (error instanceof ApiError) {
        return c.json({ error: { code: error.code, message: error.message } }, error.status as 400);
      }
      return c.json({ error: { code: 'internal_error', message: 'error' } }, 500);
    });

    const bigJsonRes = await app.fetch(
      new Request('https://clavis.test/json', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ value: 'x'.repeat(100) }),
      }),
    );
    expect(bigJsonRes.status).toBe(413);
    expect((await bigJsonRes.json() as { error: { code: string } }).error.code).toBe('payload_too_large');

    const { request: bigOptReq, state: bigOptState } = makeStreamingRequest(
      'https://clavis.test/opt',
      32,
      10,
      { 'content-type': 'application/json' },
    );
    const bigOptRes = await app.fetch(bigOptReq);
    expect(bigOptRes.status).toBe(413);
    expect(bigOptState.cancelled).toBe(true);
    expect((await bigOptRes.json() as { error: { code: string } }).error.code).toBe('payload_too_large');

    const bigOAuthRes = await app.fetch(
      new Request('https://clavis.test/oauth', {
        method: 'POST',
        headers: { 'content-type': 'application/x-www-form-urlencoded' },
        body: `grant_type=${'a'.repeat(MAX_OAUTH_FORM_BYTES + 128)}`,
      }),
    );
    expect(bigOAuthRes.status).toBe(413);
    expect((await bigOAuthRes.json() as { error: { code: string } }).error.code).toBe('payload_too_large');
  });
});

describe('wave3 vault and bitwarden route bounds and R2 batch delete', () => {
  it('deletes multiple removedR2Keys via single batch bucket.delete(keys[]) in vault and bitwarden routes, and validates vault delta since', async () => {
    const app = buildTestApp();
    const itemId = crypto.randomUUID();
    const identityId = crypto.randomUUID();
    const sessionToken = `sess-${crypto.randomUUID()}`;
    const bwToken = `bw-${crypto.randomUUID()}`;
    const deleteCalls: unknown[] = [];

    const mockEnv = {
      ACCOUNT: makeNamespace({
        validateSessionRpc: async () => ({
          valid: true,
          scope: 'web',
          kind: 'session',
          tokenId: 'tok-1',
          label: null,
        }),
        getIdentityRpc: async () => ({
          id: identityId,
          alias: 'user@example.test',
        }),
        recordVaultCountRpc: async () => ({ ok: true }),
        recordAuditRpc: async () => ({ ok: true }),
      }),
      VAULT: makeNamespace({
        verifyTokenRpc: async () => ({
          valid: true,
          claims: { sstamp: 's1', exp: Math.floor(Date.now() / 1000) + 300 },
        }),
        getRevisionRpc: async () => ({ revision: 3, revisionDateMs: Date.now() }),
        deleteNativeItemRpc: async () => ({
          ok: true,
          status: 200,
          dataJson: JSON.stringify({
            ok: true,
            count: 0,
            revision: 4,
            bwSynced: false,
            removedR2Keys: ['k/a', 'k/b', 'k/c'],
          }),
        }),
        bwHardDeleteCipherRpc: async () => ({
          ok: true,
          status: 200,
          dataJson: JSON.stringify({
            ok: true,
            removedR2Keys: ['bw/1', 'bw/2'],
          }),
        }),
      }),
      REALTIME: makeNamespace({
        broadcastRpc: async () => ({ ok: true }),
      }),
      MAIL_BUCKET: {
        delete: vi.fn(async (keys: unknown) => {
          deleteCalls.push(keys);
        }),
      },
    } as unknown as Env;

    const vaultDelRes = await app.fetch(
      new Request(`https://clavis.test/vault/${itemId}?identityId=${identityId}`, {
        method: 'DELETE',
        headers: { authorization: `Bearer ${sessionToken}` },
      }),
      mockEnv,
    );
    expect(vaultDelRes.status).toBe(200);
    expect(deleteCalls).toEqual([['k/a', 'k/b', 'k/c']]);

    deleteCalls.length = 0;
    const bwDelRes = await app.fetch(
      new Request(`https://clavis.test/bw/ciphers/${itemId}`, {
        method: 'DELETE',
        headers: { authorization: `Bearer ${bwToken}` },
      }),
      mockEnv,
    );
    expect(bwDelRes.status).toBe(200);
    expect(deleteCalls).toEqual([['bw/1', 'bw/2']]);

    const badSinceRes = await app.fetch(
      new Request('https://clavis.test/vault/delta?since=abc', {
        headers: { authorization: `Bearer ${sessionToken}` },
      }),
      mockEnv,
    );
    expect(badSinceRes.status).toBe(400);
    expect((await badSinceRes.json() as { error: { code: string } }).error.code).toBe('invalid_since');
  });

  it('rejects oversized streaming/multipart attachments before buffering and validates attachment UUIDs', async () => {
    const app = buildTestApp();
    const cipherId = crypto.randomUUID();
    const bwToken = `bw-${crypto.randomUUID()}`;
    const putSpy = vi.fn(async () => undefined);

    const mockEnv = {
      VAULT: makeNamespace({
        verifyTokenRpc: async () => ({
          valid: true,
          claims: { sstamp: 's1', exp: Math.floor(Date.now() / 1000) + 300 },
        }),
      }),
      MAIL_BUCKET: {
        put: putSpy,
        get: vi.fn(async () => null),
        delete: vi.fn(async () => undefined),
      },
    } as unknown as Env;

    const { request: streamUploadReq, state: streamState } = makeStreamingRequest(
      `https://clavis.test/bw/ciphers/${cipherId}/attachment`,
      1024 * 1024,
      14,
      {
        authorization: `Bearer ${bwToken}`,
        'content-type': 'application/octet-stream',
        'x-clavis-filename': '2.abc|def',
      },
    );
    const streamRes = await app.fetch(streamUploadReq, mockEnv);
    expect(streamRes.status).toBe(400);
    expect(streamState.cancelled).toBe(true);
    expect(streamState.pulled).toBeLessThan(14);
    expect(putSpy).not.toHaveBeenCalled();
    expect((await streamRes.json() as { error: { code: string } }).error.code).toBe('invalid_attachment_size');

    const mpState = { cancelled: false };
    const mpStream = new ReadableStream<Uint8Array>({
      start(controller) {
        controller.enqueue(new Uint8Array(64).fill(67));
      },
      cancel() {
        mpState.cancelled = true;
      },
    });
    const mpRes = await app.fetch(
      new Request(`https://clavis.test/bw/ciphers/${cipherId}/attachment`, {
        method: 'POST',
        headers: {
          authorization: `Bearer ${bwToken}`,
          'content-type': 'multipart/form-data; boundary=----clavis-test',
          'content-length': String(10 * 1024 * 1024 + 512 * 1024),
        },
        body: mpStream,
      }),
      mockEnv,
    );
    expect(mpRes.status).toBe(400);
    expect(mpState.cancelled).toBe(true);
    expect((await mpRes.json() as { error: { code: string } }).error.code).toBe('invalid_attachment_size');

    const badGetCipherRes = await app.fetch(
      new Request(`https://clavis.test/bw/ciphers/not-a-uuid/attachment/${crypto.randomUUID()}`, {
        headers: { authorization: `Bearer ${bwToken}` },
      }),
      mockEnv,
    );
    expect(badGetCipherRes.status).toBe(400);
    expect((await badGetCipherRes.json() as { error: { code: string } }).error.code).toBe('invalid_cipher_id');

    const badGetAttRes = await app.fetch(
      new Request(`https://clavis.test/bw/ciphers/${cipherId}/attachment/not-a-uuid`, {
        headers: { authorization: `Bearer ${bwToken}` },
      }),
      mockEnv,
    );
    expect(badGetAttRes.status).toBe(400);
    expect((await badGetAttRes.json() as { error: { code: string } }).error.code).toBe('invalid_attachment_id');

    const badDelAttRes = await app.fetch(
      new Request(`https://clavis.test/bw/ciphers/${cipherId}/attachment/not-a-uuid`, {
        method: 'DELETE',
        headers: { authorization: `Bearer ${bwToken}` },
      }),
      mockEnv,
    );
    expect(badDelAttRes.status).toBe(400);
    expect((await badDelAttRes.json() as { error: { code: string } }).error.code).toBe('invalid_attachment_id');
  });
});

describe('wave3 gateway drafts/shares and mail route hardening', () => {
  it('fails closed on corrupted share JWK JSON, validates draft status allowlist, and sets nosniff on draft EML', async () => {
    const app = buildTestApp();
    const sessionToken = `sess-${crypto.randomUUID()}`;
    const identityId = crypto.randomUUID();
    const draftId = `draft_${crypto.randomUUID().slice(0, 8)}`;
    const shareId = `share_${crypto.randomUUID().slice(0, 8)}`;

    const mockEnv = {
      ACCOUNT: makeNamespace({
        validateSessionRpc: async () => ({
          valid: true,
          scope: 'web',
          kind: 'session',
          tokenId: 'tok-1',
          label: null,
        }),
        getIdentityRpc: async () => ({
          id: identityId,
          alias: 'drafts@example.test',
        }),
      }),
      GATEWAY: makeNamespace({
        claimShareRpc: async () => ({
          ok: true,
          id: shareId,
          label: 'secret',
          cryptoVersion: 'v1',
          envelope: 'enc',
          senderPublicKeyJwkJson: '{malformed-jwk',
          burnAfterReading: false,
          remainingViews: 1,
          expiresAt: new Date(Date.now() + 60_000).toISOString(),
        }),
        getMailDraftRpc: async () => ({
          ok: true,
          draft: {
            id: draftId,
            identityId,
            toAddress: 'dest@example.test',
            subject: 'Draft Subject',
            body: 'Hello',
            status: 'draft',
            createdAt: new Date().toISOString(),
            updatedAt: new Date().toISOString(),
          },
        }),
      }),
    } as unknown as Env;

    const claimRes = await app.fetch(
      new Request(`https://clavis.test/shares/${shareId}/claim`, { method: 'POST' }),
      mockEnv,
    );
    expect(claimRes.status).toBe(500);
    expect((await claimRes.json() as { error: { code: string } }).error.code).toBe('corrupted_share_key');

    const bogusStatusRes = await app.fetch(
      new Request('https://clavis.test/gateway/mail-drafts?status=bogus', {
        headers: { authorization: `Bearer ${sessionToken}` },
      }),
      mockEnv,
    );
    expect(bogusStatusRes.status).toBe(400);
    expect((await bogusStatusRes.json() as { error: { code: string } }).error.code).toBe('invalid_draft_status');

    const emlRes = await app.fetch(
      new Request(`https://clavis.test/gateway/mail-drafts/${draftId}/eml`, {
        headers: { authorization: `Bearer ${sessionToken}` },
      }),
      mockEnv,
    );
    expect(emlRes.status).toBe(200);
    expect(emlRes.headers.get('x-content-type-options')).toBe('nosniff');
    expect(emlRes.headers.get('content-disposition')).toBe(
      `attachment; filename="clavis-draft-${draftId}.eml"`,
    );
  });

  it('bounds mail attachment index, rejects oversized raw R2 objects with body cancel, and sets nosniff on raw downloads', async () => {
    const app = buildTestApp();
    const sessionToken = `sess-${crypto.randomUUID()}`;
    const identityId = crypto.randomUUID();
    const messageId = crypto.randomUUID();
    let oversizedCancelled = false;
    let arrayBufferCalled = false;

    const buildEnv = (objectSize: number) =>
      ({
        ACCOUNT: makeNamespace({
          validateSessionRpc: async () => ({
            valid: true,
            scope: 'web',
            kind: 'session',
            tokenId: 'tok-1',
            label: null,
          }),
          getIdentityRpc: async () => ({
            id: identityId,
            alias: 'mail@example.test',
          }),
        }),
        IDENTITY: makeNamespace({
          getMailRpc: async () => ({
            ok: true,
            detail: {
              id: messageId,
              identityId,
              from: 'sender@example.test',
              to: 'mail@example.test',
              subject: 'Test',
              textBody: 'Body',
              hasHtml: false,
              attachmentsIndexed: true,
              attachments: [],
            },
          }),
        }),
        MAIL_BUCKET: {
          get: async () => ({
            size: objectSize,
            body: new ReadableStream<Uint8Array>({
              start(controller) {
                controller.enqueue(new TextEncoder().encode('From: a@example.test\r\n\r\nhi'));
              },
              cancel() {
                oversizedCancelled = true;
              },
            }),
            arrayBuffer: async () => {
              arrayBufferCalled = true;
              return new ArrayBuffer(0);
            },
          }),
        },
      }) as unknown as Env;

    const badIndexRes = await app.fetch(
      new Request(`https://clavis.test/mail/${messageId}/attachments/257?identityId=${identityId}`, {
        headers: { authorization: `Bearer ${sessionToken}` },
      }),
      buildEnv(128),
    );
    expect(badIndexRes.status).toBe(400);
    expect((await badIndexRes.json() as { error: { code: string } }).error.code).toBe(
      'invalid_attachment_index',
    );

    const oversizedRes = await app.fetch(
      new Request(`https://clavis.test/mail/${messageId}/attachments/0?identityId=${identityId}`, {
        headers: { authorization: `Bearer ${sessionToken}` },
      }),
      buildEnv(MAX_RAW_EMAIL_BYTES + 1),
    );
    expect(oversizedRes.status).toBe(413);
    expect(oversizedCancelled).toBe(true);
    expect(arrayBufferCalled).toBe(false);
    expect((await oversizedRes.json() as { error: { code: string } }).error.code).toBe(
      'mail_raw_too_large',
    );

    const rawRes = await app.fetch(
      new Request(`https://clavis.test/mail/${messageId}/raw?identityId=${identityId}`, {
        headers: { authorization: `Bearer ${sessionToken}` },
      }),
      buildEnv(32),
    );
    expect(rawRes.status).toBe(200);
    expect(rawRes.headers.get('x-content-type-options')).toBe('nosniff');
  });
});
