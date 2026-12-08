import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  MAX_RAW_EMAIL_BYTES,
  bytesToBase64,
  bytesToHex,
  utf8,
  type AuthInjectionConfig,
  type ServiceCredentialDTO,
} from '@clavis/shared';
import type { AgentPrincipal } from '../src/durable/gateway';
import type { Env } from '../src/env';
import { checkCustomDomainReachability } from '../src/email/dns';
import { handleInboundEmail } from '../src/email/inbound';
import { executeCustodyProbe, executeOwnerProbe } from '../src/lib/custody-probe';
import {
  DEFAULT_OUTBOUND_FETCH_TIMEOUT_MS,
  MAX_OUTBOUND_FETCH_TIMEOUT_MS,
  fetchWithTimeout,
  readBoundedBytes,
  readBoundedResponseText,
  resolveBoundedTimeoutMs,
} from '../src/lib/fetch';

function makeTrackedStream(chunks: Uint8Array[]) {
  let pulled = 0;
  let cancelled = false;
  const stream = new ReadableStream<Uint8Array>({
    pull(controller) {
      if (pulled >= chunks.length) {
        controller.close();
        return;
      }
      controller.enqueue(chunks[pulled]);
      pulled += 1;
    },
    cancel() {
      cancelled = true;
    },
  });
  return {
    stream,
    get pulled() {
      return pulled;
    },
    get cancelled() {
      return cancelled;
    },
  };
}

function makeTrackedTextResponse(text: string, status: number) {
  const tracker = makeTrackedStream([new TextEncoder().encode(text)]);
  const response = new Response(tracker.stream, { status });
  return { response, tracker };
}

function makeTestCredential(authInjection: AuthInjectionConfig): ServiceCredentialDTO {
  const now = new Date().toISOString();
  return {
    id: 'cred-test-1',
    service: 'example-api',
    label: 'Example API',
    connectorFamily: 'api',
    ownerMode: 'agent',
    assignedAgentId: 'agent-test-1',
    status: 'active',
    allowedDomains: ['api.example.test'],
    probeUrl: 'https://api.example.test/status',
    authInjection,
    createdAt: now,
    updatedAt: now,
    lastUsedAt: null,
  } as unknown as ServiceCredentialDTO;
}

function makeProbeMockEnv(credential: ServiceCredentialDTO, secretValue: string): Env {
  const gatewayStub = {
    ownerUnwrapRpc: vi.fn(async () => ({
      authorized: true,
      credential,
      secretValue,
      targetUrl: 'https://api.example.test/status',
      targetHost: 'api.example.test',
    })),
    authorizeAndUnwrapRpc: vi.fn(async () => ({
      authorized: true,
      credential,
      secretValue,
      targetUrl: 'https://api.example.test/status',
      targetHost: 'api.example.test',
      quotaCredKey: credential.id,
    })),
    recordExecutionRpc: vi.fn(async () => ({
      auditId: 'audit-probe-1',
      stoppedForToday: false,
    })),
  };
  return {
    ENVIRONMENT: 'test',
    GATEWAY: {
      idFromName: vi.fn(() => 'gateway-owner-id'),
      get: vi.fn(() => gatewayStub),
    },
  } as unknown as Env;
}

function makeInboundMockEnv(insertMailRpc: ReturnType<typeof vi.fn>) {
  const put = vi.fn(async () => undefined);
  const del = vi.fn(async (_keys: string | string[]) => undefined);
  const accountStub = {
    getAccountStateRpc: vi.fn(async () => ({ domain: 'example.test' })),
    resolveAliasRpc: vi.fn(async () => ({
      identity: {
        id: 'ident-test-1',
        alias: 'inbox@example.test',
        site: 'example.test',
        status: 'active',
      },
    })),
    recordMailStatsRpc: vi.fn(async () => undefined),
    appendAuditRpc: vi.fn(async () => undefined),
    getOtpForwardingRpc: vi.fn(async () => ({ enabled: false, destination: null })),
  };
  const identityStub = {
    insertMailRpc,
  };
  const env = {
    ENVIRONMENT: 'test',
    MAIL_BUCKET: {
      put,
      delete: del,
    },
    ACCOUNT: {
      idFromName: vi.fn(() => 'account-owner-id'),
      get: vi.fn(() => accountStub),
    },
    IDENTITY: {
      idFromName: vi.fn(() => 'identity-1-id'),
      get: vi.fn(() => identityStub),
    },
  } as unknown as Env;
  return { env, put, del, accountStub, identityStub };
}

function makeRawHtmlEmailBytes(): Uint8Array {
  const rawString = [
    'From: sender@example.test',
    'To: inbox@example.test',
    'Subject: Hygiene test',
    `Message-ID: <${crypto.randomUUID()}@example.test>`,
    'MIME-Version: 1.0',
    'Content-Type: text/html; charset=utf-8',
    '',
    '<p>Hello world</p>',
  ].join('\r\n');
  return new TextEncoder().encode(rawString);
}

describe('wave2 outbound channel and inbound R2 hygiene', () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  describe('fetchWithTimeout and bounded stream readers', () => {
    it('clamps non-positive, non-finite, and oversized timeouts', async () => {
      expect(resolveBoundedTimeoutMs(undefined)).toBe(DEFAULT_OUTBOUND_FETCH_TIMEOUT_MS);
      expect(resolveBoundedTimeoutMs(0)).toBe(DEFAULT_OUTBOUND_FETCH_TIMEOUT_MS);
      expect(resolveBoundedTimeoutMs(-5)).toBe(DEFAULT_OUTBOUND_FETCH_TIMEOUT_MS);
      expect(resolveBoundedTimeoutMs(Number.NaN)).toBe(DEFAULT_OUTBOUND_FETCH_TIMEOUT_MS);
      expect(resolveBoundedTimeoutMs(Number.POSITIVE_INFINITY)).toBe(
        DEFAULT_OUTBOUND_FETCH_TIMEOUT_MS,
      );
      expect(resolveBoundedTimeoutMs(MAX_OUTBOUND_FETCH_TIMEOUT_MS + 50_000)).toBe(
        MAX_OUTBOUND_FETCH_TIMEOUT_MS,
      );
      expect(resolveBoundedTimeoutMs(4_200.9)).toBe(4_200);

      const timeoutSpy = vi.spyOn(AbortSignal, 'timeout');
      const fetchImpl = vi.fn(async () => new Response('ok', { status: 200 }));

      for (const badTimeout of [0, -5, Number.NaN, Number.POSITIVE_INFINITY]) {
        timeoutSpy.mockClear();
        const res = await fetchWithTimeout('https://api.example.test/ping', {
          timeoutMs: badTimeout,
          fetchImpl,
        });
        await res.body?.cancel();
        expect(timeoutSpy).toHaveBeenCalledWith(DEFAULT_OUTBOUND_FETCH_TIMEOUT_MS);
      }

      timeoutSpy.mockClear();
      const cappedRes = await fetchWithTimeout('https://api.example.test/ping', {
        timeoutMs: 999_999,
        fetchImpl,
      });
      await cappedRes.body?.cancel();
      expect(timeoutSpy).toHaveBeenCalledWith(MAX_OUTBOUND_FETCH_TIMEOUT_MS);
    });

    it('stops reading and cancels the stream immediately when exceeding maxBytes', async () => {
      const chunks = Array.from({ length: 10 }, () => new Uint8Array(64).fill(65));
      const tracker = makeTrackedStream(chunks);
      const { bytes, truncated } = await readBoundedBytes(tracker.stream, 100);

      expect(truncated).toBe(true);
      expect(bytes.byteLength).toBe(100);
      expect(bytes.byteOffset).toBe(0);
      expect(bytes.buffer.byteLength).toBe(100);
      expect(tracker.cancelled).toBe(true);
      expect(tracker.pulled).toBeLessThan(chunks.length);

      const textChunks = Array.from({ length: 8 }, () => new TextEncoder().encode('abcdefghij'));
      const textTracker = makeTrackedStream(textChunks);
      const resp = new Response(textTracker.stream, { status: 200 });
      const textResult = await readBoundedResponseText(resp, 15, '\n[TRUNCATED_BY_CLAVIS]');

      expect(textResult.truncated).toBe(true);
      expect(textResult.text).toBe('abcdefghijabcde\n[TRUNCATED_BY_CLAVIS]');
      expect(textTracker.cancelled).toBe(true);
      expect(textTracker.pulled).toBeLessThan(textChunks.length);
    });
  });

  describe('custody-probe body cancellation and derived-secret scrubbing', () => {
    it('cancels resp.body on 200, 302, and 500 responses for owner and agent probes', async () => {
      const secretValue = ['probe', 'tok', crypto.randomUUID()].join('-');
      const cred = makeTestCredential({ mode: 'bearer' });
      const principal: AgentPrincipal = {
        kind: 'agent',
        id: 'agent-test-1',
        name: 'Test Agent',
        status: 'connected',
        defaultTier: 'read',
        expiresAt: new Date(Date.now() + 60_000).toISOString(),
        killedAt: null,
      };

      for (const status of [200, 302, 500]) {
        const ownerMock = makeTrackedTextResponse('probe-body', status);
        vi.spyOn(globalThis, 'fetch').mockResolvedValueOnce(ownerMock.response);
        const ownerRes = await executeOwnerProbe(makeProbeMockEnv(cred, secretValue), cred.id);
        expect(ownerRes.ok).toBe(true);
        if (ownerRes.ok) {
          expect(ownerRes.probe.httpStatus).toBe(status);
          expect(ownerRes.probe.reachable).toBe(status >= 200 && status < 400);
        }
        expect(ownerMock.tracker.cancelled).toBe(true);

        const agentMock = makeTrackedTextResponse('probe-body', status);
        vi.spyOn(globalThis, 'fetch').mockResolvedValueOnce(agentMock.response);
        const agentRes = await executeCustodyProbe(makeProbeMockEnv(cred, secretValue), principal, {
          credentialId: cred.id,
        });
        expect(agentRes.status).toBe(200);
        expect(agentRes.probe?.httpStatus).toBe(status);
        expect(agentMock.tracker.cancelled).toBe(true);
      }
    });

    it('scrubs derived secrets returned by prepareOutboundRequestAuth when fetch rejects', async () => {
      const secretValue = ['hmac', 'dyn', crypto.randomUUID()].join('-');
      const derivedHex = bytesToHex(utf8(secretValue));
      const hmacCred = makeTestCredential({ mode: 'hmac-sha256', keyEncoding: 'raw' });

      vi.spyOn(globalThis, 'fetch').mockRejectedValueOnce(
        new Error(`upstream rejected key=${derivedHex} raw=${secretValue}`),
      );
      const hmacOutcome = await executeOwnerProbe(
        makeProbeMockEnv(hmacCred, secretValue),
        hmacCred.id,
      );
      expect(hmacOutcome.ok).toBe(true);
      if (hmacOutcome.ok) {
        expect(hmacOutcome.probe.reachable).toBe(false);
        expect(hmacOutcome.probe.error).toBeTruthy();
        expect(hmacOutcome.probe.error).not.toContain(secretValue);
        expect(hmacOutcome.probe.error).not.toContain(derivedHex);
      }

      const basicSecret = ['user', crypto.randomUUID()].join(':');
      const derivedBasic = bytesToBase64(utf8(basicSecret));
      const basicCred = makeTestCredential({ mode: 'basic' });
      vi.spyOn(globalThis, 'fetch').mockRejectedValueOnce(
        new Error(`auth failed Basic ${derivedBasic}`),
      );
      const basicOutcome = await executeOwnerProbe(
        makeProbeMockEnv(basicCred, basicSecret),
        basicCred.id,
      );
      expect(basicOutcome.ok).toBe(true);
      if (basicOutcome.ok) {
        expect(basicOutcome.probe.error).toBeTruthy();
        expect(basicOutcome.probe.error).not.toContain(basicSecret);
        expect(basicOutcome.probe.error).not.toContain(derivedBasic);
      }
    });
  });

  describe('dns.ts body cancellation and bounded /healthz reading', () => {
    it('cancels response.body on DoH non-2xx responses', async () => {
      const trackers: Array<{ cancelled: boolean }> = [];
      const fetchImpl = vi.fn(async () => {
        const { response, tracker } = makeTrackedTextResponse('upstream error', 503);
        trackers.push(tracker);
        return response;
      }) as unknown as typeof fetch;

      const result = await checkCustomDomainReachability('app.example.org', { fetchImpl });
      expect(result.checked).toBe(false);
      expect(trackers.length).toBe(2);
      for (const tracker of trackers) {
        expect(tracker.cancelled).toBe(true);
      }
    });

    it('cancels response.body on /healthz 302 redirect and 500 error', async () => {
      for (const status of [302, 500]) {
        let healthzTracker: { cancelled: boolean } | null = null;
        const fetchImpl = vi.fn(async (input: RequestInfo | URL) => {
          const url = typeof input === 'string' ? input : input.toString();
          if (url.startsWith('https://cloudflare-dns.com/')) {
            return new Response(
              JSON.stringify({ Status: 0, Answer: [{ type: 1, data: '93.184.216.34' }] }),
              { status: 200 },
            );
          }
          const tracked = makeTrackedTextResponse('error body', status);
          healthzTracker = tracked.tracker;
          return tracked.response;
        }) as unknown as typeof fetch;

        const result = await checkCustomDomainReachability('app.example.org', { fetchImpl });
        expect(result.httpsReachable).toBe(false);
        expect(result.clavisDetected).toBe(false);
        expect(healthzTracker).not.toBeNull();
        expect(healthzTracker!.cancelled).toBe(true);
      }
    });

    it('rejects oversized /healthz bodies (> 16 KB) with clavisDetected false and cancels stream', async () => {
      const chunks = Array.from({ length: 12 }, () => new Uint8Array(4 * 1024).fill(120));
      const healthzTracker = makeTrackedStream(chunks);
      const fetchImpl = vi.fn(async (input: RequestInfo | URL) => {
        const url = typeof input === 'string' ? input : input.toString();
        if (url.startsWith('https://cloudflare-dns.com/')) {
          return new Response(
            JSON.stringify({ Status: 0, Answer: [{ type: 1, data: '93.184.216.34' }] }),
            { status: 200 },
          );
        }
        return new Response(healthzTracker.stream, { status: 200 });
      }) as unknown as typeof fetch;

      const result = await checkCustomDomainReachability('app.example.org', { fetchImpl });
      expect(result.httpsReachable).toBe(true);
      expect(result.clavisDetected).toBe(false);
      expect(healthzTracker.cancelled).toBe(true);
      expect(healthzTracker.pulled).toBeLessThan(chunks.length);
    });
  });

  describe('inbound.ts bounded raw stream and R2 batch cleanup', () => {
    it('aborts and cancels oversized message.raw even when rawSize is omitted or understated', async () => {
      const chunkSize = 1024 * 1024;
      const chunkCount = Math.ceil(MAX_RAW_EMAIL_BYTES / chunkSize) + 4;
      const chunks = Array.from({ length: chunkCount }, () => new Uint8Array(chunkSize).fill(65));
      const tracker = makeTrackedStream(chunks);

      const insertMailRpc = vi.fn(async () => ({ ok: true, duplicate: false, message: {} }));
      const { env, put } = makeInboundMockEnv(insertMailRpc);

      const message = {
        from: 'sender@example.test',
        to: 'inbox@example.test',
        headers: new Headers(),
        raw: tracker.stream,
        rawSize: 128,
      } as unknown as ForwardableEmailMessage;

      await handleInboundEmail(message, env, {} as ExecutionContext);

      expect(tracker.cancelled).toBe(true);
      expect(tracker.pulled).toBeLessThan(chunkCount);
      expect(put).not.toHaveBeenCalled();
      expect(insertMailRpc).not.toHaveBeenCalled();
    });

    it('cleans up uploaded R2 keys in a single batch when insertMailRpc throws or returns not ok', async () => {
      const rawBytes = makeRawHtmlEmailBytes();

      const throwingInsert = vi.fn(async () => {
        throw new Error('sqlite unavailable');
      });
      const throwFixture = makeInboundMockEnv(throwingInsert);
      const msg1 = {
        from: 'sender@example.test',
        to: 'inbox@example.test',
        headers: new Headers(),
        raw: new Response(rawBytes).body,
        rawSize: rawBytes.byteLength,
      } as unknown as ForwardableEmailMessage;

      await handleInboundEmail(msg1, throwFixture.env, {} as ExecutionContext);

      expect(throwFixture.put).toHaveBeenCalledTimes(3);
      expect(throwFixture.del).toHaveBeenCalledTimes(1);
      const deletedBatch1 = throwFixture.del.mock.calls[0][0];
      expect(Array.isArray(deletedBatch1)).toBe(true);
      expect(deletedBatch1).toHaveLength(3);

      const failedInsert = vi.fn(async () => ({
        ok: false,
        status: 500,
        code: 'insert_failed',
        error: 'failed to store mail',
      }));
      const failFixture = makeInboundMockEnv(failedInsert);
      const msg2 = {
        from: 'sender@example.test',
        to: 'inbox@example.test',
        headers: new Headers(),
        raw: new Response(rawBytes).body,
        rawSize: rawBytes.byteLength,
      } as unknown as ForwardableEmailMessage;

      await handleInboundEmail(msg2, failFixture.env, {} as ExecutionContext);

      expect(failFixture.put).toHaveBeenCalledTimes(3);
      expect(failFixture.del).toHaveBeenCalledTimes(1);
      const deletedBatch2 = failFixture.del.mock.calls[0][0];
      expect(Array.isArray(deletedBatch2)).toBe(true);
      expect(deletedBatch2).toHaveLength(3);
    });

    it('cleans up uploaded R2 keys in a single batch when insertMailRpc returns duplicate true', async () => {
      const rawBytes = makeRawHtmlEmailBytes();
      const dupInsert = vi.fn(async () => ({
        ok: true,
        duplicate: true,
        message: { id: 'existing-msg-1' },
      }));
      const fixture = makeInboundMockEnv(dupInsert);
      const message = {
        from: 'sender@example.test',
        to: 'inbox@example.test',
        headers: new Headers(),
        raw: new Response(rawBytes).body,
        rawSize: rawBytes.byteLength,
      } as unknown as ForwardableEmailMessage;

      await handleInboundEmail(message, fixture.env, {} as ExecutionContext);

      expect(fixture.put).toHaveBeenCalledTimes(3);
      expect(fixture.del).toHaveBeenCalledTimes(1);
      const deletedBatch = fixture.del.mock.calls[0][0];
      expect(Array.isArray(deletedBatch)).toBe(true);
      expect(deletedBatch).toHaveLength(3);
      expect(fixture.accountStub.recordMailStatsRpc).not.toHaveBeenCalled();
    });

    it('cleans up partially uploaded R2 keys when a subsequent bucket.put throws', async () => {
      const rawBytes = makeRawHtmlEmailBytes();
      const insertMailRpc = vi.fn(async () => ({ ok: true, duplicate: false, message: {} }));
      const fixture = makeInboundMockEnv(insertMailRpc);
      fixture.put
        .mockResolvedValueOnce(undefined)
        .mockResolvedValueOnce(undefined)
        .mockRejectedValueOnce(new Error('r2 transient write failure'));

      const message = {
        from: 'sender@example.test',
        to: 'inbox@example.test',
        headers: new Headers(),
        raw: new Response(rawBytes).body,
        rawSize: rawBytes.byteLength,
      } as unknown as ForwardableEmailMessage;

      await handleInboundEmail(message, fixture.env, {} as ExecutionContext);

      expect(fixture.put).toHaveBeenCalledTimes(3);
      expect(insertMailRpc).not.toHaveBeenCalled();
      expect(fixture.del).toHaveBeenCalledTimes(1);
      const deletedBatch = fixture.del.mock.calls[0][0];
      expect(Array.isArray(deletedBatch)).toBe(true);
      expect(deletedBatch).toHaveLength(2);
    });
  });
});
