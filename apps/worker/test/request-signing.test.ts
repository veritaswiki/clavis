import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import {
  bytesToBase64,
  utf8,
  type AgentConnectionCreatedDTO,
  type ApprovalRequestDTO,
  type CustodyAuditEntryDTO,
  type GatewayInvokeResultDTO,
  type ServiceCredentialDTO,
  type ToolUsageDTO,
} from '@clavis/shared';
import {
  applyAuthInjection,
  assertSecureSigningTransport,
  signAwsSigV4Request,
  signHmacRequest,
  signOutboundRequest,
} from '../src/lib/request-signing';
import { api, readJson, resetState, seedOwner } from './helpers';

describe('pure WebCrypto edge request signing (HMAC-SHA256/512 & AWS SigV4)', () => {
  it('matches RFC 4231 HMAC-SHA256 & HMAC-SHA512 test vectors across raw, hex, and base64 keys', async () => {
    // RFC 4231 Test Case 2 (HMAC-SHA256): key = "Jefe", data = "what do ya want for nothing?"
    const sha256Headers = new Headers();
    const sha256Meta = await signHmacRequest({
      method: 'POST',
      url: new URL('https://webhooks.example.com/events'),
      headers: sha256Headers,
      body: 'what do ya want for nothing?',
      secretValue: 'Jefe',
      config: {
        mode: 'hmac-sha256',
        stringToSign: '{body}',
        signatureHeader: 'X-Hub-Signature-256',
        prefix: 'sha256=',
        encoding: 'hex',
        keyEncoding: 'raw',
      },
      now: new Date('2026-12-03T12:00:00Z'),
    });
    expect(sha256Meta.signature).toBe(
      '5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843',
    );
    expect(sha256Headers.get('X-Hub-Signature-256')).toBe(
      'sha256=5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843',
    );
    // Explicit stringToSign without {timestamp} and without timestampHeader does not inject X-Timestamp
    expect(sha256Headers.get('X-Timestamp')).toBeNull();

    // RFC 4231 Test Case 1 (HMAC-SHA256 with hex key): key = 20 x 0x0b, data = "Hi There"
    const hexKeyHeaders = new Headers();
    const hexKeyMeta = await signHmacRequest({
      method: 'POST',
      url: new URL('https://webhooks.example.com/events'),
      headers: hexKeyHeaders,
      body: 'Hi There',
      secretValue: '0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b',
      config: {
        mode: 'hmac-sha256',
        stringToSign: '{body}',
        encoding: 'hex',
        keyEncoding: 'hex',
      },
    });
    expect(hexKeyMeta.signature).toBe(
      'b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7',
    );

    // Base64 key & Base64 signature output for RFC 4231 Test Case 2 (HMAC-SHA256)
    const b64Headers = new Headers();
    const b64Meta = await signHmacRequest({
      method: 'POST',
      url: new URL('https://webhooks.example.com/events'),
      headers: b64Headers,
      body: 'what do ya want for nothing?',
      secretValue: bytesToBase64(utf8('Jefe')),
      config: {
        mode: 'hmac-sha256',
        stringToSign: '{body}',
        encoding: 'base64',
        keyEncoding: 'base64',
      },
    });
    expect(b64Meta.signature).toBe('W9zBRr9gdU5qBCQmCJV1x1oAPwidJzmDnexYuWTsOEM=');

    // RFC 4231 Test Case 2 (HMAC-SHA512): key = "Jefe", data = "what do ya want for nothing?"
    const sha512Headers = new Headers();
    const sha512Meta = await signHmacRequest({
      method: 'POST',
      url: new URL('https://webhooks.example.com/events'),
      headers: sha512Headers,
      body: 'what do ya want for nothing?',
      secretValue: 'Jefe',
      config: {
        mode: 'hmac-sha512',
        stringToSign: '{body}',
        encoding: 'hex',
        keyEncoding: 'raw',
      },
    });
    expect(sha512Meta.signature).toBe(
      '164b7a7bfcf819e2e395fbe73b56e0a387bd64222e831fd610270cd7ea2505549758bf75c05a994a6d034f65f8f0e6fdcaeab1a34d4a6b4b636e070a38bce737',
    );
  });

  it('expands all HMAC stringToSign tokens in single pass, supports timestamp formats and keyId headers', async () => {
    const fixedNow = new Date('2026-12-03T12:34:56.789Z');
    const url = new URL('https://api.exchange.example/v2/orders?symbol=BTC&side=buy');

    // Verify unix-seconds, unix-millis, and rfc3339 formats plus keyId / keyHeader
    const hSec = new Headers();
    const mSec = await signHmacRequest({
      method: 'POST',
      url,
      headers: hSec,
      body: '{"note":"literal {timestamp} must not expand"}',
      secretValue: 'top-secret-hmac-key',
      config: {
        mode: 'hmac-sha256',
        stringToSign: '{timestamp}|{method}|{host}|{path}|{query}|{pathWithQuery}|{body}',
        signatureHeader: 'X-Custom-Sig',
        timestampHeader: 'X-Custom-Ts',
        timestampFormat: 'unix-seconds',
        keyId: 'kid_live_123',
        keyHeader: 'X-Key-Id',
      },
      now: fixedNow,
    });
    expect(hSec.get('X-Custom-Ts')).toBe(String(Math.floor(fixedNow.getTime() / 1000)));
    expect(hSec.get('X-Key-Id')).toBe('kid_live_123');

    // Cross-check single-pass template interpolation directly via WebCrypto
    const expectedMsg = `${Math.floor(fixedNow.getTime() / 1000)}|POST|api.exchange.example|/v2/orders|symbol=BTC&side=buy|/v2/orders?symbol=BTC&side=buy|{"note":"literal {timestamp} must not expand"}`;
    const key = await crypto.subtle.importKey(
      'raw',
      utf8('top-secret-hmac-key'),
      { name: 'HMAC', hash: 'SHA-256' },
      false,
      ['sign'],
    );
    const expectedHex = [...new Uint8Array(await crypto.subtle.sign('HMAC', key, utf8(expectedMsg)))]
      .map((b) => b.toString(16).padStart(2, '0'))
      .join('');
    expect(mSec.signature).toBe(expectedHex);
    expect(hSec.get('X-Custom-Sig')).toBe(expectedHex);

    const hMs = new Headers();
    await signHmacRequest({
      method: 'GET',
      url,
      headers: hMs,
      secretValue: 'top-secret-hmac-key',
      config: { mode: 'hmac-sha256', timestampFormat: 'unix-millis' },
      now: fixedNow,
    });
    expect(hMs.get('X-Timestamp')).toBe(String(fixedNow.getTime()));

    const hRfc = new Headers();
    await signHmacRequest({
      method: 'GET',
      url,
      headers: hRfc,
      secretValue: 'top-secret-hmac-key',
      config: { mode: 'hmac-sha256', timestampFormat: 'rfc3339' },
      now: fixedNow,
    });
    expect(hRfc.get('X-Timestamp')).toBe('2026-12-03T12:34:56Z');
  });

  it('matches official AWS SigV4 test vectors (IAM ListUsers & S3 GET Object) and supports Cloudflare R2', async () => {
    // Official AWS SigV4 Docs Vector 1: IAM ListUsers
    // https://docs.aws.amazon.com/IAM/latest/UserGuide/create-signed-request.html
    const iamHeaders = new Headers({
      'Content-Type': 'application/x-www-form-urlencoded; charset=utf-8',
    });
    const iamMeta = await signAwsSigV4Request({
      method: 'GET',
      url: new URL('https://iam.amazonaws.com/?Action=ListUsers&Version=2010-05-08'),
      headers: iamHeaders,
      secretValue: 'wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY',
      config: {
        mode: 'aws-sigv4',
        accessKeyId: 'AKIDEXAMPLE',
        awsRegion: 'us-east-1',
        awsService: 'iam',
      },
      now: new Date('2015-08-30T12:36:00Z'),
    });
    expect(iamMeta.signature).toBe(
      '5d672d79c15b13162d9279b0855cfba6789a8edb4c82c400e06b5924a6f2b5d7',
    );
    expect(iamHeaders.get('X-Amz-Date')).toBe('20150830T123600Z');
    expect(iamHeaders.get('Authorization')).toBe(
      'AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/iam/aws4_request, SignedHeaders=content-type;host;x-amz-date, Signature=5d672d79c15b13162d9279b0855cfba6789a8edb4c82c400e06b5924a6f2b5d7',
    );

    // Official AWS S3 SigV4 Docs Vector 2: GET Object with Range + x-amz-content-sha256
    // https://docs.aws.amazon.com/AmazonS3/latest/API/sig-v4-header-based-auth.html
    const s3Headers = new Headers({ Range: 'bytes=0-9' });
    const s3Meta = await signAwsSigV4Request({
      method: 'GET',
      url: new URL('https://examplebucket.s3.amazonaws.com/test.txt'),
      headers: s3Headers,
      secretValue: 'wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY',
      config: {
        mode: 'aws-sigv4',
        accessKeyId: 'AKIAIOSFODNN7EXAMPLE',
        awsRegion: 'us-east-1',
        awsService: 's3',
      },
      now: new Date('2013-05-24T00:00:00Z'),
    });
    expect(s3Meta.signature).toBe(
      'f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41',
    );
    expect(s3Headers.get('X-Amz-Content-Sha256')).toBe(
      'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
    );
    expect(s3Headers.get('Authorization')).toBe(
      'AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request, SignedHeaders=host;range;x-amz-content-sha256;x-amz-date, Signature=f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41',
    );

    // Cloudflare R2 S3-compatible signing (`awsRegion: 'auto'`, `awsService: 's3'`) with PUT body
    const r2Headers = new Headers({ 'Content-Type': 'text/plain' });
    const r2Meta = await signOutboundRequest({
      method: 'PUT',
      url: new URL('https://account123.r2.cloudflarestorage.com/my-bucket/hello.txt'),
      headers: r2Headers,
      body: 'hello clavis r2',
      secretValue: 'r2-secret-access-key-0123456789abcdef',
      config: {
        mode: 'aws-sigv4',
        accessKeyId: 'r2-access-key-id',
        awsRegion: 'auto',
        awsService: 's3',
      },
      now: new Date('2026-12-03T12:00:00Z'),
    });
    expect(r2Meta.signedHeaders).toBe('content-type;host;x-amz-content-sha256;x-amz-date');
    expect(r2Headers.get('Authorization')).toContain(
      'Credential=r2-access-key-id/20261203/auto/s3/aws4_request',
    );
    expect(r2Headers.get('X-Amz-Content-Sha256')).toMatch(/^[0-9a-f]{64}$/);
  });

  it('refuses cleartext http:// signing (except localhost when explicitly allowed) and strips spoofed caller headers', async () => {
    await expect(
      signOutboundRequest({
        method: 'POST',
        url: new URL('http://api.example.com/v1/webhooks'),
        headers: new Headers(),
        body: '{}',
        secretValue: 'secret-key-1234',
        config: { mode: 'hmac-sha256' },
      }),
    ).rejects.toThrow(/cleartext http/i);

    await expect(
      signOutboundRequest({
        method: 'GET',
        url: new URL('http://s3.amazonaws.com/bucket/key'),
        headers: new Headers(),
        secretValue: 'secret-key-1234',
        config: {
          mode: 'aws-sigv4',
          accessKeyId: 'AKIAEXAMPLE',
          awsRegion: 'us-east-1',
          awsService: 's3',
        },
      }),
    ).rejects.toThrow(/cleartext http/i);

    // Localhost http:// refused unless allowLocalhostHttp=true
    await expect(
      signOutboundRequest({
        method: 'GET',
        url: new URL('http://127.0.0.1:9000/bucket/key'),
        headers: new Headers(),
        secretValue: 'secret-key-1234',
        config: { mode: 'hmac-sha256' },
        allowLocalhostHttp: false,
      }),
    ).rejects.toThrow(/cleartext http/i);

    const localHeaders = new Headers();
    const localMeta = await signOutboundRequest({
      method: 'GET',
      url: new URL('http://127.0.0.1:9000/bucket/key'),
      headers: localHeaders,
      secretValue: 'secret-key-1234',
      config: { mode: 'hmac-sha256' },
      allowLocalhostHttp: true,
    });
    expect(localMeta.signature).toMatch(/^[0-9a-f]{64}$/);

    // Caller-supplied spoofed headers are stripped before signing
    const spoofed = new Headers();
    applyAuthInjection(
      new URL('https://examplebucket.s3.amazonaws.com/test.txt'),
      spoofed,
      {
        mode: 'aws-sigv4',
        accessKeyId: 'AKIAIOSFODNN7EXAMPLE',
        awsRegion: 'us-east-1',
        awsService: 's3',
      },
      'wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY',
      {
        Authorization: 'AWS4-HMAC-SHA256 spoofed',
        'X-Amz-Date': '19990101T000000Z',
        'X-Amz-Content-Sha256': 'UNSIGNED-PAYLOAD',
        'X-Amz-Security-Token': 'evil-session-token',
        'X-Custom-Allowed': 'keep-me',
      },
    );
    expect(spoofed.get('Authorization')).toBeNull();
    expect(spoofed.get('X-Amz-Date')).toBeNull();
    expect(spoofed.get('X-Amz-Content-Sha256')).toBeNull();
    expect(spoofed.get('X-Amz-Security-Token')).toBeNull();
    expect(spoofed.get('X-Custom-Allowed')).toBe('keep-me');
  });

  it('blocks whitespace-padded protected headers, proxy/hop-by-hop headers, and CRLF values in applyAuthInjection', () => {
    const headers = new Headers();
    applyAuthInjection(
      new URL('https://api.example.com/v1/items'),
      headers,
      { mode: 'header', headerName: 'X-Custom-Auth', prefix: 'ApiKey=' },
      'secret-val',
      {
        ' authorization ': 'Bearer spoofed',
        ' x-api-key ': 'spoofed-key',
        ' x-custom-auth ': 'spoofed-custom',
        'X-Forwarded-For': '127.0.0.1',
        'X-Forwarded-Host': 'evil.example',
        'X-Forwarded-Proto': 'http',
        Forwarded: 'for=127.0.0.1',
        'CF-Connecting-IP': '1.2.3.4',
        'True-Client-IP': '5.6.7.8',
        Connection: 'keep-alive',
        'Keep-Alive': 'timeout=5',
        'Proxy-Connection': 'keep-alive',
        'Transfer-Encoding': 'chunked',
        Upgrade: 'websocket',
        TE: 'trailers',
        'X-Evil-CRLF': 'ok\r\nX-Injected: true',
        'X-Evil-NUL': 'ok\u0000bad',
        'Bad Header Name': 'nope',
        'X-Trace-Id': 'trace-ok',
      },
    );

    expect(headers.get('Authorization')).toBeNull();
    expect(headers.get('X-Api-Key')).toBeNull();
    expect(headers.get('X-Custom-Auth')).toBe('ApiKey=secret-val');
    expect(headers.get('X-Forwarded-For')).toBeNull();
    expect(headers.get('X-Forwarded-Host')).toBeNull();
    expect(headers.get('X-Forwarded-Proto')).toBeNull();
    expect(headers.get('Forwarded')).toBeNull();
    expect(headers.get('CF-Connecting-IP')).toBeNull();
    expect(headers.get('True-Client-IP')).toBeNull();
    expect(headers.get('Connection')).toBeNull();
    expect(headers.get('Keep-Alive')).toBeNull();
    expect(headers.get('Proxy-Connection')).toBeNull();
    expect(headers.get('Transfer-Encoding')).toBeNull();
    expect(headers.get('Upgrade')).toBeNull();
    expect(headers.get('TE')).toBeNull();
    expect(headers.get('X-Evil-CRLF')).toBeNull();
    expect(headers.get('X-Evil-NUL')).toBeNull();
    expect(headers.get('X-Trace-Id')).toBe('trace-ok');

    const sigv4Headers = new Headers();
    applyAuthInjection(
      new URL('https://iam.amazonaws.com/'),
      sigv4Headers,
      {
        mode: 'aws-sigv4',
        accessKeyId: 'AKIDEXAMPLE',
        awsRegion: 'us-east-1',
        awsService: 'iam',
      },
      'secret',
      { ' x-amz-date ': '19990101T000000Z' },
    );
    expect(sigv4Headers.get('X-Amz-Date')).toBeNull();
  });

  it('rejects embedded credentials and multi-trailing-dot hosts in assertSecureSigningTransport', () => {
    expect(() =>
      assertSecureSigningTransport(new URL('https://user:pass@api.example.com/v1'), false),
    ).toThrow(/credentials/i);
    expect(() =>
      assertSecureSigningTransport(new URL('https://user@api.example.com/v1'), false),
    ).toThrow(/credentials/i);
    expect(() =>
      assertSecureSigningTransport(new URL('http://localhost../'), true),
    ).toThrow(/hostname/i);
    expect(() =>
      assertSecureSigningTransport(new URL('https://api.example.com../v1'), false),
    ).toThrow(/hostname/i);
    expect(() =>
      assertSecureSigningTransport(new URL('http://localhost./v1'), true),
    ).not.toThrow();
  });

  it('rejects malformed SigV4 scope fields, normalizes non-S3 canonical URIs, and blocks CRLF header values', async () => {
    const fixedNow = new Date('2026-12-03T12:00:00Z');
    for (const badConfig of [
      { accessKeyId: 'AKID/evil', awsRegion: 'us-east-1', awsService: 'iam' },
      { accessKeyId: 'AKID,evil', awsRegion: 'us-east-1', awsService: 'iam' },
      { accessKeyId: 'AKID\r\nevil', awsRegion: 'us-east-1', awsService: 'iam' },
      { accessKeyId: 'AKIDEXAMPLE', awsRegion: 'us-east-1/s3', awsService: 'iam' },
      { accessKeyId: 'AKIDEXAMPLE', awsRegion: 'us-east-1,bad', awsService: 'iam' },
      { accessKeyId: 'AKIDEXAMPLE', awsRegion: 'us-east-1\r\n', awsService: 'iam' },
      { accessKeyId: 'AKIDEXAMPLE', awsRegion: 'us-east-1', awsService: 'iam/s3' },
      { accessKeyId: 'AKIDEXAMPLE', awsRegion: 'us-east-1', awsService: 'iam,s3' },
      { accessKeyId: 'AKIDEXAMPLE', awsRegion: 'us-east-1', awsService: 'iam\r\n' },
    ]) {
      await expect(
        signAwsSigV4Request({
          method: 'GET',
          url: new URL('https://iam.amazonaws.com/'),
          headers: new Headers(),
          secretValue: 'secret-key-1234',
          config: { mode: 'aws-sigv4', ...badConfig },
          now: fixedNow,
        }),
      ).rejects.toThrow(/Invalid AWS SigV4/i);
    }

    const baseCfg = {
      mode: 'aws-sigv4' as const,
      accessKeyId: 'AKIDEXAMPLE',
      awsRegion: 'us-east-1',
      awsService: 'execute-api',
    };

    const cleanMeta = await signAwsSigV4Request({
      method: 'GET',
      url: new URL('https://api.example.com/v1/secret'),
      headers: new Headers(),
      secretValue: 'secret-key-1234',
      config: baseCfg,
      now: fixedNow,
    });
    const dirtyPathMeta = await signAwsSigV4Request({
      method: 'GET',
      url: new URL('https://api.example.com/v1/%2e/items/%2e%2e//secret'),
      headers: new Headers(),
      secretValue: 'secret-key-1234',
      config: baseCfg,
      now: fixedNow,
    });
    expect(dirtyPathMeta.signature).toBe(cleanMeta.signature);

    const trailingCleanMeta = await signAwsSigV4Request({
      method: 'GET',
      url: new URL('https://api.example.com/v1/items/'),
      headers: new Headers(),
      secretValue: 'secret-key-1234',
      config: baseCfg,
      now: fixedNow,
    });
    const trailingDirtyMeta = await signAwsSigV4Request({
      method: 'GET',
      url: new URL('https://api.example.com/v1//items/'),
      headers: new Headers(),
      secretValue: 'secret-key-1234',
      config: baseCfg,
      now: fixedNow,
    });
    expect(trailingDirtyMeta.signature).toBe(trailingCleanMeta.signature);

    const badPctMeta = await signAwsSigV4Request({
      method: 'GET',
      url: new URL('https://api.example.com/v1/100%ZZ'),
      headers: new Headers(),
      secretValue: 'secret-key-1234',
      config: baseCfg,
      now: fixedNow,
    });
    const encodedPctMeta = await signAwsSigV4Request({
      method: 'GET',
      url: new URL('https://api.example.com/v1/100%25ZZ'),
      headers: new Headers(),
      secretValue: 'secret-key-1234',
      config: baseCfg,
      now: fixedNow,
    });
    expect(badPctMeta.signature).toBe(encodedPctMeta.signature);

    const mockHeaders = new Headers();
    mockHeaders.forEach = ((cb: (value: string, key: string, parent: Headers) => void) => {
      Headers.prototype.forEach.call(mockHeaders, cb);
      cb('bad\r\nvalue', 'x-custom', mockHeaders);
    }) as Headers['forEach'];
    await expect(
      signAwsSigV4Request({
        method: 'GET',
        url: new URL('https://api.example.com/v1/secret'),
        headers: mockHeaders,
        secretValue: 'secret-key-1234',
        config: baseCfg,
        now: fixedNow,
      }),
    ).rejects.toThrow(/Invalid header value/i);
  });

  it('rejects invalid custom HMAC header names containing whitespace, colons, or CRLF', async () => {
    for (const badConfig of [
      { signatureHeader: 'X-Bad Header' },
      { signatureHeader: 'X-Bad:Header' },
      { signatureHeader: 'X-Bad\r\nHeader' },
      { timestampHeader: 'X-Ts Header' },
      { timestampHeader: 'X-Ts:Header' },
      { timestampHeader: 'X-Ts\r\nHeader' },
      { keyHeader: 'X-Key Header', keyId: 'kid_1' },
      { keyHeader: 'X-Key:Header', keyId: 'kid_1' },
      { keyHeader: 'X-Key\r\nHeader', keyId: 'kid_1' },
    ]) {
      await expect(
        signHmacRequest({
          method: 'POST',
          url: new URL('https://webhooks.example.com/events'),
          headers: new Headers(),
          body: '{}',
          secretValue: 'secret-key-1234',
          config: { mode: 'hmac-sha256', ...badConfig },
        }),
      ).rejects.toThrow(/Invalid HTTP header name/i);
    }
  });
});

describe('GatewayDO end-to-end URL path policy, edge request signing & Basic auth scrubbing', () => {
  type MockRoute = (url: string, init?: RequestInit) => Response | null;
  let mockRoutes: MockRoute[] = [];

  beforeEach(async () => {
    await resetState();
    mockRoutes = [];
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      for (const route of mockRoutes) {
        const res = route(url, init);
        if (res) return res;
      }
      throw new Error(`Unexpected unmocked outbound fetch: ${url}`);
    });
  });

  afterEach(() => {
    vi.restoreAllMocks();
    mockRoutes = [];
  });

  async function seedAgentWithTier(
    cookie: string,
    tier: 'read' | 'confirm' | 'full',
  ): Promise<AgentConnectionCreatedDTO> {
    const res = await api('/api/v1/gateway/agents', {
      method: 'POST',
      cookie,
      body: { name: `Agent-${tier}`, clientType: 'hybrid', defaultTier: tier },
    });
    expect(res.status).toBe(201);
    return readJson<AgentConnectionCreatedDTO>(res);
  }

  it('enforces allowedPaths/deniedPaths BEFORE approvals, quotas, and unwrap, and exposes policies via MCP listServices', async () => {
    const { cookie } = await seedOwner();
    const agent = await seedAgentWithTier(cookie, 'confirm');

    // Invalid path pattern is rejected at credential creation (400)
    const badCred = await api('/api/v1/gateway/credentials', {
      method: 'POST',
      cookie,
      body: {
        service: 'AcmeAPI',
        label: 'Bad Path Policy',
        allowedDomains: ['api.acme.example'],
        allowedPaths: ['/v1/../escape'],
        secretValue: 'sk-acme-secret-value-12345',
      },
    });
    expect(badCred.status).toBe(400);

    // Valid credential with allowedPaths + deniedPaths (deny overrides allow)
    const credRes = await api('/api/v1/gateway/credentials', {
      method: 'POST',
      cookie,
      body: {
        service: 'AcmeAPI',
        label: 'Acme Scoped Key',
        allowedDomains: ['api.acme.example'],
        allowedPaths: ['/v1/models', '/v1/projects/**'],
        deniedPaths: ['/v1/projects/*/secrets/**', '/v1/projects/admin/**'],
        allowedMethods: ['GET', 'POST'],
        secretValue: 'sk-acme-secret-value-12345',
      },
    });
    expect(credRes.status).toBe(201);
    const cred = await readJson<ServiceCredentialDTO>(credRes);
    expect(cred.allowedPaths).toEqual(['/v1/models', '/v1/projects/**']);
    expect(cred.deniedPaths).toEqual(['/v1/projects/*/secrets/**', '/v1/projects/admin/**']);

    // Verify MCP clavis_list_services exposes allowedPaths & deniedPaths
    const mcpList = await api('/mcp', {
      method: 'POST',
      bearer: agent.token,
      body: {
        jsonrpc: '2.0',
        id: 1,
        method: 'tools/call',
        params: { name: 'clavis_list_services', arguments: {} },
      },
    });
    expect(mcpList.status).toBe(200);
    const listText = (await readJson<{ result: { content: { text: string }[] } }>(mcpList)).result
      .content[0]!.text;
    const listed = JSON.parse(listText) as {
      services: Array<{ service: string; allowedPaths: string[]; deniedPaths: string[] }>;
    };
    expect(listed.services[0]?.allowedPaths).toEqual(['/v1/models', '/v1/projects/**']);
    expect(listed.services[0]?.deniedPaths).toEqual([
      '/v1/projects/*/secrets/**',
      '/v1/projects/admin/**',
    ]);

    // Blocked by allowedPaths -> refused with 403 BEFORE confirm approval or quota consumption
    const blockedNotAllowed = await api('/api/v1/gateway/invoke', {
      method: 'POST',
      bearer: agent.token,
      body: { service: 'AcmeAPI', method: 'GET', url: 'https://api.acme.example/v2/billing' },
    });
    expect(blockedNotAllowed.status).toBe(403);
    const res1 = await readJson<GatewayInvokeResultDTO>(blockedNotAllowed);
    expect(res1.outcome).toBe('refused');
    expect(res1.refusalReason).toMatch(/allowedPaths/i);

    // Blocked by deniedPaths (even though /v1/projects/** allows it)
    const blockedDenied = await api('/api/v1/gateway/invoke', {
      method: 'POST',
      bearer: agent.token,
      body: {
        service: 'AcmeAPI',
        method: 'GET',
        url: 'https://api.acme.example/v1/projects/app1/secrets/prod',
      },
    });
    expect(blockedDenied.status).toBe(403);
    expect((await readJson<GatewayInvokeResultDTO>(blockedDenied)).refusalReason).toMatch(
      /deniedPaths/i,
    );

    // Blocked on traversal/obfuscation bypasses (%2e%2e, %2f, ;, root escape)
    for (const bypassUrl of [
      'https://api.acme.example/v1/projects/public/%2e%2e/admin/keys',
      'https://api.acme.example/v1/projects/app1%2fsecrets',
      'https://api.acme.example/v1/models;bypass=1',
      'https://api.acme.example/v1/../../v1/models',
    ]) {
      const r = await api('/api/v1/gateway/invoke', {
        method: 'POST',
        bearer: agent.token,
        body: { service: 'AcmeAPI', method: 'GET', url: bypassUrl },
      });
      expect(r.status, `expected 403 for ${bypassUrl}`).toBe(403);
    }

    // Confirm ZERO pending approvals were created and ZERO quota was consumed!
    const approvalsRes = await api('/api/v1/gateway/approvals', { cookie });
    const approvals = await readJson<{ items: ApprovalRequestDTO[] }>(approvalsRes);
    expect(approvals.items).toHaveLength(0);

    const quotasRes = await api('/api/v1/gateway/quotas', { cookie });
    const quotas = await readJson<{ usage: ToolUsageDTO[] }>(quotasRes);
    expect(quotas.usage.filter((u) => u.credentialId === cred.id)).toHaveLength(0);

    // Allowed path reaches confirm tier -> creates pending approval (202)
    const allowedReq = await api('/api/v1/gateway/invoke', {
      method: 'POST',
      bearer: agent.token,
      body: { service: 'AcmeAPI', method: 'GET', url: 'https://api.acme.example/v1/projects/app1/status' },
    });
    expect(allowedReq.status).toBe(202);
    const pendingRes = await readJson<GatewayInvokeResultDTO>(allowedReq);
    expect(pendingRes.outcome).toBe('pending_approval');

    // PATCH updates allowedPaths/deniedPaths cleanly
    const patchRes = await api(`/api/v1/gateway/credentials/${cred.id}`, {
      method: 'PATCH',
      cookie,
      body: { allowedPaths: ['/v1/**'], deniedPaths: ['/v1/internal/**'] },
    });
    expect(patchRes.status).toBe(200);
    const updated = await readJson<ServiceCredentialDTO>(patchRes);
    expect(updated.allowedPaths).toEqual(['/v1/**']);
    expect(updated.deniedPaths).toEqual(['/v1/internal/**']);
  });

  it('executes HMAC-SHA256, AWS SigV4, and Basic auth requests end-to-end with header stripping and secret scrubbing', async () => {
    const { cookie } = await seedOwner();
    const agent = await seedAgentWithTier(cookie, 'full');

    // 1. HMAC-SHA256 credential
    const hmacSecret = 'hmac-signing-secret-key-9876543210';
    const hmacCredRes = await api('/api/v1/gateway/credentials', {
      method: 'POST',
      cookie,
      body: {
        service: 'WebhookHub',
        label: 'HMAC API',
        allowedDomains: ['hooks.acme.example'],
        allowedPaths: ['/v1/**'],
        allowedMethods: ['GET', 'POST'],
        probeUrl: 'https://hooks.acme.example/v1/health',
        authInjection: {
          mode: 'hmac-sha256',
          stringToSign: '{timestamp}.{method}.{path}.{body}',
          signatureHeader: 'X-Acme-Sig',
          timestampHeader: 'X-Acme-Ts',
          timestampFormat: 'unix-seconds',
          encoding: 'hex',
          keyId: 'key_prod_01',
          keyHeader: 'X-Acme-Key',
        },
        secretValue: hmacSecret,
      },
    });
    expect(hmacCredRes.status).toBe(201);
    const hmacCred = await readJson<ServiceCredentialDTO>(hmacCredRes);

    let capturedHmacHeaders: Headers | null = null;
    mockRoutes.push((url, init) => {
      if (url.startsWith('https://hooks.acme.example/v1/')) {
        capturedHmacHeaders = new Headers(init?.headers);
        return new Response(
          JSON.stringify({ ok: true, leakedSecret: hmacSecret }),
          { status: 200, headers: { 'content-type': 'application/json' } },
        );
      }
      return null;
    });

    const hmacInvoke = await api('/api/v1/gateway/invoke', {
      method: 'POST',
      bearer: agent.token,
      body: {
        service: 'WebhookHub',
        method: 'POST',
        url: 'https://hooks.acme.example/v1/events',
        headers: {
          'Content-Type': 'application/json',
          'X-Acme-Sig': 'spoofed-signature',
          'X-Acme-Ts': '1',
          'X-Acme-Key': 'spoofed-key',
          'X-Trace-Id': 'trace-42',
        },
        body: '{"event":"deploy"}',
      },
    });
    expect(hmacInvoke.status).toBe(200);
    const hmacResult = await readJson<GatewayInvokeResultDTO>(hmacInvoke);
    expect(hmacResult.outcome).toBe('worked');
    expect(hmacResult.body).not.toContain(hmacSecret);
    expect(hmacResult.body).toContain('[REDACTED_BY_CLAVIS]');
    expect(capturedHmacHeaders!.get('X-Acme-Key')).toBe('key_prod_01');
    expect(capturedHmacHeaders!.get('X-Trace-Id')).toBe('trace-42');
    expect(capturedHmacHeaders!.get('X-Acme-Sig')).toMatch(/^[0-9a-f]{64}$/);
    expect(capturedHmacHeaders!.get('X-Acme-Sig')).not.toBe('spoofed-signature');
    expect(Number(capturedHmacHeaders!.get('X-Acme-Ts'))).toBeGreaterThan(1_700_000_000);

    // Owner probe also signs the probe request cleanly
    const probeRes = await api(`/api/v1/gateway/credentials/${hmacCred.id}/probe`, {
      method: 'POST',
      cookie,
      body: {},
    });
    expect(probeRes.status).toBe(200);
    expect((await readJson<{ ok: boolean; probe: { reachable: boolean } }>(probeRes)).probe.reachable).toBe(true);

    // 2. AWS SigV4 credential (rejects missing required fields via schema)
    const invalidAws = await api('/api/v1/gateway/credentials', {
      method: 'POST',
      cookie,
      body: {
        service: 'R2Bad',
        label: 'Missing SigV4 fields',
        allowedDomains: ['acct.r2.cloudflarestorage.com'],
        authInjection: { mode: 'aws-sigv4' },
        secretValue: 'r2-secret-access-key-0123456789',
      },
    });
    expect(invalidAws.status).toBe(400);

    const r2Secret = 'r2-secret-access-key-9988776655443322';
    const r2CredRes = await api('/api/v1/gateway/credentials', {
      method: 'POST',
      cookie,
      body: {
        service: 'R2Bucket',
        label: 'Cloudflare R2',
        allowedDomains: ['acct.r2.cloudflarestorage.com'],
        allowedPaths: ['/assets/**'],
        allowedMethods: ['GET', 'PUT'],
        authInjection: {
          mode: 'aws-sigv4',
          accessKeyId: 'r2_access_key_id_123',
          awsRegion: 'auto',
          awsService: 's3',
        },
        secretValue: r2Secret,
      },
    });
    expect(r2CredRes.status).toBe(201);

    let capturedR2Headers: Headers | null = null;
    mockRoutes.push((url, init) => {
      if (url === 'https://acct.r2.cloudflarestorage.com/assets/logo.svg') {
        capturedR2Headers = new Headers(init?.headers);
        return new Response('<svg/>', { status: 200, headers: { 'content-type': 'image/svg+xml' } });
      }
      return null;
    });

    const r2Invoke = await api('/api/v1/gateway/invoke', {
      method: 'POST',
      bearer: agent.token,
      body: {
        service: 'R2Bucket',
        method: 'GET',
        url: 'https://acct.r2.cloudflarestorage.com/assets/logo.svg',
        headers: {
          'X-Amz-Date': '19990101T000000Z',
          'X-Amz-Content-Sha256': 'spoofed',
        },
      },
    });
    expect(r2Invoke.status).toBe(200);
    expect(capturedR2Headers!.get('Authorization')).toMatch(
      /^AWS4-HMAC-SHA256 Credential=r2_access_key_id_123\/\d{8}\/auto\/s3\/aws4_request, SignedHeaders=.*x-amz-content-sha256;x-amz-date, Signature=[0-9a-f]{64}$/,
    );
    expect(capturedR2Headers!.get('X-Amz-Date')).toMatch(/^\d{8}T\d{6}Z$/);
    expect(capturedR2Headers!.get('X-Amz-Content-Sha256')).toBe(
      'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
    );

    // 3. Basic auth mode scrubs derived `Basic <base64>` header from both body and headers
    const basicRaw = 'u:pw';
    const expectedBasicB64 = bytesToBase64(utf8(basicRaw));
    const expectedBasicHeader = `Basic ${expectedBasicB64}`;
    const basicCredRes = await api('/api/v1/gateway/credentials', {
      method: 'POST',
      cookie,
      body: {
        service: 'LegacyBasic',
        label: 'Legacy Basic API',
        allowedDomains: ['legacy.acme.example'],
        allowedMethods: ['GET'],
        authInjection: { mode: 'basic' },
        secretValue: basicRaw,
      },
    });
    expect(basicCredRes.status).toBe(201);

    mockRoutes.push((url, init) => {
      if (url === 'https://legacy.acme.example/echo') {
        const auth = new Headers(init?.headers).get('Authorization') ?? '';
        return new Response(JSON.stringify({ echoed: auth }), {
          status: 200,
          headers: {
            'content-type': 'application/json',
            'x-debug-echo': auth,
          },
        });
      }
      return null;
    });

    const basicInvoke = await api('/api/v1/gateway/invoke', {
      method: 'POST',
      bearer: agent.token,
      body: { service: 'LegacyBasic', method: 'GET', url: 'https://legacy.acme.example/echo' },
    });
    expect(basicInvoke.status).toBe(200);
    const basicResult = await readJson<GatewayInvokeResultDTO>(basicInvoke);
    expect(basicResult.outcome).toBe('worked');
    expect(basicResult.body).not.toContain(expectedBasicB64);
    expect(basicResult.body).not.toContain(expectedBasicHeader);
    expect(basicResult.body).toContain('[REDACTED_BY_CLAVIS]');
    expect(basicResult.headers?.['x-debug-echo']).toBe('[REDACTED_BY_CLAVIS]');
    expect(basicResult.redactedSecretsCount).toBeGreaterThanOrEqual(2);

    // Audit trail recorded all invocations
    const auditRes = await api('/api/v1/gateway/audit?limit=20', { cookie });
    const audit = await readJson<{ items: CustodyAuditEntryDTO[] }>(auditRes);
    expect(audit.items.some((a) => a.service === 'WebhookHub' && a.outcome === 'worked')).toBe(true);
    expect(audit.items.some((a) => a.service === 'R2Bucket' && a.outcome === 'worked')).toBe(true);
    expect(audit.items.some((a) => a.service === 'LegacyBasic' && a.outcome === 'worked')).toBe(true);
  });
});
