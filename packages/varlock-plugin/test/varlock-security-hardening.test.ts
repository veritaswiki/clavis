import { describe, expect, it, vi } from 'vitest';
import { ClavisGatewayClient, ClavisGatewayError } from '../src/client';

function makeSyntheticAgentToken(suffix = '9876543210'): string {
  return ['clv', 'ag', 'test', 'token', suffix].join('_');
}

function makeSyntheticSecret(suffix = '99887766'): string {
  return ['sk', 'test', 'secret', suffix].join('-');
}

describe('ClavisGatewayClient constructor hardening', () => {
  it('rejects non-positive, NaN, or infinite pollIntervalMs and approvalTimeoutMs', () => {
    const token = makeSyntheticAgentToken();
    const baseUrl = 'https://clavis.example.com';

    for (const bad of [0, -1, Number.NaN, Number.POSITIVE_INFINITY]) {
      expect(
        () =>
          new ClavisGatewayClient({
            baseUrl,
            token,
            pollIntervalMs: bad,
          }),
      ).toThrow(ClavisGatewayError);

      try {
        new ClavisGatewayClient({ baseUrl, token, pollIntervalMs: bad });
      } catch (err) {
        expect(err).toBeInstanceOf(ClavisGatewayError);
        expect((err as ClavisGatewayError).code).toBe('invalid_options');
      }

      try {
        new ClavisGatewayClient({ baseUrl, token, approvalTimeoutMs: bad });
      } catch (err) {
        expect(err).toBeInstanceOf(ClavisGatewayError);
        expect((err as ClavisGatewayError).code).toBe('invalid_options');
      }
    }
  });
});

describe('ClavisGatewayClient zero token echo hardening', () => {
  it('scrubs token from 401, 403, and 500 HTTP error messages', async () => {
    const token = makeSyntheticAgentToken('http112233');

    for (const status of [401, 403, 500]) {
      const fetchImpl = vi.fn(async () =>
        new Response(
          JSON.stringify({
            error: {
              code: 'upstream_err',
              message: `Gateway rejected bearer ${token} with status ${status}`,
            },
          }),
          { status, headers: { 'content-type': 'application/json' } },
        ),
      ) as unknown as typeof fetch;

      const client = new ClavisGatewayClient({
        baseUrl: 'https://clavis.example.com',
        token,
        fetchImpl,
      });

      const err = await client.leaseSecret({ service: 'openai' }).catch((e: unknown) => e);
      expect(err).toBeInstanceOf(ClavisGatewayError);
      const gwErr = err as ClavisGatewayError;
      expect(gwErr.status).toBe(status);
      expect(gwErr.message).not.toContain(token);
      expect(gwErr.message).toContain('[REDACTED_BY_CLAVIS]');
    }
  });

  it('scrubs token from network error messages in postLease and waitForApproval', async () => {
    const token = makeSyntheticAgentToken('net445566');

    const failingPostClient = new ClavisGatewayClient({
      baseUrl: 'https://clavis.example.com',
      token,
      fetchImpl: vi.fn(async () => {
        throw new Error(`ECONNREFUSED while sending ${token}`);
      }) as unknown as typeof fetch,
    });

    const postErr = await failingPostClient
      .leaseSecret({ service: 'openai' })
      .catch((e: unknown) => e);
    expect(postErr).toBeInstanceOf(ClavisGatewayError);
    const postGwErr = postErr as ClavisGatewayError;
    expect(postGwErr.code).toBe('network_error');
    expect(postGwErr.message).not.toContain(token);
    expect(postGwErr.message).toContain('[REDACTED_BY_CLAVIS]');

    let callCount = 0;
    const failingPollClient = new ClavisGatewayClient({
      baseUrl: 'https://clavis.example.com',
      token,
      sleep: async () => {},
      stderr: () => {},
      pollIntervalMs: 10,
      approvalTimeoutMs: 5_000,
      fetchImpl: vi.fn(async () => {
        callCount += 1;
        if (callCount === 1) {
          return new Response(
            JSON.stringify({
              outcome: 'pending_approval',
              approval: {
                id: 'appr_net_1',
                service: 'openai',
                scopeSummary: 'lease request',
                status: 'pending',
                expiresAt: new Date(Date.now() + 60_000).toISOString(),
              },
            }),
            { status: 202, headers: { 'content-type': 'application/json' } },
          );
        }
        throw new Error(`Socket hangup for auth ${token}`);
      }) as unknown as typeof fetch,
    });

    const pollErr = await failingPollClient
      .leaseSecret({ service: 'openai', waitForApproval: true })
      .catch((e: unknown) => e);
    expect(pollErr).toBeInstanceOf(ClavisGatewayError);
    const pollGwErr = pollErr as ClavisGatewayError;
    expect(pollGwErr.code).toBe('approval_poll_network_error');
    expect(pollGwErr.message).not.toContain(token);
    expect(pollGwErr.message).toContain('[REDACTED_BY_CLAVIS]');
  });

  it('scrubs token from approval.scopeSummary written to stderr in waitForApproval', async () => {
    const token = makeSyntheticAgentToken('stderr778899');
    let stderrText = '';
    let callCount = 0;

    const client = new ClavisGatewayClient({
      baseUrl: 'https://clavis.example.com',
      token,
      sleep: async () => {},
      stderr: (chunk) => {
        stderrText += chunk;
      },
      pollIntervalMs: 10,
      approvalTimeoutMs: 5_000,
      fetchImpl: vi.fn(async () => {
        callCount += 1;
        if (callCount === 1) {
          return new Response(
            JSON.stringify({
              outcome: 'pending_approval',
              approval: {
                id: 'appr_stderr_1',
                service: 'openai',
                scopeSummary: `scope echoing ${token}`,
                status: 'pending',
                expiresAt: new Date(Date.now() + 60_000).toISOString(),
              },
            }),
            { status: 202, headers: { 'content-type': 'application/json' } },
          );
        }
        return new Response(
          JSON.stringify({
            approval: {
              id: 'appr_stderr_1',
              service: 'openai',
              status: 'refused',
              expiresAt: new Date(Date.now() + 60_000).toISOString(),
            },
          }),
          { status: 200, headers: { 'content-type': 'application/json' } },
        );
      }) as unknown as typeof fetch,
    });

    await expect(
      client.leaseSecret({ service: 'openai', waitForApproval: true }),
    ).rejects.toThrow(ClavisGatewayError);

    expect(stderrText).not.toContain(token);
    expect(stderrText).toContain('[REDACTED_BY_CLAVIS]');
  });
});

describe('ClavisGatewayClient fail-closed lease and approval response validation', () => {
  it('rejects NUL-byte secretValue, missing leaseId/service, and expired expiresAt', async () => {
    const token = makeSyntheticAgentToken('lease0011');
    const nowMs = 1_700_000_000_000;
    const futureIso = new Date(nowMs + 60_000).toISOString();
    const pastIso = new Date(nowMs - 1_000).toISOString();

    const cases: Array<{ lease: Record<string, unknown>; expectedCode: string }> = [
      {
        lease: {
          leaseId: 'lease_nul',
          credentialId: 'cred_1',
          service: 'openai',
          envVarName: 'OPENAI_API_KEY',
          secretValue: `${makeSyntheticSecret()}\0tail`,
          expiresAt: futureIso,
        },
        expectedCode: 'invalid_lease_response',
      },
      {
        lease: {
          leaseId: '',
          credentialId: 'cred_1',
          service: 'openai',
          envVarName: 'OPENAI_API_KEY',
          secretValue: makeSyntheticSecret(),
          expiresAt: futureIso,
        },
        expectedCode: 'invalid_lease_response',
      },
      {
        lease: {
          leaseId: 'lease_nosvc',
          credentialId: 'cred_1',
          service: '   ',
          envVarName: 'OPENAI_API_KEY',
          secretValue: makeSyntheticSecret(),
          expiresAt: futureIso,
        },
        expectedCode: 'invalid_lease_response',
      },
      {
        lease: {
          leaseId: 'lease_exp',
          credentialId: 'cred_1',
          service: 'openai',
          envVarName: 'OPENAI_API_KEY',
          secretValue: makeSyntheticSecret(),
          expiresAt: pastIso,
        },
        expectedCode: 'expired_lease_response',
      },
    ];

    for (const testCase of cases) {
      const client = new ClavisGatewayClient({
        baseUrl: 'https://clavis.example.com',
        token,
        now: () => nowMs,
        fetchImpl: vi.fn(async () =>
          new Response(JSON.stringify({ outcome: 'worked', lease: testCase.lease }), {
            status: 200,
            headers: { 'content-type': 'application/json' },
          }),
        ) as unknown as typeof fetch,
      });

      const err = await client.leaseSecret({ service: 'openai' }).catch((e: unknown) => e);
      expect(err).toBeInstanceOf(ClavisGatewayError);
      expect((err as ClavisGatewayError).code).toBe(testCase.expectedCode);
    }
  });

  it('fails closed in waitForApproval on empty approval.id or unknown approval status', async () => {
    const token = makeSyntheticAgentToken('appr2233');

    const emptyIdClient = new ClavisGatewayClient({
      baseUrl: 'https://clavis.example.com',
      token,
      sleep: async () => {},
      stderr: () => {},
      fetchImpl: vi.fn(async () =>
        new Response(
          JSON.stringify({
            outcome: 'pending_approval',
            approval: {
              id: '   ',
              service: 'openai',
              status: 'pending',
              expiresAt: new Date(Date.now() + 60_000).toISOString(),
            },
          }),
          { status: 202, headers: { 'content-type': 'application/json' } },
        ),
      ) as unknown as typeof fetch,
    });

    const emptyIdErr = await emptyIdClient
      .leaseSecret({ service: 'openai', waitForApproval: true })
      .catch((e: unknown) => e);
    expect(emptyIdErr).toBeInstanceOf(ClavisGatewayError);
    expect((emptyIdErr as ClavisGatewayError).code).toBe('invalid_approval_response');

    let callCount = 0;
    const unknownStatusClient = new ClavisGatewayClient({
      baseUrl: 'https://clavis.example.com',
      token,
      sleep: async () => {},
      stderr: () => {},
      pollIntervalMs: 10,
      approvalTimeoutMs: 5_000,
      fetchImpl: vi.fn(async () => {
        callCount += 1;
        if (callCount === 1) {
          return new Response(
            JSON.stringify({
              outcome: 'pending_approval',
              approval: {
                id: 'appr_unknown_1',
                service: 'openai',
                status: 'pending',
                expiresAt: new Date(Date.now() + 60_000).toISOString(),
              },
            }),
            { status: 202, headers: { 'content-type': 'application/json' } },
          );
        }
        return new Response(
          JSON.stringify({
            approval: {
              id: 'appr_unknown_1',
              service: 'openai',
              status: 'unexpected_state',
              expiresAt: new Date(Date.now() + 60_000).toISOString(),
            },
          }),
          { status: 200, headers: { 'content-type': 'application/json' } },
        );
      }) as unknown as typeof fetch,
    });

    const statusErr = await unknownStatusClient
      .leaseSecret({ service: 'openai', waitForApproval: true })
      .catch((e: unknown) => e);
    expect(statusErr).toBeInstanceOf(ClavisGatewayError);
    expect((statusErr as ClavisGatewayError).code).toBe('invalid_approval_response');
  });
});
