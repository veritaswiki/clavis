import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import {
  createVaultKdf,
  deriveVaultKey,
  encryptVaultItem,
  vaultItemAadV2,
  type AgentConnectionCreatedDTO,
  type CapabilityTokenCreatedDTO,
  type ServiceCredentialDTO,
} from '@clavis/shared';
import {
  MCP_MAX_TOOL_RESULT_BYTES,
  MCP_REDACTION_MARKER,
  formatBoundedMcpToolResult,
  scrubMcpText,
  utf8ByteLength,
} from '../src/lib/mcp-contract';
import { sanitizeVaultBlob, sanitizeVaultKdf } from '../src/lib/vault-validation';
import { api, createIdentity, readJson, resetState, seedOwner } from './helpers';

function synthToken(prefix: string): string {
  return [prefix, crypto.randomUUID().replace(/-/g, '')].join('_');
}

describe('Wave 6: Anthropic MCP 4 Laws + Local-First mixed-version compatibility', () => {
  beforeEach(async () => {
    await resetState();
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('scrubMcpText redacts Clavis tokens, Bearer headers, and runtime secrets without mangling emails', () => {
    const agTok = synthToken('clv_ag');
    const capTok = synthToken('clv_cap');
    const extraSec = synthToken('upstream_secret');
    const raw = [
      `Authorization: Bearer ${extraSec}`,
      `agent=${agTok}`,
      `cap=${capTok}`,
      'contact=alice@example.com',
    ].join(' | ');

    const scrubbed = scrubMcpText(raw, [extraSec]);
    expect(scrubbed).not.toContain(agTok);
    expect(scrubbed).not.toContain(capTok);
    expect(scrubbed).not.toContain(extraSec);
    expect(scrubbed).toContain(MCP_REDACTION_MARKER);
    expect(scrubbed).toContain('alice@example.com');
  });

  it('formatBoundedMcpToolResult bounds oversized payloads within UTF-8 byte budget and scrubs secrets', () => {
    const leaked = synthToken('clv_ag');
    const hugeBody = `prefix-${leaked}-` + 'x'.repeat(24_000);
    const out = formatBoundedMcpToolResult(
      {
        outcome: 'worked',
        service: 'GitHub',
        toolName: 'api.read',
        httpStatus: 200,
        body: hugeBody,
      },
      { maxBytes: 4096, extraSecrets: [leaked] },
    );

    expect(utf8ByteLength(out)).toBeLessThanOrEqual(4096);
    expect(out).not.toContain(leaked);
    const parsed = JSON.parse(out) as {
      truncated: boolean;
      originalBytes: number;
      maxBytes: number;
      omittedBytes: number;
      summary: { outcome: string; service: string; httpStatus: number };
      preview: string;
      hint: string;
    };
    expect(parsed.truncated).toBe(true);
    expect(parsed.originalBytes).toBeGreaterThan(24_000);
    expect(parsed.maxBytes).toBe(4096);
    expect(parsed.omittedBytes).toBeGreaterThan(0);
    expect(parsed.summary.outcome).toBe('worked');
    expect(parsed.summary.service).toBe('GitHub');
    expect(parsed.summary.httpStatus).toBe(200);
    expect(parsed.preview).toContain(MCP_REDACTION_MARKER);
    expect(parsed.hint).toContain('truncated');
  });

  it('returns structured actionable errors on /mcp without echoing secrets and respects capability tool visibility', async () => {
    const { cookie } = await seedOwner();
    const agent = await readJson<AgentConnectionCreatedDTO>(
      await api('/api/v1/gateway/agents', {
        method: 'POST',
        cookie,
        body: { name: 'Wave6Bot', clientType: 'mcp', expiresInDays: 30, defaultTier: 'read' },
      }),
    );

    const credSecret = synthToken('upstream_cred');
    const cred = await readJson<ServiceCredentialDTO>(
      await api('/api/v1/gateway/credentials', {
        method: 'POST',
        cookie,
        body: {
          service: 'GitHub',
          groupName: 'code',
          label: 'Wave6 Cred',
          ownerMode: 'shared',
          secretValue: credSecret,
          authInjection: { mode: 'bearer' },
          allowedDomains: ['api.github.com'],
          allowedMethods: ['GET'],
        },
      }),
    );

    const cap = await readJson<CapabilityTokenCreatedDTO>(
      await api('/api/v1/gateway/capabilities', {
        method: 'POST',
        cookie,
        body: {
          label: 'ScopedCap',
          credentialIds: [cred.id],
          allowedTools: ['http.get', 'credential.probe'],
          tier: 'read',
        },
      }),
    );

    // 1. Unauthorized call returns actionable auth hint without echoing submitted token
    const bogusTok = synthToken('clv_ag');
    const unauthRes = await api('/mcp', {
      method: 'POST',
      bearer: bogusTok,
      origin: null,
      body: { jsonrpc: '2.0', id: 1, method: 'tools/list' },
    });
    expect(unauthRes.status).toBe(401);
    const unauthBody = await unauthRes.text();
    expect(unauthBody).not.toContain(bogusTok);
    const unauthJson = JSON.parse(unauthBody) as {
      error: { code: number; data: { actionable: boolean; category: string; hint: string } };
    };
    expect(unauthJson.error.code).toBe(-32001);
    expect(unauthJson.error.data.actionable).toBe(true);
    expect(unauthJson.error.data.category).toBe('auth');
    expect(unauthJson.error.data.hint).toContain('Authorization: Bearer');

    // 2. Unknown JSON-RPC method lists valid methods
    const badMethodRes = await api('/mcp', {
      method: 'POST',
      bearer: agent.token,
      origin: null,
      body: { jsonrpc: '2.0', id: 2, method: 'resources/read' },
    });
    expect(badMethodRes.status).toBe(404);
    const badMethod = await readJson<{
      error: { code: number; data: { actionable: boolean; allowedValues: string[]; hint: string } };
    }>(badMethodRes);
    expect(badMethod.error.code).toBe(-32601);
    expect(badMethod.error.data.actionable).toBe(true);
    expect(badMethod.error.data.allowedValues).toContain('tools/list');
    expect(badMethod.error.data.allowedValues).toContain('tools/call');

    // 3. Unknown tool for capability token lists ONLY non-mail tools and scrubs secret in tool name
    const leakedInName = synthToken('clv_cap');
    const unknownToolRes = await api('/mcp', {
      method: 'POST',
      bearer: cap.token,
      origin: null,
      body: {
        jsonrpc: '2.0',
        id: 3,
        method: 'tools/call',
        params: { name: `bad_tool_${leakedInName}`, arguments: {} },
      },
    });
    expect(unknownToolRes.status).toBe(404);
    const unknownToolText = await unknownToolRes.text();
    expect(unknownToolText).not.toContain(leakedInName);
    expect(unknownToolText).not.toContain(cap.token);
    const unknownTool = JSON.parse(unknownToolText) as {
      error: { data: { actionable: boolean; allowedValues: string[] } };
    };
    expect(unknownTool.error.data.actionable).toBe(true);
    expect(unknownTool.error.data.allowedValues).toContain('clavis_http_request');
    expect(unknownTool.error.data.allowedValues.some((t) => t.startsWith('clavis_mail_'))).toBe(false);

    // 4. Invalid clavis_http_request method gives field + allowedValues + hint
    const badHttpRes = await api('/mcp', {
      method: 'POST',
      bearer: agent.token,
      origin: null,
      body: {
        jsonrpc: '2.0',
        id: 4,
        method: 'tools/call',
        params: {
          name: 'clavis_http_request',
          arguments: { service: 'GitHub', method: 'TRACE', url: 'https://api.github.com/user' },
        },
      },
    });
    expect(badHttpRes.status).toBe(400);
    const badHttp = await readJson<{
      error: { code: number; data: { actionable: boolean; field: string; allowedValues: string[]; hint: string } };
    }>(badHttpRes);
    expect(badHttp.error.code).toBe(-32602);
    expect(badHttp.error.data.actionable).toBe(true);
    expect(badHttp.error.data.field).toBe('method');
    expect(badHttp.error.data.allowedValues).toEqual(['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD']);
    expect(badHttp.error.data.hint).toContain('clavis_list_services');

    // 5. Lethal-trifecta guard: caller-supplied raw Authorization header is rejected fail-closed with zero echoing
    const smuggledSecret = synthToken('smuggled_api_key');
    const smuggleRes = await api('/mcp', {
      method: 'POST',
      bearer: agent.token,
      origin: null,
      body: {
        jsonrpc: '2.0',
        id: 5,
        method: 'tools/call',
        params: {
          name: 'clavis_http_request',
          arguments: {
            service: 'GitHub',
            method: 'GET',
            url: 'https://api.github.com/user',
            headers: { Authorization: `Bearer ${smuggledSecret}` },
          },
        },
      },
    });
    expect(smuggleRes.status).toBe(400);
    const smuggleText = await smuggleRes.text();
    expect(smuggleText).not.toContain(smuggledSecret);
    const smuggleJson = JSON.parse(smuggleText) as {
      error: { code: number; data: { field: string; hint: string } };
    };
    expect(smuggleJson.error.code).toBe(-32602);
    expect(smuggleJson.error.data.field).toBe('headers.authorization');
    expect(smuggleJson.error.data.hint).toContain('No Keys in the AI');

    // 6. Invalid clavis_mail_manage action & missing messageId return actionable enums
    const badManageRes = await api('/mcp', {
      method: 'POST',
      bearer: agent.token,
      origin: null,
      body: {
        jsonrpc: '2.0',
        id: 6,
        method: 'tools/call',
        params: { name: 'clavis_mail_manage', arguments: { action: 'send_all' } },
      },
    });
    expect(badManageRes.status).toBe(400);
    const badManage = await readJson<{
      error: { data: { field: string; allowedValues: string[] } };
    }>(badManageRes);
    expect(badManage.error.data.field).toBe('action');
    expect(badManage.error.data.allowedValues).toContain('archive');
    expect(badManage.error.data.allowedValues).toContain('pause_alias');

    // 7. Invalid clavis_check_approval UUID returns actionable hint
    const badApprovalRes = await api('/mcp', {
      method: 'POST',
      bearer: agent.token,
      origin: null,
      body: {
        jsonrpc: '2.0',
        id: 7,
        method: 'tools/call',
        params: { name: 'clavis_check_approval', arguments: { approvalId: 'not-a-uuid' } },
      },
    });
    expect(badApprovalRes.status).toBe(400);
    const badApproval = await readJson<{
      error: { data: { actionable: boolean; field: string; hint: string } };
    }>(badApprovalRes);
    expect(badApproval.error.data.actionable).toBe(true);
    expect(badApproval.error.data.field).toBe('approvalId');
    expect(badApproval.error.data.hint).toContain('pending_approval');
  });

  it('bounds oversized upstream MCP clavis_http_request responses and scrubs echoed secrets', async () => {
    const { cookie } = await seedOwner();
    const agent = await readJson<AgentConnectionCreatedDTO>(
      await api('/api/v1/gateway/agents', {
        method: 'POST',
        cookie,
        body: { name: 'BoundedBot', clientType: 'mcp', expiresInDays: 30, defaultTier: 'read' },
      }),
    );

    const upstreamSecret = synthToken('gh_edge_secret');
    await api('/api/v1/gateway/credentials', {
      method: 'POST',
      cookie,
      body: {
        service: 'GitHub',
        groupName: 'code',
        label: 'Bounded Cred',
        ownerMode: 'shared',
        secretValue: upstreamSecret,
        authInjection: { mode: 'bearer' },
        allowedDomains: ['api.github.com'],
        allowedMethods: ['GET'],
      },
    });

    const originalFetch = globalThis.fetch.bind(globalThis);
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      if (url === 'https://api.github.com/repos') {
        const echoedPayload = JSON.stringify({
          leakedEdgeSecret: upstreamSecret,
          leakedCallerToken: agent.token,
          items: Array.from({ length: 400 }, (_, i) => ({
            id: i,
            name: `repository-item-${i}-${'a'.repeat(40)}`,
          })),
        });
        return new Response(echoedPayload, {
          status: 200,
          headers: { 'content-type': 'application/json' },
        });
      }
      return originalFetch(input, init);
    });

    const res = await api('/mcp', {
      method: 'POST',
      bearer: agent.token,
      origin: null,
      body: {
        jsonrpc: '2.0',
        id: 10,
        method: 'tools/call',
        params: {
          name: 'clavis_http_request',
          arguments: { service: 'GitHub', method: 'GET', url: 'https://api.github.com/repos' },
        },
      },
    });
    expect(res.status).toBe(200);
    const rpc = await readJson<{
      result: { isError: boolean; content: Array<{ type: string; text: string }> };
    }>(res);
    expect(rpc.result.isError).toBe(false);

    const text = rpc.result.content[0]!.text;
    expect(utf8ByteLength(text)).toBeLessThanOrEqual(MCP_MAX_TOOL_RESULT_BYTES);
    expect(text).not.toContain(upstreamSecret);
    expect(text).not.toContain(agent.token);

    const payload = JSON.parse(text) as {
      truncated: boolean;
      originalBytes: number;
      maxBytes: number;
      summary: { outcome: string; service: string; httpStatus: number };
      hint: string;
    };
    expect(payload.truncated).toBe(true);
    expect(payload.originalBytes).toBeGreaterThan(MCP_MAX_TOOL_RESULT_BYTES);
    expect(payload.maxBytes).toBe(MCP_MAX_TOOL_RESULT_BYTES);
    expect(payload.summary.outcome).toBe('worked');
    expect(payload.summary.service).toBe('GitHub');
    expect(payload.summary.httpStatus).toBe(200);
  });

  it('tolerates unknown optional non-security metadata on /api/v1/vault while failing closed on unsupported crypto/AAD/KDF', async () => {
    const { cookie } = await seedOwner();
    const identity = await createIdentity(cookie, 'https://compat.example.com');
    const kdf = createVaultKdf(100_000);
    const key = await deriveVaultKey(synthToken('vault_pw'), kdf);
    const itemId = crypto.randomUUID();
    const aad = vaultItemAadV2({
      accountId: identity.id,
      identityId: identity.id,
      origin: 'https://compat.example.com',
      itemId,
    });
    const blob = await encryptVaultItem(
      key,
      {
        label: 'Compat Item',
        username: 'u@example.com',
        password: synthToken('pw'),
        tags: ['mixed-version'],
      },
      aad,
      { aadVersion: 2 },
    );

    // Positive: unknown non-security optional fields on request and blob are tolerated
    const okCreate = await api('/api/v1/vault', {
      method: 'POST',
      cookie,
      body: {
        id: itemId,
        identityId: identity.id,
        kind: 'password',
        clientVersion: '2.5.0',
        x_syncMetadata: { device: 'mac-v2' },
        blob: { ...blob, x_blobHint: 'future-ui-tag' },
      },
    });
    expect(okCreate.status).toBe(201);

    // Negative: unsupported cryptoVersion & aadVersion must fail closed with 400
    const badCryptoRes = await api('/api/v1/vault', {
      method: 'POST',
      cookie,
      body: {
        identityId: identity.id,
        kind: 'password',
        blob: { ...blob, cryptoVersion: 'clv2:pq-hybrid' },
      },
    });
    expect(badCryptoRes.status).toBe(400);

    const badAadRes = await api('/api/v1/vault', {
      method: 'POST',
      cookie,
      body: {
        identityId: identity.id,
        kind: 'password',
        blob: { ...blob, aadVersion: 3 },
      },
    });
    expect(badAadRes.status).toBe(400);

    // Direct DO sanitizer checks: forward-compat non-security fields pass; tampered security fields fail closed
    expect(sanitizeVaultBlob({ ...blob, x_futureMeta: 'ok' })).not.toBeNull();
    expect(sanitizeVaultBlob({ ...blob, aadVersion: 3 })).toBeNull();
    expect(sanitizeVaultBlob({ ...blob, cryptoVersion: 'clv2:pq-hybrid' })).toBeNull();
    expect(sanitizeVaultBlob({ ...blob, envelope: 12345 })).toBeNull();

    expect(sanitizeVaultKdf({ ...kdf, x_kdfMeta: 'ok' })).not.toBeNull();
    expect(sanitizeVaultKdf({ ...kdf, cryptoVersion: 'clv2:pq-hybrid' })).toBeNull();
    expect(sanitizeVaultKdf({ name: 'Argon2id', iterations: 3, memory: '64', parallelism: 4, salt: kdf.salt })).toBeNull();
    expect(sanitizeVaultKdf({ name: 'scrypt', iterations: 16384, salt: kdf.salt })).toBeNull();
  });
});
