import { describe, expect, it } from 'vitest';
import {
  MCP_REDACTION_MARKER,
  actionableHintForDoError,
  buildActionableRpcError,
  findForbiddenMcpHeader,
  formatBoundedMcpToolResult,
  formatSanitizedMcpError,
  isValidJsonRpcId,
  isWithinJsonDepth,
  readBoundedJsonBody,
  scrubMcpText,
  utf8ByteLength,
  validateMailManageArgs,
} from '../src/lib/mcp-contract';

describe('mcp-contract boundary & adversarial invariants', () => {
  it('enforces exact JSON depth boundaries for nested objects and arrays', () => {
    let nested: unknown = 'leaf';
    for (let i = 0; i < 4; i += 1) nested = { a: nested };
    expect(isWithinJsonDepth(nested, 4)).toBe(true);
    expect(isWithinJsonDepth(nested, 3)).toBe(false);
    expect(isWithinJsonDepth([[[1]]], 3)).toBe(true);
    expect(isWithinJsonDepth([[[1]]], 2)).toBe(false);
    expect(isWithinJsonDepth({}, -1)).toBe(false);
  });

  it('validates JSON-RPC IDs strictly', () => {
    for (const valid of [undefined, null, 'req-1', 0, 42, -7]) {
      expect(isValidJsonRpcId(valid)).toBe(true);
    }
    for (const invalid of [Number.NaN, Number.POSITIVE_INFINITY, Number.NEGATIVE_INFINITY, true, {}, []]) {
      expect(isValidJsonRpcId(invalid)).toBe(false);
    }
  });

  it('enforces readBoundedJsonBody content-length, streaming overflow, depth, and malformed JSON', async () => {
    const oversizedHeader = new Request('https://clavis.internal/mcp', {
      method: 'POST',
      headers: { 'content-length': '999999' },
      body: '{"ok":true}',
    });
    expect(await readBoundedJsonBody(oversizedHeader, 64)).toEqual({ ok: false, reason: 'too_large' });

    const stream = new ReadableStream<Uint8Array>({
      start(controller) {
        controller.enqueue(new TextEncoder().encode('{"a":"' + 'x'.repeat(40)));
        controller.enqueue(new TextEncoder().encode('y'.repeat(40) + '"}'));
        controller.close();
      },
    });
    const streamReq = new Request('https://clavis.internal/mcp', {
      method: 'POST',
      body: stream,
      duplex: 'half',
    } as RequestInit);
    expect(await readBoundedJsonBody(streamReq, 50)).toEqual({ ok: false, reason: 'too_large' });

    let deep: unknown = 1;
    for (let i = 0; i < 34; i += 1) deep = [deep];
    const deepReq = new Request('https://clavis.internal/mcp', {
      method: 'POST',
      body: JSON.stringify(deep),
    });
    expect(await readBoundedJsonBody(deepReq, 4096)).toEqual({ ok: false, reason: 'too_deep' });

    const badJsonReq = new Request('https://clavis.internal/mcp', {
      method: 'POST',
      body: '{invalid',
    });
    expect(await readBoundedJsonBody(badJsonReq, 1024)).toEqual({ ok: false, reason: 'invalid_json' });

    const validReq = new Request('https://clavis.internal/mcp', {
      method: 'POST',
      headers: { 'content-length': 'NaN' },
      body: '{"jsonrpc":"2.0","id":1}',
    });
    expect(await readBoundedJsonBody(validReq, 1024)).toEqual({
      ok: true,
      value: { jsonrpc: '2.0', id: 1 },
    });
  });

  it('scrubs Clavis tokens, headers, overlapping & JSON-escaped extraSecrets without leaking suffixes', () => {
    const clvTok = ['clv', '_ag_', '1234567890abcdef'].join('');
    const authHdr = ['Author', 'ization: ', 'Bea', 'rer ', 'hdrVal987654321'].join('');
    const input = `token=${clvTok} ${authHdr} x-api-key: keyValue987654321 raw=secret-token-123 short=12345`;
    const scrubbed = scrubMcpText(input, ['', '12345', 'secret', 'secret-token-123']);
    expect(scrubbed).not.toContain(clvTok);
    expect(scrubbed).not.toContain('hdrVal987654321');
    expect(scrubbed).not.toContain('keyValue987654321');
    expect(scrubbed).not.toContain('secret-token-123');
    expect(scrubbed).not.toContain('-token-123');
    expect(scrubbed).toContain('short=12345');
    expect(scrubbed).toContain(MCP_REDACTION_MARKER);

    const errOut = formatSanitizedMcpError(new Error('x'.repeat(700) + [' ', 'clvs', '_abcdefgh1234'].join('')));
    expect(errOut.errorMessage.length).toBeLessThanOrEqual(512);
    expect(errOut.errorMessage).not.toContain(['clvs', '_abcdefgh1234'].join(''));
  });

  it('detects forbidden headers case-insensitively and validates mail manage arguments', () => {
    expect(findForbiddenMcpHeader({ '  X-API-Key  ': 'abc' })).toBe('x-api-key');
    expect(findForbiddenMcpHeader({ 'Content-Type': 'application/json' })).toBeNull();

    const validUuid = '11111111-1111-4111-8111-111111111111';
    expect(validateMailManageArgs(1, { action: 'bad' })?.error.data.field).toBe('action');
    expect(validateMailManageArgs(1, { action: 'archive', identityId: 'bad' })?.error.data.field).toBe('identityId');
    expect(validateMailManageArgs(1, { action: 'archive', identityId: validUuid })?.error.data.field).toBe('messageId');
    expect(validateMailManageArgs(1, { action: 'pause_alias', identityId: validUuid })).toBeNull();
    expect(validateMailManageArgs(1, { action: 'archive', identityId: validUuid, messageId: validUuid })).toBeNull();

    expect(actionableHintForDoError('approval_not_found', 200)).toContain('UUID');
    expect(buildActionableRpcError(undefined, -32600, { category: 'parse', summary: 'Bad', hint: 'Fix' }).id).toBeNull();
  });

  it('strictly bounds formatBoundedMcpToolResult bytes even with huge summary and 4-byte emoji surrogates', () => {
    const payload = {
      ok: false,
      outcome: 'refused',
      service: 'a'.repeat(300),
      toolName: 'b'.repeat(300),
      refusalReason: '😀'.repeat(200),
      error: '🚀'.repeat(200),
      body: '🔥'.repeat(500) + [' ', 'clv', '_sec_superval999'].join(''),
    };
    const result = formatBoundedMcpToolResult(payload, { maxBytes: 512 });
    expect(utf8ByteLength(result)).toBeLessThanOrEqual(512);
    expect(result).not.toContain(['clv', '_sec_superval999'].join(''));
    const parsed = JSON.parse(result) as { truncated: boolean; preview: string };
    expect(parsed.truncated).toBe(true);
    if (parsed.preview.length > 0) {
      const lastCode = parsed.preview.charCodeAt(parsed.preview.length - 1);
      expect(lastCode < 0xd800 || lastCode > 0xdbff).toBe(true);
    }
  });
});
