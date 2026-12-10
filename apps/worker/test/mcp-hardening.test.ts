import { describe, expect, it } from 'vitest';
import { MCP_TOOLS } from '@clavis/shared';
import type { AgentPrincipal } from '../src/durable/gateway';
import { MCP_TOOL_CATALOG, visibleToolsForPrincipal } from '../src/lib/mcp-catalog';
import { mcpRoutes } from '../src/routes/mcp';
import { env } from './helpers';

describe('mcp routes adversarial boundary checks', () => {
  it('returns discovery metadata on GET / without requiring authentication', async () => {
    const res = await mcpRoutes.fetch(new Request('https://clavis.example.com/'), env);
    expect(res.status).toBe(200);
    const body = (await res.json()) as { name: string; protocol: string; noKeysInAi: boolean };
    expect(body.name).toBe('clavis-gateway');
    expect(body.protocol).toBe('mcp-streamable-http');
    expect(body.noKeysInAi).toBe(true);
  });

  it('rejects unauthenticated POST / with 401 and sets strict security headers', async () => {
    const res = await mcpRoutes.fetch(
      new Request('https://clavis.example.com/', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'ping' }),
      }),
      env,
    );
    expect(res.status).toBe(401);
    expect(res.headers.get('Cache-Control')).toBe('no-store');
    expect(res.headers.get('X-Content-Type-Options')).toBe('nosniff');
    const body = (await res.json()) as { error: { code: number; data: { category: string } } };
    expect(body.error.code).toBe(-32001);
    expect(body.error.data.category).toBe('auth');
  });

  it('hides mail tools from capability principals while exposing full catalog to agent principals', () => {
    const capPrincipal = { id: 'cap-1', kind: 'capability', status: 'active' } as unknown as AgentPrincipal;
    const agentPrincipal = { id: 'ag-1', kind: 'agent', status: 'active' } as unknown as AgentPrincipal;

    const capNames = visibleToolsForPrincipal(capPrincipal).map((t) => t.name);
    const agentNames = visibleToolsForPrincipal(agentPrincipal).map((t) => t.name);

    expect(agentNames.length).toBe(MCP_TOOL_CATALOG.length);
    expect(capNames).not.toContain(MCP_TOOLS.mailRead);
    expect(capNames).not.toContain(MCP_TOOLS.mailDraft);
    expect(capNames).not.toContain(MCP_TOOLS.mailManage);
    expect(capNames).toContain(MCP_TOOLS.listServices);
    expect(capNames).toContain(MCP_TOOLS.httpRequest);
    expect(capNames).toContain(MCP_TOOLS.probeService);
    expect(capNames).toContain(MCP_TOOLS.checkApproval);
  });
});
