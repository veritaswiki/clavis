import { MCP_TOOLS } from '@clavis/shared';
import type { AgentPrincipal } from '../durable/gateway';
import { formatBoundedMcpToolResult, type ActionableErrorSpec } from './mcp-contract';

export type RpcId = string | number | null | undefined;
export type RpcHttpStatus = 400 | 401 | 403 | 404 | 413 | 500;
export type RpcErrorSpec = Omit<ActionableErrorSpec, 'extraSecrets'>;
export type McpJsonReply = { body: unknown; status: 200 | RpcHttpStatus };
export type JsonRpcRequest = {
  jsonrpc?: string;
  id?: string | number | null;
  method?: string;
  params?: Record<string, unknown>;
};

export const MCP_PROTOCOL_VERSION = '2025-03-26';

const CAPABILITY_HIDDEN_TOOLS = new Set<string>([MCP_TOOLS.mailRead, MCP_TOOLS.mailDraft, MCP_TOOLS.mailManage]);

const toolSchema = (properties: Record<string, unknown>, required?: string[]) => ({
  type: 'object',
  properties,
  ...(required ? { required } : {}),
  additionalProperties: false,
});

export const MCP_TOOL_CATALOG = [
  {
    name: MCP_TOOLS.listServices,
    description: 'List services managed by Clavis that this AI connection may access (returns masked fingerprints only, never plaintext keys).',
    inputSchema: toolSchema({}),
  },
  {
    name: MCP_TOOLS.httpRequest,
    description: 'Call an upstream HTTPS API through the Clavis 4-step custody pipeline. Clavis checks semantic permissions & daily limits, injects the real key at the Cloudflare edge, scrubs secrets from the response, and records an immutable audit entry.',
    inputSchema: toolSchema(
      {
        service: { type: 'string', description: 'Service name, e.g. OpenAI, GitHub, Cloudflare' },
        credentialId: { type: 'string', description: 'Optional specific credential UUID' },
        method: { type: 'string', enum: ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD'], default: 'GET' },
        url: { type: 'string', description: 'Target upstream HTTPS URL inside the service whitelist' },
        headers: { type: 'object', additionalProperties: { type: 'string' } },
        body: { type: 'string', description: 'Optional request body string' },
        approvalId: { type: 'string', description: 'Optional approval UUID after Touch ID / Face ID confirmation' },
        costEstimateUsd: { type: 'number', description: 'Optional estimated USD cost for quota ledger' },
      },
      ['url'],
    ),
  },
  {
    name: MCP_TOOLS.probeService,
    description: 'Run a plaintext-free connectivity probe (proxy_only) against a managed service to check reachability and auth health without exposing secrets.',
    inputSchema: toolSchema({ service: { type: 'string' }, credentialId: { type: 'string' }, url: { type: 'string' } }),
  },
  {
    name: MCP_TOOLS.mailRead,
    description: 'Read Clavis mail identities or sanitized inbound messages for an identity (requires Mail Read tier or higher).',
    inputSchema: toolSchema({
      identityId: { type: 'string', description: 'Optional identity UUID; omit to list identities' },
      limit: { type: 'number', description: 'Max messages to return (1-20)' },
    }),
  },
  {
    name: MCP_TOOLS.mailDraft,
    description: 'Create a mail draft under the Mail connector (requires Mail Draft tier or higher).',
    inputSchema: toolSchema(
      { identityId: { type: 'string' }, toAddress: { type: 'string' }, subject: { type: 'string' }, body: { type: 'string' } },
      ['identityId', 'toAddress', 'subject'],
    ),
  },
  {
    name: MCP_TOOLS.mailManage,
    description: 'Manage Clavis messages and alias delivery status (mark_read, archive, unarchive, delete, pause_alias, resume_alias; requires Mail Manage tier or higher).',
    inputSchema: toolSchema(
      {
        action: { type: 'string', enum: ['mark_read', 'archive', 'unarchive', 'delete', 'pause_alias', 'resume_alias'] },
        identityId: { type: 'string', description: 'Target identity UUID' },
        messageId: { type: 'string', description: 'Target message UUID (required for mark_read, archive, unarchive, delete)' },
      },
      ['action', 'identityId'],
    ),
  },
  {
    name: MCP_TOOLS.checkApproval,
    description: 'Check the status of an async Touch ID / Face ID approval request without blocking the terminal.',
    inputSchema: toolSchema({ approvalId: { type: 'string' } }, ['approvalId']),
  },
];

export function visibleToolsForPrincipal(principal: AgentPrincipal) {
  return principal.kind === 'capability'
    ? MCP_TOOL_CATALOG.filter((t) => !CAPABILITY_HIDDEN_TOOLS.has(t.name))
    : MCP_TOOL_CATALOG;
}

export function rpcOk(id: RpcId, result: unknown) {
  return { jsonrpc: '2.0', id: id ?? null, result };
}

export function mcpTextResult(
  id: RpcId,
  payload: unknown,
  isError: boolean,
  extraSecrets: readonly string[],
): McpJsonReply {
  return {
    status: 200,
    body: rpcOk(id, {
      content: [{ type: 'text', text: formatBoundedMcpToolResult(payload, { extraSecrets }) }],
      isError,
    }),
  };
}

export function mailToolResult(
  id: RpcId,
  out: { status: number; data?: unknown; error?: string; auditId?: string; stoppedForToday?: boolean },
  dataKey: 'data' | 'draft' | 'result',
  extraSecrets: readonly string[],
): McpJsonReply {
  return mcpTextResult(
    id,
    out.status === 200
      ? { ok: true, [dataKey]: out.data, auditId: out.auditId }
      : { ok: false, error: out.error, stoppedForToday: out.stoppedForToday, auditId: out.auditId },
    out.status !== 200,
    extraSecrets,
  );
}
