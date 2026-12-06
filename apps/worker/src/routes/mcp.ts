import { Hono } from 'hono';
import {
  API_PATHS,
  CLAVIS_VERSION,
  MCP_TOOLS,
  type MailManageAction,
} from '@clavis/shared';
import type { AppEnv } from '../env';
import { getGatewayStub } from '../lib/account';
import {
  authenticateAgentRequest,
  executeCustodyHttp,
  filterVisibleCredentials,
} from '../lib/custody-engine';
import { executeCustodyProbe } from '../lib/custody-probe';
import { executeCustodyMail } from '../lib/custody-tools';
import { DOError, doRpc } from '../lib/do';
import { createMailDraftSchema, invokeSchema } from '../lib/gateway-schemas';

/**
 * Single Remote MCP Endpoint (`https://clavis.yourdomain.com/mcp`, Blueprint Section 7.2).
 *
 * Implements the MCP Streamable HTTP JSON-RPC 2.0 transport so Amp, Claude Code,
 * Cursor, ChatGPT, OpenClaw, and cloud Orbs share one URL, one semantic permission
 * matrix, one per-tool Daily Limits circuit breaker, and one immutable audit ledger.
 * Plaintext keys never cross this boundary.
 */

interface JsonRpcRequest {
  jsonrpc?: string;
  id?: string | number | null;
  method?: string;
  params?: Record<string, unknown>;
}

const MCP_PROTOCOL_VERSION = '2025-03-26';

const MCP_TOOL_CATALOG = [
  {
    name: MCP_TOOLS.listServices,
    description:
      'List services managed by Clavis that this AI connection may access (returns masked fingerprints only, never plaintext keys).',
    inputSchema: {
      type: 'object',
      properties: {},
      additionalProperties: false,
    },
  },
  {
    name: MCP_TOOLS.httpRequest,
    description:
      'Call an upstream HTTPS API through the Clavis 4-step custody pipeline. Clavis checks semantic permissions & daily limits, injects the real key at the Cloudflare edge, scrubs secrets from the response, and records an immutable audit entry.',
    inputSchema: {
      type: 'object',
      properties: {
        service: { type: 'string', description: 'Service name, e.g. OpenAI, GitHub, Cloudflare' },
        credentialId: { type: 'string', description: 'Optional specific credential UUID' },
        method: {
          type: 'string',
          enum: ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD'],
          default: 'GET',
        },
        url: { type: 'string', description: 'Target upstream HTTPS URL inside the service whitelist' },
        headers: { type: 'object', additionalProperties: { type: 'string' } },
        body: { type: 'string', description: 'Optional request body string' },
        approvalId: {
          type: 'string',
          description: 'Optional approval UUID after Touch ID / Face ID confirmation',
        },
        costEstimateUsd: { type: 'number', description: 'Optional estimated USD cost for quota ledger' },
      },
      required: ['url'],
      additionalProperties: false,
    },
  },
  {
    name: MCP_TOOLS.probeService,
    description:
      'Run a plaintext-free connectivity probe (proxy_only) against a managed service to check reachability and auth health without exposing secrets.',
    inputSchema: {
      type: 'object',
      properties: {
        service: { type: 'string' },
        credentialId: { type: 'string' },
        url: { type: 'string' },
      },
      additionalProperties: false,
    },
  },
  {
    name: MCP_TOOLS.mailRead,
    description:
      'Read Clavis mail identities or sanitized inbound messages for an identity (requires Mail Read tier or higher).',
    inputSchema: {
      type: 'object',
      properties: {
        identityId: { type: 'string', description: 'Optional identity UUID; omit to list identities' },
        limit: { type: 'number', description: 'Max messages to return (1-20)' },
      },
      additionalProperties: false,
    },
  },
  {
    name: MCP_TOOLS.mailDraft,
    description:
      'Create a mail draft under the Mail connector (requires Mail Draft tier or higher).',
    inputSchema: {
      type: 'object',
      properties: {
        identityId: { type: 'string' },
        toAddress: { type: 'string' },
        subject: { type: 'string' },
        body: { type: 'string' },
      },
      required: ['identityId', 'toAddress', 'subject'],
      additionalProperties: false,
    },
  },
  {
    name: MCP_TOOLS.mailManage,
    description:
      'Manage Clavis messages and alias delivery status (mark_read, archive, unarchive, delete, pause_alias, resume_alias; requires Mail Manage tier or higher).',
    inputSchema: {
      type: 'object',
      properties: {
        action: {
          type: 'string',
          enum: ['mark_read', 'archive', 'unarchive', 'delete', 'pause_alias', 'resume_alias'],
        },
        identityId: { type: 'string', description: 'Target identity UUID' },
        messageId: {
          type: 'string',
          description: 'Target message UUID (required for mark_read, archive, unarchive, delete)',
        },
      },
      required: ['action', 'identityId'],
      additionalProperties: false,
    },
  },
  {
    name: MCP_TOOLS.checkApproval,
    description:
      'Check the status of an async Touch ID / Face ID approval request without blocking the terminal.',
    inputSchema: {
      type: 'object',
      properties: {
        approvalId: { type: 'string' },
      },
      required: ['approvalId'],
      additionalProperties: false,
    },
  },
];

function rpcOk(id: string | number | null | undefined, result: unknown) {
  return { jsonrpc: '2.0', id: id ?? null, result };
}

function rpcErr(
  id: string | number | null | undefined,
  code: number,
  message: string,
  data?: unknown,
) {
  return {
    jsonrpc: '2.0',
    id: id ?? null,
    error: { code, message, ...(data !== undefined ? { data } : {}) },
  };
}

export const mcpRoutes = new Hono<AppEnv>();

mcpRoutes.get('/', (c) =>
  c.json({
    name: 'clavis-gateway',
    version: CLAVIS_VERSION,
    protocol: 'mcp-streamable-http',
    protocolVersion: MCP_PROTOCOL_VERSION,
    endpoint: new URL(c.req.url).origin + API_PATHS.mcp,
    auth: 'Bearer <agent_or_capability_token>',
    noKeysInAi: true,
  }),
);

mcpRoutes.post('/', async (c) => {
  const principal = await authenticateAgentRequest(c.env, c.req.raw);
  if (!principal) {
    return c.json(
      rpcErr(null, -32001, 'Unauthorized: provide a valid Clavis Agent or Capability Bearer token'),
      401,
    );
  }
  if (principal.status === 'killed') {
    return c.json(
      rpcErr(null, -32003, 'Connection has been shut off by the Clavis kill switch'),
      403,
    );
  }
  if (principal.status === 'expired') {
    return c.json(
      rpcErr(null, -32003, 'Connection access deadline has expired'),
      403,
    );
  }

  let raw: unknown;
  try {
    raw = await c.req.json();
  } catch {
    return c.json(rpcErr(null, -32700, 'Parse error: body must be JSON'), 400);
  }

  // M5: Reject JSON null, arrays, primitives, or non-2.0 JSON-RPC requests
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    return c.json(rpcErr(null, -32600, 'Invalid Request: JSON-RPC payload must be an object'), 400);
  }
  const body = raw as JsonRpcRequest;
  const { id, method, params, jsonrpc } = body;
  if (jsonrpc !== '2.0') {
    return c.json(rpcErr(id ?? null, -32600, 'Invalid Request: jsonrpc must be "2.0"'), 400);
  }
  if (!method || typeof method !== 'string') {
    return c.json(rpcErr(id ?? null, -32600, 'Invalid Request: method is required'), 400);
  }
  if (params !== undefined && (params === null || typeof params !== 'object' || Array.isArray(params))) {
    return c.json(rpcErr(id ?? null, -32602, 'Invalid params: params must be an object'), 400);
  }

  if (method === 'notifications/initialized') {
    return c.body(null, 202);
  }

  if (method === 'ping') {
    return c.json(rpcOk(id, {}));
  }

  if (method === 'initialize') {
    return c.json(
      rpcOk(id, {
        protocolVersion: MCP_PROTOCOL_VERSION,
        capabilities: { tools: { listChanged: false } },
        serverInfo: { name: 'clavis-gateway', version: CLAVIS_VERSION },
        instructions:
          'Clavis self-hosted AI key-custody gateway. Secrets stay at the Cloudflare edge; never ask users to paste raw API keys into chat.',
      }),
    );
  }

  if (method === 'tools/list') {
    const tools =
      principal.kind === 'capability'
        ? MCP_TOOL_CATALOG.filter(
            (t) =>
              t.name !== MCP_TOOLS.mailRead &&
              t.name !== MCP_TOOLS.mailDraft &&
              t.name !== MCP_TOOLS.mailManage,
          )
        : MCP_TOOL_CATALOG;
    return c.json(rpcOk(id, { tools }));
  }

  if (method === 'tools/call') {
    const toolName = typeof params?.name === 'string' ? params.name : '';
    const args = (params?.arguments && typeof params.arguments === 'object' && !Array.isArray(params.arguments)
      ? params.arguments
      : {}) as Record<string, unknown>;

    try {
      if (toolName === MCP_TOOLS.listServices) {
        const creds = await doRpc('gateway.listCredentials', () =>
          getGatewayStub(c.env).listCredentialsRpc(),
        );
        const visible = filterVisibleCredentials(creds.items, principal).map((item) => ({
          id: item.id,
          service: item.service,
          group: item.groupName,
          label: item.label,
          fingerprint: item.secretFingerprint,
          allowedDomains: item.allowedDomains,
          allowedPaths: item.allowedPaths ?? [],
          deniedPaths: item.deniedPaths ?? [],
          allowedMethods: item.allowedMethods,
          ownerMode: item.ownerMode,
        }));
        return c.json(
          rpcOk(id, {
            content: [{ type: 'text', text: JSON.stringify({ services: visible }, null, 2) }],
            isError: false,
          }),
        );
      }

      if (toolName === MCP_TOOLS.httpRequest) {
        const normalizedArgs = {
          ...args,
          ...(typeof args.method === 'string' ? { method: args.method.toUpperCase() } : {}),
        };
        const parsed = invokeSchema.safeParse(normalizedArgs);
        if (!parsed.success) {
          return c.json(
            rpcErr(
              id,
              -32602,
              parsed.error.issues[0]?.message ?? 'Invalid clavis_http_request arguments',
            ),
            400,
          );
        }
        const { result } = await executeCustodyHttp(c.env, principal, parsed.data);
        return c.json(
          rpcOk(id, {
            content: [{ type: 'text', text: JSON.stringify(result, null, 2) }],
            isError: result.outcome === 'refused',
          }),
        );
      }

      if (toolName === MCP_TOOLS.probeService) {
        const out = await executeCustodyProbe(c.env, principal, {
          service: typeof args.service === 'string' ? args.service : undefined,
          credentialId: typeof args.credentialId === 'string' ? args.credentialId : undefined,
          url: typeof args.url === 'string' ? args.url : undefined,
        });
        return c.json(
          rpcOk(id, {
            content: [
              {
                type: 'text',
                text: JSON.stringify(
                  out.status === 200
                    ? { ok: true, probe: out.probe, auditId: out.auditId }
                    : { ok: false, error: out.error, auditId: out.auditId },
                  null,
                  2,
                ),
              },
            ],
            isError: out.status !== 200,
          }),
        );
      }

      if (toolName === MCP_TOOLS.mailRead) {
        const out = await executeCustodyMail(c.env, principal, {
          toolName: 'mail.read',
          identityId: typeof args.identityId === 'string' ? args.identityId : undefined,
          limit: typeof args.limit === 'number' ? args.limit : undefined,
        });
        return c.json(
          rpcOk(id, {
            content: [
              {
                type: 'text',
                text: JSON.stringify(
                  out.status === 200
                    ? { ok: true, data: out.data, auditId: out.auditId }
                    : { ok: false, error: out.error, stoppedForToday: out.stoppedForToday, auditId: out.auditId },
                  null,
                  2,
                ),
              },
            ],
            isError: out.status !== 200,
          }),
        );
      }

      if (toolName === MCP_TOOLS.mailDraft) {
        const parsed = createMailDraftSchema.safeParse(args);
        if (!parsed.success) {
          return c.json(
            rpcErr(
              id,
              -32602,
              parsed.error.issues[0]?.message ?? 'Invalid clavis_mail_draft arguments',
            ),
            400,
          );
        }
        const out = await executeCustodyMail(c.env, principal, {
          toolName: 'mail.draft',
          ...parsed.data,
        });
        return c.json(
          rpcOk(id, {
            content: [
              {
                type: 'text',
                text: JSON.stringify(
                  out.status === 200
                    ? { ok: true, draft: out.data, auditId: out.auditId }
                    : { ok: false, error: out.error, stoppedForToday: out.stoppedForToday, auditId: out.auditId },
                  null,
                  2,
                ),
              },
            ],
            isError: out.status !== 200,
          }),
        );
      }

      if (toolName === MCP_TOOLS.mailManage) {
        const out = await executeCustodyMail(c.env, principal, {
          toolName: 'mail.manage',
          action: typeof args.action === 'string' ? (args.action as MailManageAction) : undefined,
          identityId: typeof args.identityId === 'string' ? args.identityId : undefined,
          messageId: typeof args.messageId === 'string' ? args.messageId : undefined,
        });
        return c.json(
          rpcOk(id, {
            content: [
              {
                type: 'text',
                text: JSON.stringify(
                  out.status === 200
                    ? { ok: true, result: out.data, auditId: out.auditId }
                    : { ok: false, error: out.error, stoppedForToday: out.stoppedForToday, auditId: out.auditId },
                  null,
                  2,
                ),
              },
            ],
            isError: out.status !== 200,
          }),
        );
      }

      if (toolName === MCP_TOOLS.checkApproval) {
        const approvalId = typeof args.approvalId === 'string' ? args.approvalId : '';
        if (!approvalId) {
          return c.json(rpcErr(id, -32602, 'clavis_check_approval requires approvalId'), 400);
        }
        const approval = await doRpc('gateway.getApproval', () =>
          getGatewayStub(c.env).getApprovalRpc(approvalId),
        );
        if (!approval) {
          throw new DOError(404, 'approval_not_found', 'Approval request not found');
        }
        if (approval.agentId !== principal.id) {
          return c.json(rpcErr(id, -32003, 'Approval does not belong to this agent'), 403);
        }
        return c.json(
          rpcOk(id, {
            content: [{ type: 'text', text: JSON.stringify({ approval }, null, 2) }],
            isError: false,
          }),
        );
      }

      return c.json(rpcErr(id, -32601, `Unknown MCP tool: ${toolName}`), 404);
    } catch (err) {
      if (err instanceof DOError) {
        const rpcCode = err.status === 404 ? -32004 : err.status === 403 ? -32003 : -32000;
        const safeMessage = err.status >= 500 ? 'Internal MCP error' : err.message;
        return c.json(rpcErr(id, rpcCode, safeMessage), err.status as 400);
      }
      console.error('MCP handler error', err);
      return c.json(rpcErr(id, -32603, 'Internal MCP error'), 500);
    }
  }

  return c.json(rpcErr(id, -32601, `Method not found: ${method}`), 404);
});
