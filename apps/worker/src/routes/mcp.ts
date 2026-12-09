import { Hono } from 'hono';
import {
  API_PATHS,
  CLAVIS_VERSION,
  MCP_TOOLS,
  type MailManageAction,
} from '@clavis/shared';
import type { AppEnv } from '../env';
import type { AgentPrincipal } from '../durable/gateway';
import { getGatewayStub } from '../lib/account';
import {
  authenticateAgentRequest,
  executeCustodyHttp,
  filterVisibleCredentials,
} from '../lib/custody-engine';
import { executeCustodyProbe } from '../lib/custody-probe';
import { executeCustodyMail } from '../lib/custody-tools';
import { DOError, doRpc } from '../lib/do';
import { createMailDraftSchema, invokeSchema, probeSchema } from '../lib/gateway-schemas';
import { extractBearerToken } from '../lib/http';
import { isUuid } from '../lib/ids';
import {
  MCP_ALLOWED_HTTP_METHODS,
  MCP_MAX_JSON_DEPTH,
  MCP_MAX_REQUEST_BODY_BYTES,
  MCP_SUPPORTED_METHODS,
  actionableHintForDoError,
  buildActionableRpcError,
  findForbiddenMcpHeader,
  formatBoundedMcpToolResult,
  formatSanitizedMcpError,
  formatZodActionableError,
  isValidJsonRpcId,
  readBoundedJsonBody,
  scrubMcpText,
  validateMailManageArgs,
  type ActionableErrorSpec,
} from '../lib/mcp-contract';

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
    description: 'List services managed by Clavis that this AI connection may access (returns masked fingerprints only, never plaintext keys).',
    inputSchema: { type: 'object', properties: {}, additionalProperties: false },
  },
  {
    name: MCP_TOOLS.httpRequest,
    description: 'Call an upstream HTTPS API through the Clavis 4-step custody pipeline. Clavis checks semantic permissions & daily limits, injects the real key at the Cloudflare edge, scrubs secrets from the response, and records an immutable audit entry.',
    inputSchema: {
      type: 'object',
      properties: {
        service: { type: 'string', description: 'Service name, e.g. OpenAI, GitHub, Cloudflare' },
        credentialId: { type: 'string', description: 'Optional specific credential UUID' },
        method: { type: 'string', enum: ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD'], default: 'GET' },
        url: { type: 'string', description: 'Target upstream HTTPS URL inside the service whitelist' },
        headers: { type: 'object', additionalProperties: { type: 'string' } },
        body: { type: 'string', description: 'Optional request body string' },
        approvalId: { type: 'string', description: 'Optional approval UUID after Touch ID / Face ID confirmation' },
        costEstimateUsd: { type: 'number', description: 'Optional estimated USD cost for quota ledger' },
      },
      required: ['url'],
      additionalProperties: false,
    },
  },
  {
    name: MCP_TOOLS.probeService,
    description: 'Run a plaintext-free connectivity probe (proxy_only) against a managed service to check reachability and auth health without exposing secrets.',
    inputSchema: {
      type: 'object',
      properties: { service: { type: 'string' }, credentialId: { type: 'string' }, url: { type: 'string' } },
      additionalProperties: false,
    },
  },
  {
    name: MCP_TOOLS.mailRead,
    description: 'Read Clavis mail identities or sanitized inbound messages for an identity (requires Mail Read tier or higher).',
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
    description: 'Create a mail draft under the Mail connector (requires Mail Draft tier or higher).',
    inputSchema: {
      type: 'object',
      properties: { identityId: { type: 'string' }, toAddress: { type: 'string' }, subject: { type: 'string' }, body: { type: 'string' } },
      required: ['identityId', 'toAddress', 'subject'],
      additionalProperties: false,
    },
  },
  {
    name: MCP_TOOLS.mailManage,
    description: 'Manage Clavis messages and alias delivery status (mark_read, archive, unarchive, delete, pause_alias, resume_alias; requires Mail Manage tier or higher).',
    inputSchema: {
      type: 'object',
      properties: {
        action: { type: 'string', enum: ['mark_read', 'archive', 'unarchive', 'delete', 'pause_alias', 'resume_alias'] },
        identityId: { type: 'string', description: 'Target identity UUID' },
        messageId: { type: 'string', description: 'Target message UUID (required for mark_read, archive, unarchive, delete)' },
      },
      required: ['action', 'identityId'],
      additionalProperties: false,
    },
  },
  {
    name: MCP_TOOLS.checkApproval,
    description: 'Check the status of an async Touch ID / Face ID approval request without blocking the terminal.',
    inputSchema: {
      type: 'object',
      properties: { approvalId: { type: 'string' } },
      required: ['approvalId'],
      additionalProperties: false,
    },
  },
];

function visibleToolsForPrincipal(principal: AgentPrincipal) {
  return principal.kind === 'capability'
    ? MCP_TOOL_CATALOG.filter(
        (t) =>
          t.name !== MCP_TOOLS.mailRead &&
          t.name !== MCP_TOOLS.mailDraft &&
          t.name !== MCP_TOOLS.mailManage,
      )
    : MCP_TOOL_CATALOG;
}

function rpcOk(id: string | number | null | undefined, result: unknown) {
  return { jsonrpc: '2.0', id: id ?? null, result };
}

function mcpTextResult(
  id: string | number | null | undefined,
  payload: unknown,
  isError: boolean,
  extraSecrets: readonly string[],
) {
  return rpcOk(id, {
    content: [{ type: 'text', text: formatBoundedMcpToolResult(payload, { extraSecrets }) }],
    isError,
  });
}

function mailToolResult(
  id: string | number | null | undefined,
  out: { status: number; data?: unknown; error?: string; auditId?: string; stoppedForToday?: boolean },
  dataKey: 'data' | 'draft' | 'result',
  extraSecrets: readonly string[],
) {
  return mcpTextResult(
    id,
    out.status === 200
      ? { ok: true, [dataKey]: out.data, auditId: out.auditId }
      : { ok: false, error: out.error, stoppedForToday: out.stoppedForToday, auditId: out.auditId },
    out.status !== 200,
    extraSecrets,
  );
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
  c.header('Cache-Control', 'no-store');
  c.header('X-Content-Type-Options', 'nosniff');

  const callerToken = extractBearerToken(c.req.header('authorization') ?? '');
  const extraSecrets = callerToken ? [callerToken] : [];
  const rpcErr = (
    rpcId: string | number | null | undefined,
    code: number,
    status: 400 | 401 | 403 | 404 | 413 | 500,
    spec: Omit<ActionableErrorSpec, 'extraSecrets'>,
  ) => c.json(buildActionableRpcError(rpcId, code, { ...spec, extraSecrets }), status);

  const principal = await authenticateAgentRequest(c.env, c.req.raw);
  if (!principal) {
    return rpcErr(null, -32001, 401, {
      category: 'auth',
      field: 'Authorization',
      summary: 'Unauthorized: provide a valid Clavis Agent or Capability Bearer token.',
      hint: 'Send header "Authorization: Bearer <clv_ag_... or clv_cap_...>" issued from the Clavis Gateway Connections dashboard.',
    });
  }
  if (principal.status === 'killed') {
    return rpcErr(null, -32003, 403, {
      category: 'policy_refusal',
      summary: 'Connection has been shut off by the Clavis kill switch.',
      hint: 'Ask the vault owner to re-enable this AI connection in the Clavis Gateway dashboard before retrying.',
    });
  }
  if (principal.status === 'expired') {
    return rpcErr(null, -32003, 403, {
      category: 'policy_refusal',
      summary: 'Connection access deadline has expired.',
      hint: 'Ask the vault owner to extend the deadline or issue a fresh agent/capability token.',
    });
  }

  const parsedBody = await readBoundedJsonBody(c.req.raw, MCP_MAX_REQUEST_BODY_BYTES);
  if (!parsedBody.ok) {
    if (parsedBody.reason === 'too_large') {
      return rpcErr(null, -32600, 413, {
        category: 'parse',
        summary: `Invalid Request: request body exceeds the ${MCP_MAX_REQUEST_BODY_BYTES}-byte limit.`,
        hint: 'Reduce the JSON-RPC request payload size to 256 KiB or less and retry.',
      });
    }
    if (parsedBody.reason === 'too_deep') {
      return rpcErr(null, -32600, 400, {
        category: 'parse',
        summary: `Invalid Request: JSON nesting depth exceeds the ${MCP_MAX_JSON_DEPTH}-level limit.`,
        hint: 'Flatten deeply nested JSON structures and retry with a valid JSON-RPC 2.0 object.',
      });
    }
    return rpcErr(null, -32700, 400, {
      category: 'parse',
      summary: 'Parse error: request body must be valid JSON.',
      allowedValues: MCP_SUPPORTED_METHODS,
      hint: 'Send a JSON-RPC 2.0 object with Content-Type: application/json.',
      example: { jsonrpc: '2.0', id: 1, method: 'tools/list', params: {} },
    });
  }

  const raw = parsedBody.value;
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    return rpcErr(null, -32600, 400, {
      category: 'parse',
      summary: 'Invalid Request: JSON-RPC payload must be a JSON object.',
      allowedValues: MCP_SUPPORTED_METHODS,
      hint: 'Send a single JSON-RPC 2.0 object (not null, array, or primitive).',
      example: { jsonrpc: '2.0', id: 1, method: 'tools/list', params: {} },
    });
  }

  const rawRecord = raw as Record<string, unknown>;
  if (!isValidJsonRpcId(rawRecord.id)) {
    return rpcErr(null, -32600, 400, {
      category: 'parse',
      field: 'id',
      summary: 'Invalid Request: "id" must be a string, finite number, or null.',
      hint: 'Use a string, finite number, or null for the JSON-RPC "id" field (or omit it for notifications).',
    });
  }

  const { id, method, params, jsonrpc } = rawRecord as JsonRpcRequest;
  if (jsonrpc !== '2.0') {
    return rpcErr(id ?? null, -32600, 400, {
      category: 'parse',
      field: 'jsonrpc',
      allowedValues: ['2.0'],
      summary: 'Invalid Request: jsonrpc must be "2.0".',
      hint: 'Include "jsonrpc": "2.0" in every MCP JSON-RPC request.',
    });
  }
  if (!method || typeof method !== 'string') {
    return rpcErr(id ?? null, -32600, 400, {
      category: 'parse',
      field: 'method',
      allowedValues: MCP_SUPPORTED_METHODS,
      summary: 'Invalid Request: "method" must be a non-empty string.',
      hint: `Specify one of the supported MCP methods: ${MCP_SUPPORTED_METHODS.join(', ')}.`,
    });
  }
  if (params !== undefined && (params === null || typeof params !== 'object' || Array.isArray(params))) {
    return rpcErr(id ?? null, -32602, 400, {
      category: 'invalid_arguments',
      field: 'params',
      summary: 'Invalid params: "params" must be a JSON object.',
      hint: 'Pass an object for params (or omit params when empty).',
      example: { jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'clavis_list_services', arguments: {} } },
    });
  }

  if (method === 'notifications/initialized') return c.body(null, 202);
  if (method === 'ping') return c.json(rpcOk(id, {}));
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
    return c.json(rpcOk(id, { tools: visibleToolsForPrincipal(principal) }));
  }

  if (method === 'tools/call') {
    const toolName = typeof params?.name === 'string' ? params.name : '';
    const rawArgs = params?.arguments;
    if (
      rawArgs !== undefined &&
      (rawArgs === null || typeof rawArgs !== 'object' || Array.isArray(rawArgs))
    ) {
      return rpcErr(id, -32602, 400, {
        category: 'invalid_arguments',
        field: 'params.arguments',
        summary: 'Invalid params.arguments: must be a JSON object.',
        hint: 'Pass an object for params.arguments (or omit it when the tool takes no arguments).',
      });
    }
    const args = (rawArgs ?? {}) as Record<string, unknown>;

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
        return c.json(mcpTextResult(id, { services: visible }, false, extraSecrets));
      }

      if (toolName === MCP_TOOLS.httpRequest) {
        const normalizedArgs = {
          ...args,
          ...(typeof args.method === 'string' ? { method: args.method.toUpperCase() } : {}),
        };
        const parsed = invokeSchema.safeParse(normalizedArgs);
        if (!parsed.success) {
          return c.json(
            formatZodActionableError(id, MCP_TOOLS.httpRequest, parsed.error, {
              allowedValuesByField: { method: MCP_ALLOWED_HTTP_METHODS },
              hint: 'Call clavis_list_services first to inspect allowedDomains, allowedPaths, and allowedMethods.',
              example: { service: 'GitHub', method: 'GET', url: 'https://api.github.com/user' },
              extraSecrets,
            }),
            400,
          );
        }
        const forbiddenHeader = findForbiddenMcpHeader(parsed.data.headers);
        if (forbiddenHeader) {
          return rpcErr(id, -32602, 400, {
            category: 'invalid_arguments',
            field: `headers.${forbiddenHeader}`,
            summary: `Raw credential header "${forbiddenHeader}" is forbidden in clavis_http_request.`,
            hint: `Remove "${forbiddenHeader}" from headers; Clavis injects the bound service credential automatically at the Cloudflare edge ("No Keys in the AI").`,
          });
        }
        const { result } = await executeCustodyHttp(c.env, principal, parsed.data);
        return c.json(mcpTextResult(id, result, result.outcome === 'refused', extraSecrets));
      }

      if (toolName === MCP_TOOLS.probeService) {
        const parsed = probeSchema.safeParse(args);
        if (!parsed.success) {
          return c.json(
            formatZodActionableError(id, MCP_TOOLS.probeService, parsed.error, {
              hint: 'Pass optional service name, credentialId UUID, and/or valid HTTPS probe url.',
              example: { service: 'GitHub', url: 'https://api.github.com/user' },
              extraSecrets,
            }),
            400,
          );
        }
        const out = await executeCustodyProbe(c.env, principal, parsed.data);
        return c.json(
          mcpTextResult(
            id,
            out.status === 200
              ? { ok: true, probe: out.probe, auditId: out.auditId }
              : { ok: false, error: out.error, auditId: out.auditId },
            out.status !== 200,
            extraSecrets,
          ),
        );
      }

      if (toolName === MCP_TOOLS.mailRead) {
        if (args.identityId !== undefined && (typeof args.identityId !== 'string' || !isUuid(args.identityId))) {
          return rpcErr(id, -32602, 400, {
            category: 'invalid_arguments',
            field: 'identityId',
            summary: 'clavis_mail_read "identityId" must be a valid UUID when provided.',
            hint: 'Call clavis_mail_read with {} first to discover valid identityId UUIDs.',
          });
        }
        if (
          args.limit !== undefined &&
          (typeof args.limit !== 'number' || !Number.isInteger(args.limit) || args.limit < 1 || args.limit > 20)
        ) {
          return rpcErr(id, -32602, 400, {
            category: 'invalid_arguments',
            field: 'limit',
            summary: 'clavis_mail_read "limit" must be an integer between 1 and 20.',
            hint: 'Provide an integer limit between 1 and 20, or omit limit to use the default.',
          });
        }
        const out = await executeCustodyMail(c.env, principal, {
          toolName: 'mail.read',
          identityId: typeof args.identityId === 'string' ? args.identityId : undefined,
          limit: typeof args.limit === 'number' ? args.limit : undefined,
        });
        return c.json(mailToolResult(id, out, 'data', extraSecrets));
      }

      if (toolName === MCP_TOOLS.mailDraft) {
        const parsed = createMailDraftSchema.safeParse(args);
        if (!parsed.success) {
          return c.json(
            formatZodActionableError(id, MCP_TOOLS.mailDraft, parsed.error, {
              hint: 'Call clavis_mail_read with {} first to discover valid identityId UUIDs, and supply a valid toAddress email and non-empty subject.',
              example: {
                identityId: '<identity-uuid>',
                toAddress: 'recipient@example.com',
                subject: 'Follow-up',
                body: 'Draft content',
              },
              extraSecrets,
            }),
            400,
          );
        }
        const out = await executeCustodyMail(c.env, principal, { toolName: 'mail.draft', ...parsed.data });
        return c.json(mailToolResult(id, out, 'draft', extraSecrets));
      }

      if (toolName === MCP_TOOLS.mailManage) {
        const invalidManage = validateMailManageArgs(id, args, extraSecrets);
        if (invalidManage) return c.json(invalidManage, 400);
        const out = await executeCustodyMail(c.env, principal, {
          toolName: 'mail.manage',
          action: args.action as MailManageAction,
          identityId: args.identityId as string,
          messageId: typeof args.messageId === 'string' ? args.messageId : undefined,
        });
        return c.json(mailToolResult(id, out, 'result', extraSecrets));
      }

      if (toolName === MCP_TOOLS.checkApproval) {
        const approvalId = typeof args.approvalId === 'string' ? args.approvalId.trim() : '';
        if (!approvalId || !isUuid(approvalId)) {
          return rpcErr(id, -32602, 400, {
            category: 'invalid_arguments',
            field: 'approvalId',
            summary: 'clavis_check_approval requires a valid UUID "approvalId".',
            hint: 'Pass the approval.id UUID returned by clavis_http_request when outcome is "pending_approval".',
            example: { approvalId: '<approval-uuid>' },
          });
        }
        const approval = await doRpc('gateway.getApproval', () =>
          getGatewayStub(c.env).getApprovalRpc(approvalId),
        );
        if (!approval) {
          throw new DOError(404, 'approval_not_found', 'Approval request not found');
        }
        if (approval.agentId !== principal.id) {
          return rpcErr(id, -32003, 403, {
            category: 'policy_refusal',
            field: 'approvalId',
            summary: 'Approval does not belong to this agent.',
            hint: 'Only poll approvalIds created by this authenticated connection.',
          });
        }
        return c.json(mcpTextResult(id, { approval }, false, extraSecrets));
      }

      const availableTools = visibleToolsForPrincipal(principal).map((t) => t.name);
      return rpcErr(id, -32601, 404, {
        category: 'tool_not_found',
        field: 'params.name',
        allowedValues: availableTools,
        summary: toolName ? `Unknown MCP tool: ${toolName}.` : 'Missing MCP tool name.',
        hint: `Use one of the permitted tools for this connection (${availableTools.join(', ')}) or call tools/list to inspect inputSchema.`,
      });
    } catch (err) {
      if (err instanceof DOError) {
        const rpcCode = err.status === 404 ? -32004 : err.status === 403 ? -32003 : -32000;
        const category =
          err.status === 404
            ? 'not_found'
            : err.status === 403
              ? 'policy_refusal'
              : err.status >= 500
                ? 'internal'
                : 'invalid_arguments';
        return rpcErr(id, rpcCode, err.status as 400, {
          category,
          summary: err.status >= 500 ? 'Internal MCP error.' : err.message,
          hint: actionableHintForDoError(err.code, err.status),
        });
      }
      const sanitized = formatSanitizedMcpError(err, extraSecrets);
      const reqCtx = c.get('requestContext');
      const logFields = {
        event: 'mcp.handler_error',
        toolName: scrubMcpText(toolName, extraSecrets),
        principalKind: principal.kind,
        errorName: sanitized.errorName,
        errorMessage: sanitized.errorMessage,
      };
      if (reqCtx) {
        reqCtx.logger.error('MCP handler error', logFields);
      } else {
        console.error(
          JSON.stringify({
            level: 'error',
            message: 'MCP handler error',
            timestamp: new Date().toISOString(),
            fields: logFields,
          }),
        );
      }
      return rpcErr(id, -32603, 500, {
        category: 'internal',
        summary: 'Internal MCP error.',
        hint: 'Retry the request or inspect gateway health if the issue persists.',
      });
    }
  }

  return rpcErr(id, -32601, 404, {
    category: 'method_not_found',
    field: 'method',
    allowedValues: MCP_SUPPORTED_METHODS,
    summary: `Method not found: ${method}.`,
    hint: `Use one of the supported MCP JSON-RPC methods: ${MCP_SUPPORTED_METHODS.join(', ')}.`,
  });
});
