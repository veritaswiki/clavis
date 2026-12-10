import { Hono } from 'hono';
import { API_PATHS, CLAVIS_VERSION } from '@clavis/shared';
import type { AppEnv } from '../env';
import { authenticateAgentRequest } from '../lib/custody-engine';
import { extractBearerToken } from '../lib/http';
import {
  MCP_MAX_JSON_DEPTH,
  MCP_MAX_REQUEST_BODY_BYTES,
  MCP_SUPPORTED_METHODS,
  buildActionableRpcError,
  isValidJsonRpcId,
  readBoundedJsonBody,
} from '../lib/mcp-contract';
import {
  MCP_PROTOCOL_VERSION,
  rpcOk,
  visibleToolsForPrincipal,
  type JsonRpcRequest,
  type RpcErrorSpec,
  type RpcHttpStatus,
  type RpcId,
} from '../lib/mcp-catalog';
import { dispatchMcpToolCall } from '../lib/mcp-dispatch';

const isPlainObject = (v: unknown): v is Record<string, unknown> =>
  Boolean(v) && typeof v === 'object' && !Array.isArray(v);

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
  const rpcErr = (rpcId: RpcId, code: number, status: RpcHttpStatus, spec: RpcErrorSpec) =>
    c.json(buildActionableRpcError(rpcId, code, { ...spec, extraSecrets }), status);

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

  if (!isPlainObject(parsedBody.value)) {
    return rpcErr(null, -32600, 400, {
      category: 'parse',
      summary: 'Invalid Request: JSON-RPC payload must be a JSON object.',
      allowedValues: MCP_SUPPORTED_METHODS,
      hint: 'Send a single JSON-RPC 2.0 object (not null, array, or primitive).',
      example: { jsonrpc: '2.0', id: 1, method: 'tools/list', params: {} },
    });
  }

  const rawRecord = parsedBody.value;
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
  if (params !== undefined && !isPlainObject(params)) {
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
    if (rawArgs !== undefined && !isPlainObject(rawArgs)) {
      return rpcErr(id, -32602, 400, {
        category: 'invalid_arguments',
        field: 'params.arguments',
        summary: 'Invalid params.arguments: must be a JSON object.',
        hint: 'Pass an object for params.arguments (or omit it when the tool takes no arguments).',
      });
    }
    const reply = await dispatchMcpToolCall({
      env: c.env,
      principal,
      id,
      toolName,
      args: rawArgs ?? {},
      extraSecrets,
      logger: c.get('requestContext')?.logger,
    });
    return c.json(reply.body, reply.status);
  }

  return rpcErr(id, -32601, 404, {
    category: 'method_not_found',
    field: 'method',
    allowedValues: MCP_SUPPORTED_METHODS,
    summary: `Method not found: ${method}.`,
    hint: `Use one of the supported MCP JSON-RPC methods: ${MCP_SUPPORTED_METHODS.join(', ')}.`,
  });
});
