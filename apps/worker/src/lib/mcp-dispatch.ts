import { MCP_TOOLS, type MailManageAction } from '@clavis/shared';
import type { AgentPrincipal } from '../durable/gateway';
import type { Env } from '../env';
import { getGatewayStub } from './account';
import { executeCustodyHttp, filterVisibleCredentials } from './custody-engine';
import { executeCustodyProbe } from './custody-probe';
import { executeCustodyMail } from './custody-tools';
import { DOError, doRpc } from './do';
import { createMailDraftSchema, invokeSchema, probeSchema } from './gateway-schemas';
import { isUuid } from './ids';
import {
  MCP_ALLOWED_HTTP_METHODS,
  actionableHintForDoError,
  buildActionableRpcError,
  findForbiddenMcpHeader,
  formatSanitizedMcpError,
  formatZodActionableError,
  scrubMcpText,
  validateMailManageArgs,
} from './mcp-contract';
import {
  mailToolResult,
  mcpTextResult,
  visibleToolsForPrincipal,
  type McpJsonReply,
  type RpcErrorSpec,
  type RpcHttpStatus,
  type RpcId,
} from './mcp-catalog';

export interface McpToolCallCtx {
  env: Env;
  principal: AgentPrincipal;
  id: RpcId;
  toolName: string;
  args: Record<string, unknown>;
  extraSecrets: readonly string[];
  logger?: { error: (message: string, fields: Record<string, unknown>) => void };
}

type ToolHandler = (ctx: McpToolCallCtx) => Promise<McpJsonReply>;

const errReply = (
  id: RpcId,
  code: number,
  status: RpcHttpStatus,
  spec: RpcErrorSpec,
  extraSecrets: readonly string[],
): McpJsonReply => ({
  status,
  body: buildActionableRpcError(id, code, { ...spec, extraSecrets }),
});

const TOOL_HANDLERS: Record<string, ToolHandler> = {
  async [MCP_TOOLS.listServices]({ env, principal, id, extraSecrets }) {
    const creds = await doRpc('gateway.listCredentials', () => getGatewayStub(env).listCredentialsRpc());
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
    return mcpTextResult(id, { services: visible }, false, extraSecrets);
  },

  async [MCP_TOOLS.httpRequest]({ env, principal, id, args, extraSecrets }) {
    const normalizedArgs = {
      ...args,
      ...(typeof args.method === 'string' ? { method: args.method.toUpperCase() } : {}),
    };
    const parsed = invokeSchema.safeParse(normalizedArgs);
    if (!parsed.success) {
      return {
        status: 400,
        body: formatZodActionableError(id, MCP_TOOLS.httpRequest, parsed.error, {
          allowedValuesByField: { method: MCP_ALLOWED_HTTP_METHODS },
          hint: 'Call clavis_list_services first to inspect allowedDomains, allowedPaths, and allowedMethods.',
          example: { service: 'GitHub', method: 'GET', url: 'https://api.github.com/user' },
          extraSecrets,
        }),
      };
    }
    const forbiddenHeader = findForbiddenMcpHeader(parsed.data.headers);
    if (forbiddenHeader) {
      return errReply(id, -32602, 400, {
        category: 'invalid_arguments',
        field: `headers.${forbiddenHeader}`,
        summary: `Raw credential header "${forbiddenHeader}" is forbidden in clavis_http_request.`,
        hint: `Remove "${forbiddenHeader}" from headers; Clavis injects the bound service credential automatically at the Cloudflare edge ("No Keys in the AI").`,
      }, extraSecrets);
    }
    const { result } = await executeCustodyHttp(env, principal, parsed.data);
    return mcpTextResult(id, result, result.outcome === 'refused', extraSecrets);
  },

  async [MCP_TOOLS.probeService]({ env, principal, id, args, extraSecrets }) {
    const parsed = probeSchema.safeParse(args);
    if (!parsed.success) {
      return {
        status: 400,
        body: formatZodActionableError(id, MCP_TOOLS.probeService, parsed.error, {
          hint: 'Pass optional service name, credentialId UUID, and/or valid HTTPS probe url.',
          example: { service: 'GitHub', url: 'https://api.github.com/user' },
          extraSecrets,
        }),
      };
    }
    const out = await executeCustodyProbe(env, principal, parsed.data);
    return mcpTextResult(
      id,
      out.status === 200
        ? { ok: true, probe: out.probe, auditId: out.auditId }
        : { ok: false, error: out.error, auditId: out.auditId },
      out.status !== 200,
      extraSecrets,
    );
  },

  async [MCP_TOOLS.mailRead]({ env, principal, id, args, extraSecrets }) {
    if (args.identityId !== undefined && (typeof args.identityId !== 'string' || !isUuid(args.identityId))) {
      return errReply(id, -32602, 400, {
        category: 'invalid_arguments',
        field: 'identityId',
        summary: 'clavis_mail_read "identityId" must be a valid UUID when provided.',
        hint: 'Call clavis_mail_read with {} first to discover valid identityId UUIDs.',
      }, extraSecrets);
    }
    if (
      args.limit !== undefined &&
      (typeof args.limit !== 'number' || !Number.isInteger(args.limit) || args.limit < 1 || args.limit > 20)
    ) {
      return errReply(id, -32602, 400, {
        category: 'invalid_arguments',
        field: 'limit',
        summary: 'clavis_mail_read "limit" must be an integer between 1 and 20.',
        hint: 'Provide an integer limit between 1 and 20, or omit limit to use the default.',
      }, extraSecrets);
    }
    const out = await executeCustodyMail(env, principal, {
      toolName: 'mail.read',
      identityId: typeof args.identityId === 'string' ? args.identityId : undefined,
      limit: typeof args.limit === 'number' ? args.limit : undefined,
    });
    return mailToolResult(id, out, 'data', extraSecrets);
  },

  async [MCP_TOOLS.mailDraft]({ env, principal, id, args, extraSecrets }) {
    const parsed = createMailDraftSchema.safeParse(args);
    if (!parsed.success) {
      return {
        status: 400,
        body: formatZodActionableError(id, MCP_TOOLS.mailDraft, parsed.error, {
          hint: 'Call clavis_mail_read with {} first to discover valid identityId UUIDs, and supply a valid toAddress email and non-empty subject.',
          example: {
            identityId: '<identity-uuid>',
            toAddress: 'recipient@example.com',
            subject: 'Follow-up',
            body: 'Draft content',
          },
          extraSecrets,
        }),
      };
    }
    const out = await executeCustodyMail(env, principal, { toolName: 'mail.draft', ...parsed.data });
    return mailToolResult(id, out, 'draft', extraSecrets);
  },

  async [MCP_TOOLS.mailManage]({ env, principal, id, args, extraSecrets }) {
    const invalidManage = validateMailManageArgs(id, args, extraSecrets);
    if (invalidManage) return { status: 400, body: invalidManage };
    const out = await executeCustodyMail(env, principal, {
      toolName: 'mail.manage',
      action: args.action as MailManageAction,
      identityId: args.identityId as string,
      messageId: typeof args.messageId === 'string' ? args.messageId : undefined,
    });
    return mailToolResult(id, out, 'result', extraSecrets);
  },

  async [MCP_TOOLS.checkApproval]({ env, principal, id, args, extraSecrets }) {
    const approvalId = typeof args.approvalId === 'string' ? args.approvalId.trim() : '';
    if (!approvalId || !isUuid(approvalId)) {
      return errReply(id, -32602, 400, {
        category: 'invalid_arguments',
        field: 'approvalId',
        summary: 'clavis_check_approval requires a valid UUID "approvalId".',
        hint: 'Pass the approval.id UUID returned by clavis_http_request when outcome is "pending_approval".',
        example: { approvalId: '<approval-uuid>' },
      }, extraSecrets);
    }
    const approval = await doRpc('gateway.getApproval', () => getGatewayStub(env).getApprovalRpc(approvalId));
    if (!approval) throw new DOError(404, 'approval_not_found', 'Approval request not found');
    if (approval.agentId !== principal.id) {
      return errReply(id, -32003, 403, {
        category: 'policy_refusal',
        field: 'approvalId',
        summary: 'Approval does not belong to this agent.',
        hint: 'Only poll approvalIds created by this authenticated connection.',
      }, extraSecrets);
    }
    return mcpTextResult(id, { approval }, false, extraSecrets);
  },
};

export async function dispatchMcpToolCall(ctx: McpToolCallCtx): Promise<McpJsonReply> {
  try {
    if (Object.prototype.hasOwnProperty.call(TOOL_HANDLERS, ctx.toolName)) {
      return await TOOL_HANDLERS[ctx.toolName]!(ctx);
    }
    const availableTools = visibleToolsForPrincipal(ctx.principal).map((t) => t.name);
    return errReply(ctx.id, -32601, 404, {
      category: 'tool_not_found',
      field: 'params.name',
      allowedValues: availableTools,
      summary: ctx.toolName ? `Unknown MCP tool: ${ctx.toolName}.` : 'Missing MCP tool name.',
      hint: `Use one of the permitted tools for this connection (${availableTools.join(', ')}) or call tools/list to inspect inputSchema.`,
    }, ctx.extraSecrets);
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
      const status = (err.status >= 500 ? 500 : err.status) as RpcHttpStatus;
      return errReply(ctx.id, rpcCode, status, {
        category,
        summary: err.status >= 500 ? 'Internal MCP error.' : err.message,
        hint: actionableHintForDoError(err.code, err.status),
      }, ctx.extraSecrets);
    }
    const sanitized = formatSanitizedMcpError(err, ctx.extraSecrets);
    const logFields = {
      event: 'mcp.handler_error',
      toolName: scrubMcpText(ctx.toolName, ctx.extraSecrets),
      principalKind: ctx.principal.kind,
      errorName: sanitized.errorName,
      errorMessage: sanitized.errorMessage,
    };
    if (ctx.logger) {
      ctx.logger.error('MCP handler error', logFields);
    } else {
      console.error(JSON.stringify({ level: 'error', message: 'MCP handler error', timestamp: new Date().toISOString(), fields: logFields }));
    }
    return errReply(ctx.id, -32603, 500, {
      category: 'internal',
      summary: 'Internal MCP error.',
      hint: 'Retry the request or inspect gateway health if the issue persists.',
    }, ctx.extraSecrets);
  }
}
