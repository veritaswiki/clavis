import { redactString, type MailManageAction } from '@clavis/shared';
import type { ZodError } from 'zod';
import { isUuid } from './ids';

export const MCP_REDACTION_MARKER = '[REDACTED_BY_CLAVIS]';

export const MCP_MAIL_MANAGE_ACTIONS: readonly MailManageAction[] = [
  'mark_read',
  'archive',
  'unarchive',
  'delete',
  'pause_alias',
  'resume_alias',
];

const MAIL_MESSAGE_ACTIONS: ReadonlySet<string> = new Set([
  'mark_read',
  'archive',
  'unarchive',
  'delete',
]);

export const FORBIDDEN_MCP_CALLER_HEADERS: ReadonlySet<string> = new Set([
  'authorization',
  'proxy-authorization',
  'cookie',
  'x-api-key',
  'x-goog-api-key',
  'x-auth-token',
  'x-clavis-token',
  'x-csrf-token',
]);

const CLAVIS_TOKEN_RE = /(?:clv_(?:ag|cap|sec|tok)|clvs|clvat)_[A-Za-z0-9._~+/-]{8,}/gi;
const SENSITIVE_HEADER_LINE_RE =
  /\b(authorization|proxy-authorization|x-api-key|x-goog-api-key|x-auth-token|x-clavis-token)\s*:\s*(?:(Bearer|Basic)\s+)?([A-Za-z0-9._~+/=-]{8,})/gi;

export type McpErrorCategory =
  | 'parse'
  | 'auth'
  | 'method_not_found'
  | 'tool_not_found'
  | 'invalid_arguments'
  | 'policy_refusal'
  | 'not_found'
  | 'internal';

export interface ActionableErrorSpec {
  category: McpErrorCategory;
  summary: string;
  hint: string;
  field?: string;
  allowedValues?: readonly string[];
  example?: Record<string, unknown>;
  extraSecrets?: readonly string[];
}

export interface ActionableRpcErrorPayload {
  jsonrpc: '2.0';
  id: string | number | null;
  error: {
    code: number;
    message: string;
    data: {
      actionable: true;
      category: McpErrorCategory;
      hint: string;
      field?: string;
      allowedValues?: readonly string[];
      example?: Record<string, unknown>;
    };
  };
}

export function scrubMcpText(text: string, extraSecrets: readonly string[] = []): string {
  if (!text) return text;
  let out = text;
  const sortedSecrets = extraSecrets
    .filter((secret): secret is string => typeof secret === 'string' && secret.length >= 6)
    .sort((a, b) => b.length - a.length);
  for (const secret of sortedSecrets) {
    out = out.split(secret).join(MCP_REDACTION_MARKER);
    const jsonEscaped = JSON.stringify(secret).slice(1, -1);
    if (jsonEscaped !== secret) {
      out = out.split(jsonEscaped).join(MCP_REDACTION_MARKER);
    }
  }
  out = out.replace(CLAVIS_TOKEN_RE, MCP_REDACTION_MARKER);
  out = out.replace(SENSITIVE_HEADER_LINE_RE, (_m, name: string, scheme?: string) =>
    scheme ? `${name}: ${scheme} ${MCP_REDACTION_MARKER}` : `${name}: ${MCP_REDACTION_MARKER}`,
  );
  return redactString(out, {
    replacement: MCP_REDACTION_MARKER,
    redactEmails: false,
    redactIps: false,
  });
}

export function formatSanitizedMcpError(
  err: unknown,
  extraSecrets: readonly string[] = [],
): { errorName: string; errorMessage: string } {
  const rawName = err instanceof Error && err.name ? err.name : 'Error';
  const rawMessage =
    err instanceof Error ? err.message : typeof err === 'string' ? err : 'Unknown error';
  return {
    errorName: scrubMcpText(rawName, extraSecrets).slice(0, 120),
    errorMessage: scrubMcpText(rawMessage, extraSecrets).slice(0, 512),
  };
}

export function buildActionableRpcError(
  id: string | number | null | undefined,
  code: number,
  spec: ActionableErrorSpec,
): ActionableRpcErrorPayload {
  const safeSummary = scrubMcpText(spec.summary, spec.extraSecrets);
  const safeHint = scrubMcpText(spec.hint, spec.extraSecrets);
  const safeField = spec.field ? scrubMcpText(spec.field, spec.extraSecrets) : undefined;
  return {
    jsonrpc: '2.0',
    id: id ?? null,
    error: {
      code,
      message: `${safeSummary} Hint: ${safeHint}`,
      data: {
        actionable: true,
        category: spec.category,
        hint: safeHint,
        ...(safeField ? { field: safeField } : {}),
        ...(spec.allowedValues && spec.allowedValues.length > 0
          ? { allowedValues: [...spec.allowedValues] }
          : {}),
        ...(spec.example ? { example: spec.example } : {}),
      },
    },
  };
}

export function formatZodActionableError(
  id: string | number | null | undefined,
  toolName: string,
  error: ZodError,
  options: {
    hint: string;
    allowedValuesByField?: Record<string, readonly string[]>;
    example?: Record<string, unknown>;
    extraSecrets?: readonly string[];
  },
): ActionableRpcErrorPayload {
  const first = error.issues[0];
  const field = first && first.path.length > 0 ? first.path.join('.') : undefined;
  const rawIssue = first?.message ?? `Invalid ${toolName} arguments`;
  return buildActionableRpcError(id, -32602, {
    category: 'invalid_arguments',
    summary: field
      ? `Invalid ${toolName} argument "${field}": ${rawIssue}.`
      : `Invalid ${toolName} arguments: ${rawIssue}.`,
    field,
    allowedValues: field ? options.allowedValuesByField?.[field] : undefined,
    hint: options.hint,
    example: options.example,
    extraSecrets: options.extraSecrets,
  });
}

export function findForbiddenMcpHeader(
  headers: Record<string, string> | undefined,
): string | null {
  if (!headers) return null;
  for (const key of Object.keys(headers)) {
    const normalized = key.trim().toLowerCase();
    if (FORBIDDEN_MCP_CALLER_HEADERS.has(normalized)) return normalized;
  }
  return null;
}

export function validateMailManageArgs(
  id: string | number | null | undefined,
  args: Record<string, unknown>,
  extraSecrets?: readonly string[],
): ActionableRpcErrorPayload | null {
  const fail = (spec: Omit<ActionableErrorSpec, 'category' | 'extraSecrets'>) =>
    buildActionableRpcError(id, -32602, { ...spec, category: 'invalid_arguments', extraSecrets });
  const str = (key: string) => (typeof args[key] === 'string' ? (args[key] as string) : '');
  const action = str('action');
  if (!MCP_MAIL_MANAGE_ACTIONS.includes(action as MailManageAction)) {
    return fail({
      field: 'action',
      allowedValues: MCP_MAIL_MANAGE_ACTIONS,
      summary: action
        ? `Invalid clavis_mail_manage action "${action}".`
        : 'clavis_mail_manage requires an "action" argument.',
      hint: `Choose one of: ${MCP_MAIL_MANAGE_ACTIONS.join(', ')}. Include identityId (and messageId for message actions).`,
      example: { action: 'archive', identityId: '<identity-uuid>', messageId: '<message-uuid>' },
    });
  }
  const identityId = str('identityId');
  if (!identityId || !isUuid(identityId)) {
    return fail({
      field: 'identityId',
      summary: 'clavis_mail_manage requires a valid UUID "identityId".',
      hint: 'Call clavis_mail_read with {} first to list valid identity UUIDs.',
      example: { action, identityId: '<identity-uuid>' },
    });
  }
  if (MAIL_MESSAGE_ACTIONS.has(action)) {
    const messageId = str('messageId');
    if (!messageId || !isUuid(messageId)) {
      return fail({
        field: 'messageId',
        summary: `clavis_mail_manage action "${action}" requires a valid UUID "messageId".`,
        hint: 'Call clavis_mail_read with { identityId } to retrieve valid message UUIDs.',
        example: { action, identityId, messageId: '<message-uuid>' },
      });
    }
  }
  return null;
}

export function actionableHintForDoError(code: string, status: number): string {
  if (code === 'approval_not_found' || status === 404) {
    return 'Verify the resource UUID (for example, call clavis_list_services or clavis_http_request first to obtain a fresh ID).';
  }
  if (status === 403) {
    return 'Check this agent connection tier, allowedDomains, and daily limits in the Clavis dashboard or call clavis_list_services to inspect permitted scopes.';
  }
  if (status === 400) {
    return 'Check the tool inputSchema via tools/list and retry with valid arguments.';
  }
  return 'Retry the request or inspect gateway status if the error persists.';
}
