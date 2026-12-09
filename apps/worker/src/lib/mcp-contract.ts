import { redactString, type MailManageAction } from '@clavis/shared';
import type { ZodError } from 'zod';
import { isUuid } from './ids';

export const MCP_MAX_REQUEST_BODY_BYTES = 262_144;
export const MCP_MAX_TOOL_RESULT_BYTES = 16_384;
export const MCP_MAX_JSON_DEPTH = 32;
export const MCP_REDACTION_MARKER = '[REDACTED_BY_CLAVIS]';

export const MCP_SUPPORTED_METHODS = [
  'initialize',
  'notifications/initialized',
  'ping',
  'tools/list',
  'tools/call',
] as const;

export const MCP_ALLOWED_HTTP_METHODS = [
  'GET',
  'POST',
  'PUT',
  'PATCH',
  'DELETE',
  'HEAD',
] as const;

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

export type BoundedJsonBodyResult =
  | { ok: true; value: unknown }
  | { ok: false; reason: 'too_large' | 'too_deep' | 'invalid_json' };

export function isWithinJsonDepth(value: unknown, maxDepth = MCP_MAX_JSON_DEPTH): boolean {
  const stack: Array<{ node: unknown; depth: number }> = [{ node: value, depth: 0 }];
  while (stack.length > 0) {
    const current = stack.pop()!;
    if (current.depth > maxDepth) return false;
    const node = current.node;
    if (!node || typeof node !== 'object') continue;
    if (Array.isArray(node)) {
      for (let i = 0; i < node.length; i += 1) {
        stack.push({ node: node[i], depth: current.depth + 1 });
      }
    } else {
      for (const val of Object.values(node as Record<string, unknown>)) {
        stack.push({ node: val, depth: current.depth + 1 });
      }
    }
  }
  return true;
}

const encoder = new TextEncoder();

export function utf8ByteLength(text: string): number {
  return encoder.encode(text).byteLength;
}

export function isValidJsonRpcId(id: unknown): id is string | number | null | undefined {
  if (id === undefined || id === null || typeof id === 'string') {
    return true;
  }
  if (typeof id === 'number') {
    return Number.isFinite(id);
  }
  return false;
}

export async function readBoundedJsonBody(
  request: Request,
  maxBytes = MCP_MAX_REQUEST_BODY_BYTES,
): Promise<BoundedJsonBodyResult> {
  const contentLengthHeader = request.headers.get('content-length');
  if (contentLengthHeader !== null) {
    const parsedLength = Number(contentLengthHeader.trim());
    if (Number.isFinite(parsedLength) && parsedLength > maxBytes) {
      if (request.body) {
        await request.body.cancel().catch(() => undefined);
      }
      return { ok: false, reason: 'too_large' };
    }
  }

  let rawText: string;
  try {
    if (request.body) {
      const reader = request.body.getReader();
      const chunks: Uint8Array[] = [];
      let totalBytes = 0;
      try {
        while (true) {
          const { done, value } = await reader.read();
          if (done) break;
          if (!value) continue;
          totalBytes += value.byteLength;
          if (totalBytes > maxBytes) {
            await reader.cancel().catch(() => undefined);
            return { ok: false, reason: 'too_large' };
          }
          chunks.push(value);
        }
      } finally {
        reader.releaseLock();
      }
      const combined = new Uint8Array(totalBytes);
      let offset = 0;
      for (const chunk of chunks) {
        combined.set(chunk, offset);
        offset += chunk.byteLength;
      }
      rawText = new TextDecoder().decode(combined);
    } else {
      rawText = await request.text();
      if (utf8ByteLength(rawText) > maxBytes) {
        return { ok: false, reason: 'too_large' };
      }
    }
  } catch {
    return { ok: false, reason: 'invalid_json' };
  }

  try {
    const parsed = JSON.parse(rawText) as unknown;
    if (!isWithinJsonDepth(parsed, MCP_MAX_JSON_DEPTH)) {
      return { ok: false, reason: 'too_deep' };
    }
    return { ok: true, value: parsed };
  } catch {
    return { ok: false, reason: 'invalid_json' };
  }
}

export function scrubMcpText(
  text: string,
  extraSecrets: readonly string[] = [],
): string {
  if (!text) return text;
  let out = text;

  for (const secret of extraSecrets) {
    if (typeof secret === 'string' && secret.length >= 6) {
      out = out.split(secret).join(MCP_REDACTION_MARKER);
    }
  }

  out = out.replace(CLAVIS_TOKEN_RE, MCP_REDACTION_MARKER);
  out = out.replace(
    SENSITIVE_HEADER_LINE_RE,
    (_m, name: string, scheme?: string) =>
      scheme ? `${name}: ${scheme} ${MCP_REDACTION_MARKER}` : `${name}: ${MCP_REDACTION_MARKER}`,
  );
  out = redactString(out, {
    replacement: MCP_REDACTION_MARKER,
    redactEmails: false,
    redactIps: false,
  });

  return out;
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
  const message = `${safeSummary} Hint: ${safeHint}`;
  return {
    jsonrpc: '2.0',
    id: id ?? null,
    error: {
      code,
      message,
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
  const allowedValues = field ? options.allowedValuesByField?.[field] : undefined;
  const summary = field
    ? `Invalid ${toolName} argument "${field}": ${rawIssue}.`
    : `Invalid ${toolName} arguments: ${rawIssue}.`;
  return buildActionableRpcError(id, -32602, {
    category: 'invalid_arguments',
    summary,
    field,
    allowedValues,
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
    if (FORBIDDEN_MCP_CALLER_HEADERS.has(normalized)) {
      return normalized;
    }
  }
  return null;
}

export function validateMailManageArgs(
  id: string | number | null | undefined,
  args: Record<string, unknown>,
  extraSecrets?: readonly string[],
): ActionableRpcErrorPayload | null {
  const action = typeof args.action === 'string' ? args.action : '';
  if (!MCP_MAIL_MANAGE_ACTIONS.includes(action as MailManageAction)) {
    return buildActionableRpcError(id, -32602, {
      category: 'invalid_arguments',
      field: 'action',
      allowedValues: MCP_MAIL_MANAGE_ACTIONS,
      summary: action
        ? `Invalid clavis_mail_manage action "${action}".`
        : 'clavis_mail_manage requires an "action" argument.',
      hint: `Choose one of: ${MCP_MAIL_MANAGE_ACTIONS.join(', ')}. Include identityId (and messageId for message actions).`,
      example: { action: 'archive', identityId: '<identity-uuid>', messageId: '<message-uuid>' },
      extraSecrets,
    });
  }

  const identityId = typeof args.identityId === 'string' ? args.identityId : '';
  if (!identityId || !isUuid(identityId)) {
    return buildActionableRpcError(id, -32602, {
      category: 'invalid_arguments',
      field: 'identityId',
      summary: 'clavis_mail_manage requires a valid UUID "identityId".',
      hint: 'Call clavis_mail_read with {} first to list valid identity UUIDs.',
      example: { action, identityId: '<identity-uuid>' },
      extraSecrets,
    });
  }

  if (MAIL_MESSAGE_ACTIONS.has(action)) {
    const messageId = typeof args.messageId === 'string' ? args.messageId : '';
    if (!messageId || !isUuid(messageId)) {
      return buildActionableRpcError(id, -32602, {
        category: 'invalid_arguments',
        field: 'messageId',
        summary: `clavis_mail_manage action "${action}" requires a valid UUID "messageId".`,
        hint: 'Call clavis_mail_read with { identityId } to retrieve valid message UUIDs.',
        example: { action, identityId, messageId: '<message-uuid>' },
        extraSecrets,
      });
    }
  }

  return null;
}

function extractCompactSummary(payload: unknown): Record<string, unknown> {
  if (!payload || typeof payload !== 'object' || Array.isArray(payload)) {
    return {};
  }
  const src = payload as Record<string, unknown>;
  const summary: Record<string, unknown> = {};
  const scalarKeys = [
    'ok',
    'outcome',
    'service',
    'toolName',
    'auditId',
    'httpStatus',
    'status',
    'redactions',
    'stoppedForToday',
    'latencyMs',
    'refusalReason',
    'error',
  ] as const;
  for (const key of scalarKeys) {
    const v = src[key];
    if (v === undefined) continue;
    if (typeof v === 'string') {
      summary[key] = v.length > 240 ? `${v.slice(0, 240)}...` : v;
    } else if (typeof v === 'number' || typeof v === 'boolean' || v === null) {
      summary[key] = v;
    }
  }
  if (Array.isArray(src.services)) {
    summary.serviceCount = src.services.length;
  }
  if (src.approval && typeof src.approval === 'object') {
    const app = src.approval as Record<string, unknown>;
    summary.approvalId = app.id;
    summary.approvalStatus = app.status;
  }
  return summary;
}

function sliceUtf8Prefix(text: string, maxBytes: number): string {
  if (maxBytes <= 0) return '';
  if (utf8ByteLength(text) <= maxBytes) return text;
  let lo = 0;
  let hi = text.length;
  while (lo < hi) {
    const mid = Math.ceil((lo + hi) / 2);
    let candidate = mid;
    if (candidate > 0) {
      const code = text.charCodeAt(candidate - 1);
      if (code >= 0xd800 && code <= 0xdbff) {
        candidate -= 1;
      }
    }
    if (utf8ByteLength(text.slice(0, candidate)) <= maxBytes) {
      lo = mid;
    } else {
      hi = mid - 1;
    }
  }
  let end = lo;
  if (end > 0) {
    const code = text.charCodeAt(end - 1);
    if (code >= 0xd800 && code <= 0xdbff) {
      end -= 1;
    }
  }
  return text.slice(0, end);
}

export function formatBoundedMcpToolResult(
  payload: unknown,
  options: {
    maxBytes?: number;
    extraSecrets?: readonly string[];
  } = {},
): string {
  const maxBytes = Math.max(512, options.maxBytes ?? MCP_MAX_TOOL_RESULT_BYTES);
  const rawJson = JSON.stringify(payload, null, 2) ?? 'null';
  const scrubbed = scrubMcpText(rawJson, options.extraSecrets);
  const originalBytes = utf8ByteLength(scrubbed);
  if (originalBytes <= maxBytes) {
    return scrubbed;
  }

  const summary = JSON.parse(
    scrubMcpText(JSON.stringify(extractCompactSummary(payload)), options.extraSecrets),
  ) as Record<string, unknown>;
  const hint = `Response (${originalBytes} bytes) exceeded the ${maxBytes}-byte MCP context budget and was truncated. Narrow the request with pagination, filters, or a smaller limit.`;

  const baseEnvelope = {
    truncated: true,
    originalBytes,
    maxBytes,
    omittedBytes: originalBytes,
    summary,
    preview: '',
    hint,
  };
  const overheadBytes = utf8ByteLength(JSON.stringify(baseEnvelope, null, 2));
  const previewBudget = Math.max(0, maxBytes - overheadBytes - 64);

  let preview = sliceUtf8Prefix(scrubbed, previewBudget);
  let serialized = JSON.stringify(
    {
      ...baseEnvelope,
      omittedBytes: Math.max(0, originalBytes - utf8ByteLength(preview)),
      preview,
    },
    null,
    2,
  );

  while (utf8ByteLength(serialized) > maxBytes && preview.length > 0) {
    const excess = utf8ByteLength(serialized) - maxBytes;
    const shrinkBy = Math.max(32, Math.ceil(excess * 1.25));
    preview = sliceUtf8Prefix(preview, Math.max(0, utf8ByteLength(preview) - shrinkBy));
    serialized = JSON.stringify(
      {
        ...baseEnvelope,
        omittedBytes: Math.max(0, originalBytes - utf8ByteLength(preview)),
        preview,
      },
      null,
      2,
    );
  }

  return serialized;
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
