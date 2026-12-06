import { redactString, type MailManageAction } from '@clavis/shared';
import type { ZodError } from 'zod';
import { isUuid } from './ids';

/**
 * Anthropic MCP 4 Laws enforcement primitives for Clavis Remote MCP (`/mcp`):
 * 1. Actionable Error Messages (structured field, allowed enum values, concrete next-step hint).
 * 2. Bounded Tool Output / Tool-Result Clearing (UTF-8 byte budget + recoverable summary + preview).
 * 3. Lethal-Trifecta Egress Convergence (secret-safe scrubbing across ALL success/refusal/error paths
 *    + fail-closed rejection of caller-supplied raw credential smuggling headers).
 */

export const MCP_MAX_TOOL_RESULT_BYTES = 16_384;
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

/**
 * Headers that agents MUST NEVER supply directly in `clavis_http_request`.
 * Clavis injects real credentials at the Cloudflare edge ("No Keys in the AI").
 */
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

const encoder = new TextEncoder();

export function utf8ByteLength(text: string): number {
  return encoder.encode(text).byteLength;
}

/**
 * Scrubs raw secrets, Bearer/Basic auth headers, JWTs, PEM blocks, cookies, provider API
 * keys, Clavis tokens (`clv_ag_*`, `clv_cap_*`, `clvs_*`, `clvat_*`), and explicit runtime
 * secrets without corrupting legitimate email addresses or hostnames in mail/API outputs.
 */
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

/**
 * Builds a JSON-RPC 2.0 actionable error payload with secret-safe scrubbing across
 * `message` and `error.data.hint`.
 */
export function buildActionableRpcError(
  id: string | number | null | undefined,
  code: number,
  spec: ActionableErrorSpec,
): ActionableRpcErrorPayload {
  const safeSummary = scrubMcpText(spec.summary, spec.extraSecrets);
  const safeHint = scrubMcpText(spec.hint, spec.extraSecrets);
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
        ...(spec.field ? { field: spec.field } : {}),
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

/**
 * Detects caller-supplied raw credential headers in `clavis_http_request`.
 * Returns the first offending header name (lowercased) or `null` if clean.
 */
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

/**
 * Validates `clavis_mail_manage` arguments upfront and returns an actionable error
 * if required fields or enum values are invalid, or `null` when valid.
 */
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
  // Binary search UTF-16 code-unit length while avoiding split surrogate pairs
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

/**
 * Serializes, secret-scrubs, and byte-bounds an MCP tool text result.
 * - Normal payloads (`<= maxBytes`) return clean scrubbed JSON unchanged.
 * - Oversized payloads (`> maxBytes`) return a valid bounded JSON envelope with
 *   `truncated: true`, `originalBytes`, `maxBytes`, `omittedBytes`, `summary`, `preview`,
 *   and an actionable `hint`, guaranteed to fit within `maxBytes` UTF-8 bytes.
 */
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

  // Tighten preview if JSON escaping expanded bytes beyond maxBytes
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
