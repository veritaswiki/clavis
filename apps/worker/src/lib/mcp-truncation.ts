import { utf8ByteLength } from './mcp-body';
import { scrubMcpText } from './mcp-errors';

export const MCP_MAX_TOOL_RESULT_BYTES = 16_384;

const SUMMARY_SCALAR_KEYS = [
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

function extractCompactSummary(payload: unknown): Record<string, unknown> {
  if (!payload || typeof payload !== 'object' || Array.isArray(payload)) return {};
  const src = payload as Record<string, unknown>;
  const summary: Record<string, unknown> = {};
  for (const key of SUMMARY_SCALAR_KEYS) {
    const v = src[key];
    if (v === undefined) continue;
    if (typeof v === 'string') {
      summary[key] = v.length > 240 ? `${v.slice(0, 240)}...` : v;
    } else if (typeof v === 'number' || typeof v === 'boolean' || v === null) {
      summary[key] = v;
    }
  }
  if (Array.isArray(src.services)) summary.serviceCount = src.services.length;
  if (src.approval && typeof src.approval === 'object') {
    const app = src.approval as Record<string, unknown>;
    summary.approvalId = app.id;
    summary.approvalStatus = app.status;
  }
  return summary;
}

function trimHighSurrogate(text: string, index: number): number {
  if (index <= 0) return 0;
  const code = text.charCodeAt(index - 1);
  return code >= 0xd800 && code <= 0xdbff ? index - 1 : index;
}

function sliceUtf8Prefix(text: string, maxBytes: number): string {
  if (maxBytes <= 0) return '';
  if (utf8ByteLength(text) <= maxBytes) return text;
  let lo = 0;
  let hi = text.length;
  while (lo < hi) {
    const mid = Math.ceil((lo + hi) / 2);
    const candidate = trimHighSurrogate(text, mid);
    if (utf8ByteLength(text.slice(0, candidate)) <= maxBytes) lo = mid;
    else hi = mid - 1;
  }
  return text.slice(0, trimHighSurrogate(text, lo));
}

export function formatBoundedMcpToolResult(
  payload: unknown,
  options: { maxBytes?: number; extraSecrets?: readonly string[] } = {},
): string {
  const maxBytes = Math.max(512, options.maxBytes ?? MCP_MAX_TOOL_RESULT_BYTES);
  const rawJson = JSON.stringify(payload, null, 2) ?? 'null';
  const scrubbed = scrubMcpText(rawJson, options.extraSecrets);
  const originalBytes = utf8ByteLength(scrubbed);
  if (originalBytes <= maxBytes) return scrubbed;

  const summary = JSON.parse(
    scrubMcpText(JSON.stringify(extractCompactSummary(payload)), options.extraSecrets),
  ) as Record<string, unknown>;
  const hint = `Response (${originalBytes} bytes) exceeded the ${maxBytes}-byte MCP context budget and was truncated. Narrow the request with pagination, filters, or a smaller limit.`;

  const serialize = (preview: string, activeSummary: Record<string, unknown>): string =>
    JSON.stringify(
      {
        truncated: true,
        originalBytes,
        maxBytes,
        omittedBytes: Math.max(0, originalBytes - utf8ByteLength(preview)),
        summary: activeSummary,
        preview,
        hint,
      },
      null,
      2,
    );

  const overheadBytes = utf8ByteLength(serialize('', summary));
  let activeSummary = summary;
  let preview = sliceUtf8Prefix(scrubbed, Math.max(0, maxBytes - overheadBytes - 64));
  let serialized = serialize(preview, activeSummary);

  while (utf8ByteLength(serialized) > maxBytes && preview.length > 0) {
    const excess = utf8ByteLength(serialized) - maxBytes;
    const shrinkBy = Math.max(32, Math.ceil(excess * 1.25));
    preview = sliceUtf8Prefix(preview, Math.max(0, utf8ByteLength(preview) - shrinkBy));
    serialized = serialize(preview, activeSummary);
  }

  if (utf8ByteLength(serialized) > maxBytes) {
    const trimmedSummary: Record<string, unknown> = { ...activeSummary };
    const keys = Object.keys(trimmedSummary);
    while (keys.length > 0 && utf8ByteLength(serialized) > maxBytes) {
      delete trimmedSummary[keys.pop()!];
      activeSummary = trimmedSummary;
      serialized = serialize('', activeSummary);
    }
  }

  return serialized;
}
