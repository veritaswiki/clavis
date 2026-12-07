import { scrubSecretFromText } from '@clavis/shared/gateway';
import {
  DEFAULT_APPROVAL_TIMEOUT_MS,
  DEFAULT_POLL_INTERVAL_MS,
  MCP_TOOLS,
  type ApprovalRequestDTO,
  type JitLeaseDTO,
} from '@clavis/shared/gateway/types';
import { API_PATHS } from '@clavis/shared/types';
import type { ClavisCliConfig, CliIO } from './types';

export const DEFAULT_REQUEST_TIMEOUT_MS = 15_000;
export const MAX_APPROVAL_POLL_ERRORS = 3;
const MAX_APPROVAL_POLL_BACKOFF_MS = 10_000;

const VALID_APPROVAL_STATUSES = new Set<ApprovalRequestDTO['status']>([
  'pending',
  'approved',
  'refused',
  'expired',
]);

class McpRequestError extends Error {
  readonly status?: number;
  readonly transient: boolean;

  constructor(message: string, options: { status?: number; transient: boolean }) {
    super(message);
    this.name = 'McpRequestError';
    this.status = options.status;
    this.transient = options.transient;
  }
}

async function fetchWithTimeout(
  url: string,
  init: RequestInit,
  fetchImpl: typeof fetch,
  timeoutMs: number,
  token: string,
): Promise<Response> {
  const effectiveTimeoutMs =
    Number.isFinite(timeoutMs) && timeoutMs > 0 ? timeoutMs : DEFAULT_REQUEST_TIMEOUT_MS;
  const controller = new AbortController();
  let timedOut = false;
  const timer = setTimeout(() => {
    timedOut = true;
    controller.abort();
  }, effectiveTimeoutMs);

  try {
    return await fetchImpl(url, { ...init, signal: controller.signal });
  } catch (error) {
    if (timedOut || (error instanceof Error && error.name === 'AbortError')) {
      const safeMsg = scrubSecretFromText(
        `Request timed out after ${effectiveTimeoutMs}ms`,
        token,
      ).scrubbed;
      throw new McpRequestError(safeMsg, { transient: true });
    }
    const rawMsg = error instanceof Error && error.message ? error.message : 'Network request failed';
    const safeMsg = scrubSecretFromText(rawMsg, token).scrubbed;
    throw new McpRequestError(safeMsg, { transient: true });
  } finally {
    clearTimeout(timer);
  }
}

export async function callMcpTool<T>(
  config: ClavisCliConfig,
  toolName: string,
  args: Record<string, unknown>,
  fetchImpl: typeof fetch,
  timeoutMs: number = DEFAULT_REQUEST_TIMEOUT_MS,
): Promise<{ isError: boolean; data: T }> {
  const response = await fetchWithTimeout(
    `${config.baseUrl}${API_PATHS.mcp}`,
    {
      method: 'POST',
      headers: {
        authorization: `Bearer ${config.token}`,
        'content-type': 'application/json',
      },
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 1,
        method: 'tools/call',
        params: { name: toolName, arguments: args },
      }),
    },
    fetchImpl,
    timeoutMs,
    config.token,
  );
  const body = (await response.json().catch(() => null)) as {
    result?: { content?: Array<{ text?: string }>; isError?: boolean };
    error?: { message?: string };
  } | null;
  if (!response.ok || body?.error) {
    const rawMsg =
      typeof body?.error?.message === 'string' && body.error.message
        ? body.error.message
        : `MCP request failed (${response.status})`;
    const safeMsg = scrubSecretFromText(rawMsg, config.token).scrubbed;
    throw new McpRequestError(safeMsg, {
      status: response.status,
      transient: response.status >= 500,
    });
  }
  const rawText = body?.result?.content?.[0]?.text;
  if (rawText !== undefined && typeof rawText !== 'string') {
    throw new Error('Malformed MCP tool response payload');
  }
  const text = rawText ?? '{}';
  let data: T;
  try {
    data = JSON.parse(text) as T;
  } catch {
    throw new Error('Malformed MCP tool response payload');
  }
  return {
    isError: Boolean(body?.result?.isError),
    data,
  };
}

export async function waitForApproval(
  config: ClavisCliConfig,
  approval: ApprovalRequestDTO,
  io: CliIO,
  fetchImpl: typeof fetch,
): Promise<ApprovalRequestDTO> {
  const sleep = io.sleep ?? ((ms: number) => new Promise((resolve) => setTimeout(resolve, ms)));
  const timeoutMs = io.requestTimeoutMs ?? DEFAULT_REQUEST_TIMEOUT_MS;
  const safeScope = scrubSecretFromText(approval.scopeSummary ?? '', config.token).scrubbed;
  io.stderr(
    `[clavis] Waiting for Touch ID / Face ID approval (${approval.id}) on ${approval.service} — ${safeScope}\n`,
  );
  const parsedExpiry = Date.parse(approval.expiresAt);
  const fallbackDeadline = Date.now() + DEFAULT_APPROVAL_TIMEOUT_MS;
  const deadline = Number.isFinite(parsedExpiry)
    ? Math.min(parsedExpiry, fallbackDeadline)
    : fallbackDeadline;
  let consecutiveErrors = 0;

  while (Date.now() < deadline) {
    const pollDelayMs =
      consecutiveErrors === 0
        ? DEFAULT_POLL_INTERVAL_MS
        : Math.min(DEFAULT_POLL_INTERVAL_MS * 2 ** consecutiveErrors, MAX_APPROVAL_POLL_BACKOFF_MS);
    await sleep(pollDelayMs);

    let check: { isError: boolean; data: { approval?: ApprovalRequestDTO } };
    try {
      check = await callMcpTool<{ approval?: ApprovalRequestDTO }>(
        config,
        MCP_TOOLS.checkApproval,
        { approvalId: approval.id },
        fetchImpl,
        timeoutMs,
      );
    } catch (error) {
      if (error instanceof McpRequestError && error.transient) {
        consecutiveErrors += 1;
        if (consecutiveErrors >= MAX_APPROVAL_POLL_ERRORS) {
          throw error;
        }
        continue;
      }
      throw error;
    }

    const nextApproval = check.data?.approval;
    if (
      !nextApproval ||
      typeof nextApproval !== 'object' ||
      typeof nextApproval.status !== 'string' ||
      !VALID_APPROVAL_STATUSES.has(nextApproval.status)
    ) {
      throw new Error('Malformed approval status response');
    }
    consecutiveErrors = 0;
    if (nextApproval.status !== 'pending') {
      return nextApproval;
    }
  }
  return { ...approval, status: 'expired' };
}

export interface JitLeaseResponse {
  status: number;
  ok: boolean;
  body: {
    outcome?: string;
    lease?: JitLeaseDTO;
    approval?: ApprovalRequestDTO;
    error?: { message?: string };
  } | null;
}

export async function requestJitLease(
  config: ClavisCliConfig,
  params: { service: string; ttlSeconds: number; approvalId?: string },
  fetchImpl: typeof fetch,
  timeoutMs: number = DEFAULT_REQUEST_TIMEOUT_MS,
): Promise<JitLeaseResponse> {
  const resp = await fetchWithTimeout(
    `${config.baseUrl}${API_PATHS.gatewayLease}`,
    {
      method: 'POST',
      headers: {
        authorization: `Bearer ${config.token}`,
        'content-type': 'application/json',
      },
      body: JSON.stringify({
        service: params.service,
        ttlSeconds: params.ttlSeconds,
        ...(params.approvalId ? { approvalId: params.approvalId } : {}),
      }),
    },
    fetchImpl,
    timeoutMs,
    config.token,
  );
  const body = (await resp.json().catch(() => null)) as JitLeaseResponse['body'];
  return { status: resp.status, ok: resp.ok, body };
}
