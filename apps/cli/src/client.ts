import {
  DEFAULT_APPROVAL_TIMEOUT_MS,
  DEFAULT_POLL_INTERVAL_MS,
  MCP_TOOLS,
  type ApprovalRequestDTO,
  type JitLeaseDTO,
} from '@clavis/shared/gateway/types';
import { API_PATHS } from '@clavis/shared/types';
import type { ClavisCliConfig, CliIO } from './types';

export async function callMcpTool<T>(
  config: ClavisCliConfig,
  toolName: string,
  args: Record<string, unknown>,
  fetchImpl: typeof fetch,
): Promise<{ isError: boolean; data: T }> {
  const response = await fetchImpl(`${config.baseUrl}${API_PATHS.mcp}`, {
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
  });
  const body = (await response.json().catch(() => null)) as {
    result?: { content?: Array<{ text?: string }>; isError?: boolean };
    error?: { message?: string };
  } | null;
  if (!response.ok || body?.error) {
    throw new Error(body?.error?.message ?? `MCP request failed (${response.status})`);
  }
  const text = body?.result?.content?.[0]?.text ?? '{}';
  return {
    isError: Boolean(body?.result?.isError),
    data: JSON.parse(text) as T,
  };
}

export async function waitForApproval(
  config: ClavisCliConfig,
  approval: ApprovalRequestDTO,
  io: CliIO,
  fetchImpl: typeof fetch,
): Promise<ApprovalRequestDTO> {
  const sleep = io.sleep ?? ((ms: number) => new Promise((resolve) => setTimeout(resolve, ms)));
  io.stderr(
    `[clavis] Waiting for Touch ID / Face ID approval (${approval.id}) on ${approval.service} — ${approval.scopeSummary}\n`,
  );
  const parsedExpiry = Date.parse(approval.expiresAt);
  const fallbackDeadline = Date.now() + DEFAULT_APPROVAL_TIMEOUT_MS;
  const deadline = Number.isFinite(parsedExpiry)
    ? Math.min(parsedExpiry, fallbackDeadline)
    : fallbackDeadline;
  while (Date.now() < deadline) {
    await sleep(DEFAULT_POLL_INTERVAL_MS);
    const check = await callMcpTool<{ approval: ApprovalRequestDTO }>(
      config,
      MCP_TOOLS.checkApproval,
      { approvalId: approval.id },
      fetchImpl,
    );
    if (check.data.approval.status !== 'pending') {
      return check.data.approval;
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
): Promise<JitLeaseResponse> {
  const resp = await fetchImpl(`${config.baseUrl}${API_PATHS.gatewayLease}`, {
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
  });
  const body = (await resp.json().catch(() => null)) as JitLeaseResponse['body'];
  return { status: resp.status, ok: resp.ok, body };
}
