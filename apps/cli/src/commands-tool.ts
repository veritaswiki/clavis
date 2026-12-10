import {
  MCP_TOOLS,
  type GatewayInvokeResultDTO,
  type GatewayProbeResultDTO,
  type MailManageAction,
  type ServiceCredentialDTO,
} from '@clavis/shared/gateway/types';
import { flagValue, hasFlag } from './args';
import { callMcpTool } from './client';
import { emitJsonResult, fail, parseOptionalNumber, resolveApprovalStep, writeJson } from './commands-helpers';
import type { ClavisCliConfig, CliIO, ParsedFlags } from './types';

const MAIL_MANAGE_ACTIONS = new Set<MailManageAction>([
  'mark_read', 'archive', 'unarchive', 'delete', 'pause_alias', 'resume_alias',
]);
const MAIL_MANAGE_MESSAGE_REQUIRED = new Set<MailManageAction>([
  'mark_read', 'archive', 'unarchive', 'delete',
]);
const HEADER_CRLF_RE = /[\r\n\0]/;

function parseHeaders(rawHeaders: string[]): { ok: true; headers: Record<string, string> } | { ok: false; error: string } {
  const headers: Record<string, string> = {};
  for (const h of rawHeaders) {
    const idx = h.indexOf(':');
    const name = idx > 0 ? h.slice(0, idx).trim() : '';
    const value = idx > 0 ? h.slice(idx + 1).trim() : '';
    if (idx <= 0 || !name || HEADER_CRLF_RE.test(name) || HEADER_CRLF_RE.test(value)) {
      return { ok: false, error: `Invalid --header "${h}". Expected "Name: Value"` };
    }
    headers[name] = value;
  }
  return { ok: true, headers };
}

async function runHttpTool(
  rest: string[],
  parsed: ParsedFlags,
  config: ClavisCliConfig,
  io: CliIO,
  fetchImpl: typeof fetch,
): Promise<number> {
  const service = rest[0] ?? flagValue(parsed, 'service');
  const method = (rest[1] ?? flagValue(parsed, 'method') ?? 'GET').toUpperCase();
  const url = rest[2] ?? flagValue(parsed, 'url');
  if (!service || !url) return fail(io, 'clavis tool http <service> <method> <url> [--body ...] [--header K:V]');

  const headerResult = parseHeaders(parsed.flags.header ?? []);
  if (!headerResult.ok) return fail(io, headerResult.error);

  const costResult = parseOptionalNumber(
    parsed, 'cost', (v) => Number.isFinite(v) && v >= 0, '--cost must be a non-negative finite number',
  );
  if (!costResult.ok) return fail(io, costResult.error);

  const body = flagValue(parsed, 'body');
  let approvalId = flagValue(parsed, 'approval-id');
  const wait = hasFlag(parsed, 'wait');

  for (let attempt = 0; attempt < 2; attempt += 1) {
    const { data } = await callMcpTool<GatewayInvokeResultDTO>(
      config,
      MCP_TOOLS.httpRequest,
      {
        service,
        method,
        url,
        ...(Object.keys(headerResult.headers).length ? { headers: headerResult.headers } : {}),
        ...(body !== undefined ? { body } : {}),
        ...(costResult.value !== undefined ? { costEstimateUsd: costResult.value } : {}),
        ...(approvalId ? { approvalId } : {}),
      },
      fetchImpl,
      io.requestTimeoutMs,
    );
    if (data.outcome === 'pending_approval' && data.approval) {
      const step = await resolveApprovalStep(config, data.approval, wait, attempt, io, fetchImpl);
      if (step.action === 'retry') {
        approvalId = step.approvalId;
        continue;
      }
      if (step.action === 'stop') {
        io.stderr(`Approval ${step.resolved.status}: ${step.resolved.id}\n`);
        writeJson(io, { ...data, approval: step.resolved });
        return 1;
      }
    }
    writeJson(io, data);
    return data.outcome === 'worked' ? 0 : data.outcome === 'pending_approval' ? 3 : 1;
  }
  return 1;
}

export async function runToolCommand(
  sub: string | undefined,
  rest: string[],
  parsed: ParsedFlags,
  config: ClavisCliConfig,
  io: CliIO,
  fetchImpl: typeof fetch,
): Promise<number> {
  if (sub === 'list') {
    const { data } = await callMcpTool<{ services: ServiceCredentialDTO[] }>(
      config, MCP_TOOLS.listServices, {}, fetchImpl, io.requestTimeoutMs,
    );
    writeJson(io, data);
    return 0;
  }

  if (sub === 'probe') {
    const service = rest[0] ?? flagValue(parsed, 'service');
    const url = flagValue(parsed, 'url');
    if (!service) return fail(io, 'clavis tool probe <service> [--url <https://...>]');
    const { isError, data } = await callMcpTool<{ ok: boolean; probe?: GatewayProbeResultDTO; error?: string }>(
      config, MCP_TOOLS.probeService, { service, ...(url ? { url } : {}) }, fetchImpl, io.requestTimeoutMs,
    );
    return emitJsonResult(io, data, isError);
  }

  if (sub === 'http') return runHttpTool(rest, parsed, config, io, fetchImpl);

  if (sub === 'mail-read') {
    const identityId = flagValue(parsed, 'identity');
    const limitResult = parseOptionalNumber(
      parsed, 'limit', (v) => Number.isInteger(v) && v >= 1 && v <= 20, '--limit must be an integer between 1 and 20',
    );
    if (!limitResult.ok) return fail(io, limitResult.error);
    const { isError, data } = await callMcpTool<Record<string, unknown>>(
      config,
      MCP_TOOLS.mailRead,
      { ...(identityId ? { identityId } : {}), ...(limitResult.value !== undefined ? { limit: limitResult.value } : {}) },
      fetchImpl,
      io.requestTimeoutMs,
    );
    return emitJsonResult(io, data, isError);
  }

  if (sub === 'mail-draft') {
    const identityId = flagValue(parsed, 'identity');
    const toAddress = flagValue(parsed, 'to');
    const subject = flagValue(parsed, 'subject');
    const body = flagValue(parsed, 'body') ?? '';
    if (!identityId || !toAddress || !subject) {
      return fail(io, 'clavis tool mail-draft requires --identity <id> --to <email> --subject <subject>');
    }
    const { isError, data } = await callMcpTool<Record<string, unknown>>(
      config, MCP_TOOLS.mailDraft, { identityId, toAddress, subject, body }, fetchImpl, io.requestTimeoutMs,
    );
    return emitJsonResult(io, data, isError);
  }

  if (sub === 'mail-manage') {
    const actionRaw = flagValue(parsed, 'action') ?? rest[0];
    const identityId = flagValue(parsed, 'identity');
    const messageId = flagValue(parsed, 'message');
    if (!actionRaw || !MAIL_MANAGE_ACTIONS.has(actionRaw as MailManageAction)) {
      return fail(io, `clavis tool mail-manage requires a valid action (${[...MAIL_MANAGE_ACTIONS].join(', ')})`);
    }
    const action = actionRaw as MailManageAction;
    if (!identityId) return fail(io, 'clavis tool mail-manage requires --identity <id>');
    if (MAIL_MANAGE_MESSAGE_REQUIRED.has(action) && !messageId) {
      return fail(io, `clavis tool mail-manage ${action} requires --message <id>`);
    }
    const { isError, data } = await callMcpTool<Record<string, unknown>>(
      config,
      MCP_TOOLS.mailManage,
      { action, identityId, ...(messageId ? { messageId } : {}) },
      fetchImpl,
      io.requestTimeoutMs,
    );
    return emitJsonResult(io, data, isError);
  }

  io.stderr(`Unknown tool subcommand: ${sub ?? '(none)'}\n`);
  return 2;
}
