import {
  DEFAULT_JIT_LEASE_TTL_SECONDS,
  computeApprovalScopeDigest,
  type ApprovalRequestDTO,
  type IdentityDTO,
  type JitLeaseDTO,
  type MailManageAction,
  type MailSummaryDTO,
  type PageDTO,
} from '@clavis/shared';
import type { Env } from '../env';
import type { AgentPrincipal } from '../durable/gateway';
import { getAccountStub, getGatewayStub, getIdentityStub } from './account';
import type { AuthorizeResponse } from './custody-engine';
import { DOError, doJson } from './do';
import { broadcastRealtime } from './effects';
import { createMailDraftSchema } from './gateway-schemas';
import { futureIso } from './ids';
import { deleteIdentityMail, setIdentityMailArchived } from './mail-ops';

/**
 * Non-HTTP custody tools: Clavis Mail connector (`mail.read`, `mail.draft`)
 * and controlled JIT environment-variable leasing (`jit.lease`).
 */

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const MAIL_MANAGE_ACTIONS = new Set<MailManageAction>([
  'mark_read',
  'archive',
  'unarchive',
  'delete',
  'pause_alias',
  'resume_alias',
]);
const MESSAGE_SCOPED_MANAGE_ACTIONS = new Set<MailManageAction>([
  'mark_read',
  'archive',
  'unarchive',
  'delete',
]);

/**
 * Mail connector custody operations (`mail.read`, `mail.draft`, `mail.manage`).
 */
export async function executeCustodyMail(
  env: Env,
  principal: AgentPrincipal,
  input: {
    toolName: 'mail.read' | 'mail.draft' | 'mail.manage';
    identityId?: string;
    messageId?: string;
    action?: MailManageAction;
    toAddress?: string;
    subject?: string;
    body?: string;
    limit?: number;
  },
): Promise<{ status: number; data?: unknown; error?: string; auditId?: string; stoppedForToday?: boolean }> {
  const startedAt = Date.now();
  if (input.identityId && !UUID_RE.test(input.identityId)) {
    return { status: 400, error: 'identityId must be a valid UUID' };
  }
  if (input.messageId && !UUID_RE.test(input.messageId)) {
    return { status: 400, error: 'messageId must be a valid UUID' };
  }
  if (input.toolName === 'mail.draft') {
    const parsedDraft = createMailDraftSchema.safeParse({
      identityId: input.identityId,
      toAddress: input.toAddress,
      subject: input.subject,
      body: input.body ?? '',
    });
    if (!parsedDraft.success) {
      return {
        status: 400,
        error: parsedDraft.error.issues[0]?.message ?? 'Invalid mail.draft parameters',
      };
    }
    input = { ...input, ...parsedDraft.data };
  }
  if (input.toolName === 'mail.manage') {
    if (!input.action || !MAIL_MANAGE_ACTIONS.has(input.action)) {
      return {
        status: 400,
        error:
          'mail.manage requires a valid action (mark_read, archive, unarchive, delete, pause_alias, resume_alias)',
      };
    }
    if (!input.identityId) {
      return { status: 400, error: 'mail.manage requires identityId' };
    }
    if (MESSAGE_SCOPED_MANAGE_ACTIONS.has(input.action) && !input.messageId) {
      return { status: 400, error: `mail.manage action "${input.action}" requires messageId` };
    }
  }

  const actionLabel =
    input.toolName === 'mail.manage'
      ? `${input.toolName}:${input.action} (${input.identityId}${input.messageId ? `/${input.messageId}` : ''})`
      : `${input.toolName}${input.identityId ? ` (${input.identityId})` : ''}`;

  const authz = await doJson<AuthorizeResponse>(getGatewayStub(env), '/authorize', {
    method: 'POST',
    body: JSON.stringify({
      principal,
      connectorFamily: 'mail',
      service: 'Clavis Mail',
      toolName: input.toolName,
      actionSummary: actionLabel,
      needSecret: false,
    }),
  });
  if (!authz.authorized) {
    return {
      status: authz.status ?? 403,
      error: authz.refusalReason ?? 'Mail tool refused',
      auditId: authz.auditId,
      stoppedForToday: authz.stoppedForToday,
    };
  }

  // M5: Validate identityId exists in AccountDO before instantiating IdentityDO or inserting mail_drafts
  if (input.identityId) {
    try {
      await doJson<IdentityDTO>(
        getAccountStub(env),
        `/identities/${encodeURIComponent(input.identityId)}`,
      );
    } catch (err) {
      if (err instanceof DOError && err.status === 404) {
        const rec = await doJson<{ auditId: string }>(getGatewayStub(env), '/record-execution', {
          method: 'POST',
          body: JSON.stringify({
            outcome: 'refused',
            refusalReason: `Mail identity ${input.identityId} not found`,
            principal,
            credentialId: null,
            quotaCredKey: 'mail',
            service: 'Clavis Mail',
            toolName: input.toolName,
            actionSummary: `${input.toolName} (${input.identityId}) not found`,
            targetHost: 'clavis.mail',
            httpMethod: 'INTERNAL',
            httpStatus: 404,
            costEstimateUsd: 0,
            latencyMs: Date.now() - startedAt,
            countQuota: false,
          }),
        });
        return { status: 404, error: 'Mail identity not found', auditId: rec.auditId };
      }
      throw err;
    }
  }

  let data: unknown;
  if (input.toolName === 'mail.read') {
    if (input.identityId) {
      const page = await doJson<PageDTO<MailSummaryDTO>>(
        getIdentityStub(env, input.identityId),
        `/mail?limit=${Math.min(20, Math.max(1, input.limit ?? 10))}`,
      );
      data = { messages: page.items };
    } else {
      const identities = await doJson<IdentityDTO[]>(getAccountStub(env), '/identities');
      data = {
        identities: identities.map((i) => ({
          id: i.id,
          site: i.site,
          alias: i.alias,
          messageCount: i.messageCount,
          lastReceivedAt: i.lastReceivedAt,
        })),
      };
    }
  } else if (input.toolName === 'mail.draft') {
    data = await doJson(getGatewayStub(env), '/mail-drafts', {
      method: 'POST',
      body: JSON.stringify({
        agentId: principal.id,
        identityId: input.identityId,
        toAddress: input.toAddress,
        subject: input.subject,
        body: input.body ?? '',
      }),
    });
  } else {
    const identityId = input.identityId!;
    const action = input.action!;
    const actor = `agent:${principal.id}`;
    if (action === 'mark_read') {
      data = await doJson<MailSummaryDTO>(
        getIdentityStub(env, identityId),
        `/mail/${encodeURIComponent(input.messageId!)}/read`,
        { method: 'POST' },
      );
    } else if (action === 'archive' || action === 'unarchive') {
      data = await setIdentityMailArchived(env, {
        identityId,
        messageId: input.messageId!,
        archived: action === 'archive',
        actor,
        ip: null,
      });
    } else if (action === 'delete') {
      data = await deleteIdentityMail(env, {
        identityId,
        messageId: input.messageId!,
        actor,
        ip: null,
      });
    } else {
      const nextStatus = action === 'pause_alias' ? 'paused' : 'active';
      const updated = await doJson<IdentityDTO>(
        getAccountStub(env),
        `/identities/${encodeURIComponent(identityId)}`,
        {
          method: 'PATCH',
          body: JSON.stringify({ status: nextStatus }),
        },
      );
      await doJson(getIdentityStub(env, identityId), '/identity', {
        method: 'PATCH',
        body: JSON.stringify({ status: nextStatus }),
      });
      await broadcastRealtime(env, { type: 'identity.updated', identity: updated });
      data = { identity: updated };
    }
  }

  const rec = await doJson<{ auditId: string; stoppedForToday: boolean }>(
    getGatewayStub(env),
    '/record-execution',
    {
      method: 'POST',
      body: JSON.stringify({
        outcome: 'worked',
        principal,
        credentialId: null,
        quotaCredKey: 'mail',
        service: 'Clavis Mail',
        toolName: input.toolName,
        actionSummary: `${input.toolName} succeeded`,
        targetHost: 'clavis.mail',
        httpMethod: 'INTERNAL',
        httpStatus: 200,
        costEstimateUsd: 0,
        latencyMs: Date.now() - startedAt,
        countQuota: true,
      }),
    },
  );
  return {
    status: 200,
    data,
    auditId: rec.auditId,
    stoppedForToday: authz.stoppedForToday || rec.stoppedForToday,
  };
}

/**
 * Controlled JIT Lease (`clavis run --service ... -- <cmd>` fallback, Section 7.2).
 */
export async function executeCustodyJitLease(
  env: Env,
  principal: AgentPrincipal,
  input: {
    credentialId?: string;
    service?: string;
    ttlSeconds: number;
    approvalId?: string;
  },
): Promise<{
  status: number;
  lease?: JitLeaseDTO;
  approval?: ApprovalRequestDTO;
  error?: string;
  auditId?: string;
}> {
  const startedAt = Date.now();
  const actionSummary = `JIT env lease for ${input.service ?? input.credentialId ?? 'service'}`;
  const scopeDigest = await computeApprovalScopeDigest({
    toolName: 'jit.lease',
    method: 'LEASE',
    url: input.credentialId ?? input.service ?? null,
    body: String(input.ttlSeconds),
    actionSummary,
  });
  const authz = await doJson<AuthorizeResponse>(getGatewayStub(env), '/authorize', {
    method: 'POST',
    body: JSON.stringify({
      principal,
      credentialId: input.credentialId,
      service: input.service,
      connectorFamily: 'api',
      toolName: 'jit.lease',
      actionSummary,
      scopeDigest,
      approvalId: input.approvalId ?? null,
      needSecret: true,
    }),
  });
  if (!authz.authorized) {
    if (authz.outcome === 'pending_approval' && authz.approval && !authz.deduplicated) {
      await broadcastRealtime(env, {
        type: 'gateway.approval_requested',
        approvalId: authz.approval.id,
        agentName: authz.approval.agentName,
        service: authz.approval.service,
        scopeSummary: authz.approval.scopeSummary,
        expiresAt: authz.approval.expiresAt,
      });
    }
    return {
      status: authz.status ?? 403,
      approval: authz.approval,
      error: authz.refusalReason ?? 'JIT lease refused',
      auditId: authz.auditId,
    };
  }
  const cred = authz.credential!;
  const clampedTtl = Math.min(input.ttlSeconds, authz.maxLeaseTtlSeconds ?? DEFAULT_JIT_LEASE_TTL_SECONDS);
  const envVarName =
    cred.authInjection.envVarName ||
    `${cred.service.toUpperCase().replace(/[^A-Z0-9]+/g, '_')}_API_KEY`;

  const rec = await doJson<{ auditId: string }>(getGatewayStub(env), '/record-execution', {
    method: 'POST',
    body: JSON.stringify({
      outcome: 'worked',
      principal,
      credentialId: cred.id,
      quotaCredKey: authz.quotaCredKey ?? cred.id,
      service: cred.service,
      toolName: 'jit.lease',
      actionSummary: `Issued ${clampedTtl}s JIT lease (${envVarName})`,
      targetHost: null,
      httpMethod: 'LEASE',
      httpStatus: 200,
      costEstimateUsd: 0,
      latencyMs: Date.now() - startedAt,
      countQuota: true,
    }),
  });

  return {
    status: 200,
    auditId: rec.auditId,
    lease: {
      leaseId: crypto.randomUUID(),
      credentialId: cred.id,
      service: cred.service,
      envVarName,
      secretValue: authz.secretValue!,
      expiresAt: futureIso(clampedTtl),
    },
  };
}
