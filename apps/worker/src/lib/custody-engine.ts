import {
  computeApprovalScopeDigest,
  httpMethodToToolName,
  scrubResponseHeaders,
  scrubSecretFromText,
  type ApprovalRequestDTO,
  type GatewayInvokeResultDTO,
  type ServiceCredentialDTO,
} from '@clavis/shared';
import type { AgentPrincipal } from '../durable/gateway';
import type { AuthorizeRpcResult } from '../durable/rpc-contracts';
import type { Env } from '../env';
import { getGatewayStub } from './account';
import { doRpc } from './do';
import { broadcastRealtime } from './effects';
import { fetchWithTimeout, readBoundedResponseText } from './fetch';
import { extractBearerToken } from './http';
import {
  collectDerivedSecretsToScrub,
  prepareOutboundRequestAuth,
} from './request-signing';
import { isNonProdEnv } from './secret-env';

const MAX_GATEWAY_RESPONSE_BYTES = 512 * 1024;

export type AuthorizeResponse = AuthorizeRpcResult;

export async function authenticateAgentRequest(
  env: Env,
  request: Request,
): Promise<AgentPrincipal | null> {
  const bearer = extractBearerToken(request.headers.get('authorization'));
  if (!bearer) return null;
  const result = await doRpc('gateway.authenticateToken', () =>
    getGatewayStub(env).authenticateTokenRpc(bearer),
  );
  return result.valid && result.principal ? result.principal : null;
}

export function filterVisibleCredentials(
  items: readonly ServiceCredentialDTO[],
  principal: AgentPrincipal,
): ServiceCredentialDTO[] {
  return items.filter((item) => {
    if (item.status !== 'active' || item.ownerMode === 'human') return false;
    if (
      item.ownerMode === 'agent' &&
      (principal.kind !== 'agent' ||
        (item.assignedAgentId !== null && item.assignedAgentId !== principal.id))
    ) {
      return false;
    }
    if (principal.kind === 'capability' && principal.credentialIds) {
      return principal.credentialIds.includes(item.id);
    }
    return true;
  });
}

export async function executeCustodyHttp(
  env: Env,
  principal: AgentPrincipal,
  input: {
    credentialId?: string;
    service?: string;
    method: string;
    url: string;
    headers?: Record<string, string>;
    body?: string;
    approvalId?: string;
    costEstimateUsd?: number;
  },
): Promise<{ status: number; result: GatewayInvokeResultDTO }> {
  const startedAt = Date.now();
  const method = input.method.toUpperCase();
  const toolName = httpMethodToToolName(method);
  let targetHost: string | null = null;
  let targetPath = '';
  try {
    const parsedUrl = new URL(input.url);
    targetHost = parsedUrl.hostname;
    targetPath = parsedUrl.pathname === '/' ? '' : parsedUrl.pathname;
  } catch {
    targetHost = null;
  }
  const actionSummary = `${method} ${targetHost ? `${targetHost}${targetPath}` : input.url}`;
  const scopeDigest = await computeApprovalScopeDigest({
    toolName,
    method,
    url: input.url,
    body: input.body ?? null,
    actionSummary,
  });
  const allowLocalhostHttp = isNonProdEnv(env);

  const authz = await doRpc('gateway.authorizeAndUnwrap', () =>
    getGatewayStub(env).authorizeAndUnwrapRpc({
      principal,
      credentialId: input.credentialId,
      service: input.service,
      connectorFamily: 'api',
      toolName,
      httpMethod: method,
      targetUrl: input.url,
      allowLocalhostHttp,
      actionSummary,
      scopeDigest,
      targetHost,
      approvalId: input.approvalId ?? null,
      costEstimateUsd: input.costEstimateUsd ?? 0,
      needSecret: true,
    }),
  );

  if (!authz.authorized) {
    if (authz.outcome === 'pending_approval' && authz.approval) {
      if (!authz.deduplicated) {
        await broadcastRealtime(env, {
          type: 'gateway.approval_requested',
          approvalId: authz.approval.id,
          agentName: authz.approval.agentName,
          service: authz.approval.service,
          scopeSummary: authz.approval.scopeSummary,
          expiresAt: authz.approval.expiresAt,
        });
      }
    } else if (authz.auditId) {
      await broadcastRealtime(env, {
        type: 'gateway.activity',
        auditId: authz.auditId,
        outcome: 'refused',
        service: input.service ?? 'unknown',
        agentName: principal.name,
        toolName,
      });
    }
    return {
      status: authz.status ?? 403,
      result: {
        outcome: authz.outcome ?? 'refused',
        auditId: authz.auditId ?? '',
        service: authz.approval?.service ?? input.service ?? 'unknown',
        toolName,
        approval: authz.approval,
        refusalReason: authz.refusalReason,
        stoppedForToday: authz.stoppedForToday,
        latencyMs: Date.now() - startedAt,
      },
    };
  }

  const cred = authz.credential!;
  const secretValue = authz.secretValue!;
  const validatedUrl = authz.targetUrl ?? input.url;
  const validatedHost = authz.targetHost ?? targetHost;

  const recordRefused = async (
    httpStatus: number,
    refusalReason: string,
    costEstimateUsd: number,
  ): Promise<{ status: number; result: GatewayInvokeResultDTO }> => {
    const rec = await doRpc('gateway.recordExecution', () =>
      getGatewayStub(env).recordExecutionRpc({
        outcome: 'refused',
        refusalReason,
        principal,
        credentialId: cred.id,
        quotaCredKey: authz.quotaCredKey ?? cred.id,
        service: cred.service,
        toolName,
        actionSummary,
        targetHost: validatedHost,
        httpMethod: method,
        httpStatus,
        costEstimateUsd,
        latencyMs: Date.now() - startedAt,
      }),
    );
    return {
      status: httpStatus,
      result: {
        outcome: 'refused',
        auditId: rec.auditId,
        service: cred.service,
        toolName,
        refusalReason,
        stoppedForToday: authz.stoppedForToday || rec.stoppedForToday,
        latencyMs: Date.now() - startedAt,
      },
    };
  };

  const upstreamUrl = new URL(validatedUrl);
  const outHeaders = new Headers();
  const outboundBody = method === 'GET' || method === 'HEAD' ? undefined : input.body;
  const fallbackExtraSecrets = collectDerivedSecretsToScrub(cred.authInjection, secretValue);
  let extraSecrets = fallbackExtraSecrets;
  try {
    extraSecrets = await prepareOutboundRequestAuth({
      method,
      url: upstreamUrl,
      headers: outHeaders,
      body: outboundBody,
      config: cred.authInjection,
      secretValue,
      callerHeaders: input.headers,
      allowLocalhostHttp,
    });
  } catch (error) {
    const rawReason = error instanceof Error ? error.message : 'Edge request signing failed';
    const safeReason = scrubSecretFromText(rawReason, secretValue, fallbackExtraSecrets).scrubbed;
    return recordRefused(403, safeReason, 0);
  }

  let upstreamResponse: Response;
  try {
    upstreamResponse = await fetchWithTimeout(upstreamUrl.toString(), {
      method,
      headers: outHeaders,
      body: outboundBody,
      redirect: 'manual',
    });
  } catch (error) {
    const rawReason = error instanceof Error ? error.message : 'Upstream network error';
    const reason = scrubSecretFromText(rawReason, secretValue, extraSecrets).scrubbed;
    return recordRefused(502, `Upstream fetch failed: ${reason}`, input.costEstimateUsd ?? 0);
  }

  const { text: rawText } = await readBoundedResponseText(
    upstreamResponse,
    MAX_GATEWAY_RESPONSE_BYTES,
    '\n[TRUNCATED_BY_CLAVIS]',
  );
  const bodyScrub = scrubSecretFromText(rawText, secretValue, extraSecrets);
  const headerScrub = scrubResponseHeaders(upstreamResponse.headers, secretValue, extraSecrets);
  const redactions = bodyScrub.redactions + headerScrub.redactions;
  const latencyMs = Date.now() - startedAt;

  const rec = await doRpc('gateway.recordExecution', () =>
    getGatewayStub(env).recordExecutionRpc({
      outcome: 'worked',
      principal,
      credentialId: cred.id,
      quotaCredKey: authz.quotaCredKey ?? cred.id,
      service: cred.service,
      toolName,
      actionSummary,
      targetHost: validatedHost,
      httpMethod: method,
      httpStatus: upstreamResponse.status,
      costEstimateUsd: input.costEstimateUsd ?? 0,
      latencyMs,
    }),
  );

  await broadcastRealtime(env, {
    type: 'gateway.activity',
    auditId: rec.auditId,
    outcome: 'worked',
    service: cred.service,
    agentName: principal.name,
    toolName,
  });

  return {
    status: 200,
    result: {
      outcome: 'worked',
      auditId: rec.auditId,
      service: cred.service,
      toolName,
      httpStatus: upstreamResponse.status,
      headers: headerScrub.headers,
      body: bodyScrub.scrubbed,
      redactedSecretsCount: redactions,
      stoppedForToday: authz.stoppedForToday || rec.stoppedForToday,
      latencyMs,
    },
  };
}
