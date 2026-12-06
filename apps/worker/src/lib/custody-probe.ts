import {
  scrubSecretFromText,
  type AuthInjectionConfig,
  type GatewayProbeResultDTO,
  type ServiceCredentialDTO,
} from '@clavis/shared';
import type { AgentPrincipal } from '../durable/gateway';
import type { Env } from '../env';
import { getGatewayStub } from './account';
import { doPost, doRpc } from './do';
import { fetchWithTimeout } from './fetch';
import { futureIso } from './ids';
import { collectDerivedSecretsToScrub, prepareOutboundRequestAuth } from './request-signing';
import { isNonProdEnv } from './secret-env';

/**
 * Plaintext-free live connectivity probes (`credential.probe`) for both AI agents
 * and the Owner Console (M1: probes Human-Only & agent-assigned keys without
 * consuming AI quotas).
 */

async function runUpstreamProbe(
  targetUrl: string,
  authInjection: AuthInjectionConfig,
  secretValue: string,
  allowLocalhostHttp: boolean,
): Promise<{ httpStatus: number | null; reachable: boolean; error: string | null }> {
  const reqUrl = new URL(targetUrl);
  const outHeaders = new Headers();
  const extraSecrets = collectDerivedSecretsToScrub(authInjection, secretValue);
  try {
    await prepareOutboundRequestAuth({
      method: 'GET',
      url: reqUrl,
      headers: outHeaders,
      config: authInjection,
      secretValue,
      allowLocalhostHttp,
    });
    const resp = await fetchWithTimeout(reqUrl.toString(), {
      method: 'GET',
      headers: outHeaders,
      redirect: 'manual',
    });
    return {
      httpStatus: resp.status,
      reachable: resp.status >= 200 && resp.status < 400,
      error: null,
    };
  } catch (error) {
    const rawMsg = error instanceof Error ? error.message : 'Probe network error';
    return {
      httpStatus: null,
      reachable: false,
      error: scrubSecretFromText(rawMsg, secretValue, extraSecrets).scrubbed,
    };
  }
}

/**
 * Plaintext-free live connectivity probe (`proxy_only`, Section 7.3) for agents.
 */
export async function executeCustodyProbe(
  env: Env,
  principal: AgentPrincipal,
  input: { credentialId?: string; service?: string; url?: string },
): Promise<{ status: number; probe?: GatewayProbeResultDTO; error?: string; auditId?: string }> {
  const startedAt = Date.now();
  const allowLocalhostHttp = isNonProdEnv(env);
  // M3: Pass targetUrl into /authorize so SSRF/whitelist validation runs (and audits refusals) before unwrapping
  const authz = await doRpc('gateway.authorizeAndUnwrap', () =>
    getGatewayStub(env).authorizeAndUnwrapRpc({
      principal,
      credentialId: input.credentialId,
      service: input.service,
      connectorFamily: 'api',
      toolName: 'credential.probe',
      httpMethod: 'GET',
      targetUrl: input.url ?? null,
      allowLocalhostHttp,
      actionSummary: `Plaintext-free probe (${input.service ?? input.credentialId ?? 'service'})`,
      targetHost: null,
      needSecret: true,
    }),
  );
  if (!authz.authorized) {
    return {
      status: authz.status ?? 403,
      error: authz.refusalReason ?? 'Probe refused',
      auditId: authz.auditId,
    };
  }
  const cred = authz.credential!;
  const secretValue = authz.secretValue!;
  const validatedUrl =
    authz.targetUrl ??
    input.url ??
    cred.probeUrl ??
    `https://${cred.allowedDomains[0].replace(/^\*\./, '')}/`;
  const validatedHost = authz.targetHost ?? new URL(validatedUrl).hostname;

  const outcome = await runUpstreamProbe(
    validatedUrl,
    cred.authInjection,
    secretValue,
    allowLocalhostHttp,
  );
  const latencyMs = Date.now() - startedAt;

  const rec = await doRpc('gateway.recordExecution', () =>
    getGatewayStub(env).recordExecutionRpc({
      outcome: 'worked',
      principal,
      credentialId: cred.id,
      quotaCredKey: authz.quotaCredKey ?? cred.id,
      service: cred.service,
      toolName: 'credential.probe',
      actionSummary: `Plaintext-free probe ${validatedHost}`,
      targetHost: validatedHost,
      httpMethod: 'GET',
      httpStatus: outcome.httpStatus,
      costEstimateUsd: 0,
      latencyMs,
    }),
  );

  return {
    status: 200,
    auditId: rec.auditId,
    probe: {
      credentialId: cred.id,
      service: cred.service,
      reachable: outcome.reachable,
      httpStatus: outcome.httpStatus,
      latencyMs,
      targetHost: validatedHost,
      checkedAt: new Date().toISOString(),
      error: outcome.error,
    },
  };
}

/**
 * Owner plaintext-free probe directly from Console (M1: works on Human Only &
 * agent-assigned keys without burning AI quotas).
 */
export async function executeOwnerProbe(
  env: Env,
  credentialId: string,
  probeUrl?: string,
): Promise<
  | { ok: true; probe: GatewayProbeResultDTO; auditId: string }
  | { ok: false; status: number; error: string; auditId?: string }
> {
  const startedAt = Date.now();
  const allowLocalhostHttp = isNonProdEnv(env);
  const prep = await doPost<{
    authorized: boolean;
    status?: number;
    error?: string;
    auditId?: string;
    credential?: ServiceCredentialDTO;
    secretValue?: string;
    targetUrl?: string;
    targetHost?: string;
  }>(getGatewayStub(env), '/owner-unwrap', {
    credentialId,
    toolName: 'credential.probe',
    httpMethod: 'GET',
    url: probeUrl,
    allowLocalhostHttp,
  });
  if (!prep.authorized || !prep.credential || !prep.secretValue || !prep.targetUrl || !prep.targetHost) {
    return {
      ok: false,
      status: prep.status ?? 403,
      error: prep.error ?? 'Probe failed',
      auditId: prep.auditId,
    };
  }

  const cred = prep.credential;
  const outcome = await runUpstreamProbe(
    prep.targetUrl,
    cred.authInjection,
    prep.secretValue,
    allowLocalhostHttp,
  );
  const latencyMs = Date.now() - startedAt;

  const ownerPrincipal: AgentPrincipal = {
    kind: 'agent',
    id: 'owner-console',
    name: 'Owner Console',
    status: 'connected',
    defaultTier: 'read',
    expiresAt: futureIso(60),
    killedAt: null,
  };
  const targetHost = prep.targetHost;
  const rec = await doRpc('gateway.recordExecution', () =>
    getGatewayStub(env).recordExecutionRpc({
      outcome: 'worked',
      principal: ownerPrincipal,
      credentialId: cred.id,
      quotaCredKey: cred.id,
      service: cred.service,
      toolName: 'credential.probe',
      actionSummary: `Owner console probe ${targetHost}`,
      targetHost,
      httpMethod: 'GET',
      httpStatus: outcome.httpStatus,
      costEstimateUsd: 0,
      latencyMs,
    }),
  );

  return {
    ok: true,
    probe: {
      credentialId: cred.id,
      service: cred.service,
      reachable: outcome.reachable,
      httpStatus: outcome.httpStatus,
      latencyMs,
      targetHost: prep.targetHost,
      checkedAt: new Date().toISOString(),
      error: outcome.error,
    },
    auditId: rec.auditId,
  };
}
