import { Hono } from 'hono';
import { getCookie } from 'hono/cookie';
import {
  evaluateAllFeatureFlags,
  FEATURE_FLAGS,
  HOST_SESSION_COOKIE,
  isFeatureFlagKey,
  parseFeatureFlagOverrides,
  type AuditCheckpointPayloadDTO,
  type AuditVerificationDTO,
  type FeatureFlagOverride,
  type FeatureFlagOverrides,
} from '@clavis/shared';
import { AUDIT_CHAIN_HASH_ALGORITHM } from '@clavis/shared/audit-chain';
import { verifyHybridAuditPayload } from '@clavis/shared/pq';
import type { AppEnv } from '../env';
import { getAccountStub, getGatewayStub, getVaultStub } from '../lib/account';
import { requireAuthZ } from '../lib/authz-pdp';
import { DOError, doRpc } from '../lib/do';
import { recordAudit } from '../lib/effects';
import { apiError, isHttpsRequest, safeJsonObject } from '../lib/http';
import { nowIso } from '../lib/ids';
import { getKekPosture } from '../lib/kek-wrap';
import { requireAuth, requireWeb } from '../middleware';
import { buildSecurityPosture } from '../lib/security-posture';

interface DoFailure {
  status?: number;
  code?: string;
  error?: string;
}

const trimOrNull = (value: unknown): string | null =>
  typeof value === 'string' && value.trim() ? value.trim() : null;

const isPlainObject = (value: unknown): value is Record<string, unknown> =>
  Boolean(value) && typeof value === 'object' && !Array.isArray(value);

function throwDoError(res: DoFailure, status: number, code: string, message: string): never {
  throw new DOError(res.status ?? status, res.code ?? code, res.error ?? message);
}

function evaluateFlags(env: AppEnv['Bindings'], overrides: FeatureFlagOverrides) {
  const envOverrides = parseFeatureFlagOverrides(env.CLAVIS_FEATURE_FLAGS);
  const flags = evaluateAllFeatureFlags(
    { environment: env.ENVIRONMENT },
    { ...envOverrides, ...overrides },
  );
  return { flags, envOverrides };
}

export const securityRoutes = new Hono<AppEnv>();
export const auditVerifyRoutes = new Hono<AppEnv>();

securityRoutes.get('/posture', requireAuth, requireWeb, async (c) => {
  const https = isHttpsRequest(c);
  const cf = (c.req.raw as Request & { cf?: Record<string, unknown> }).cf;
  const [accountSummary, gatewaySummary, nativeVaultKeyRes, kekPosture] = await Promise.all([
    doRpc('account.getSecuritySummary', () => getAccountStub(c.env).getSecuritySummaryRpc()),
    doRpc('gateway.getSecuritySummary', () => getGatewayStub(c.env).getSecuritySummaryRpc()),
    doRpc('vault.getNativeKey', () => getVaultStub(c.env).getNativeKeyRpc()).catch(() => null),
    getKekPosture(c.env),
  ]);
  const nativeVaultKey = nativeVaultKeyRes?.ok ? (nativeVaultKeyRes.key ?? null) : null;

  return c.json(
    buildSecurityPosture({
      generatedAt: nowIso(),
      https,
      tlsProtocol: trimOrNull(cf?.tlsVersion),
      tlsCipher: trimOrNull(cf?.tlsCipher),
      hostCookiePrefix: https && Boolean(getCookie(c, HOST_SESSION_COOKIE)),
      vaultKdf: nativeVaultKey?.kdf?.name ?? accountSummary.vaultKdf ?? null,
      accountSummary,
      gatewaySummary,
      kekPosture,
    }),
  );
});

securityRoutes.get(
  '/flags',
  requireAuth,
  requireWeb,
  requireAuthZ('flags:read', 'flags'),
  async (c) => {
    const stored = await doRpc('account.getFeatureFlags', () =>
      getAccountStub(c.env).getFeatureFlagsRpc(),
    );
    const { flags, envOverrides } = evaluateFlags(c.env, stored.overrides);
    return c.json({
      flags,
      definitions: FEATURE_FLAGS,
      envOverrides,
      overrides: stored.overrides,
    });
  },
);

securityRoutes.put(
  '/flags',
  requireAuth,
  requireWeb,
  requireAuthZ('flags:write', 'flags'),
  async (c) => {
    const body = await safeJsonObject(c);
    const rawOverrides = body.overrides;
    if (!isPlainObject(rawOverrides)) {
      return apiError(c, 400, 'invalid_flags', 'Request body must include an "overrides" object');
    }

    const sanitized: Record<string, boolean | FeatureFlagOverride | null> = {};
    for (const [key, value] of Object.entries(rawOverrides)) {
      if (!isFeatureFlagKey(key)) {
        return apiError(c, 400, 'unknown_feature_flag', `Unknown feature flag: ${key}`);
      }
      if (value === null || typeof value === 'boolean') {
        sanitized[key] = value;
      } else if (isPlainObject(value)) {
        sanitized[key] = value as FeatureFlagOverride;
      } else {
        return apiError(c, 400, 'invalid_flag_value', `Invalid override value for flag: ${key}`);
      }
    }

    const replace = body.replace === true;
    const updatedRes = await doRpc('account.setFeatureFlags', () =>
      getAccountStub(c.env).setFeatureFlagsRpc({ overrides: sanitized, replace }),
    );
    if (!updatedRes.ok || !updatedRes.overrides) {
      throwDoError(updatedRes, 400, 'invalid_flags', 'Failed to update feature flags');
    }

    const { flags } = evaluateFlags(c.env, updatedRes.overrides);
    await recordAudit(c.env, {
      event: 'security.flags_updated',
      actor: 'owner',
      detail: { updatedKeys: Object.keys(sanitized), replace },
      ip: c.req.header('cf-connecting-ip') ?? null,
      traceId: c.get('requestContext')?.traceId,
    });

    return c.json({
      flags,
      overrides: updatedRes.overrides,
      updatedAt: updatedRes.updatedAt!,
    });
  },
);

auditVerifyRoutes.get('/verify', requireAuth, requireWeb, async (c) => {
  const [accountLedger, gatewayLedger] = await Promise.all([
    doRpc('account.verifyAuditLedger', () => getAccountStub(c.env).verifyAuditLedgerRpc()),
    doRpc('gateway.verifyAuditLedger', () => getGatewayStub(c.env).verifyAuditLedgerRpc()),
  ]);

  const checkpoint: AuditCheckpointPayloadDTO = {
    issuedAt: nowIso(),
    accountHeadSeq: accountLedger.headSeq,
    accountHeadHash: accountLedger.headHash,
    accountChainedEntries: accountLedger.chainedEntries,
    gatewayHeadSeq: gatewayLedger.headSeq,
    gatewayHeadHash: gatewayLedger.headHash,
    gatewayChainedEntries: gatewayLedger.chainedEntries,
  };

  const signedRes = await doRpc('account.signAuditCheckpoint', () =>
    getAccountStub(c.env).signAuditCheckpointRpc(checkpoint),
  );
  if (!signedRes.ok || !signedRes.signature || !signedRes.publicKey) {
    throwDoError(signedRes, 500, 'signature_self_check_failed', 'Hybrid audit signature failed');
  }

  const signatureValid = await verifyHybridAuditPayload(
    checkpoint,
    signedRes.signature,
    signedRes.publicKey,
  );

  const response: AuditVerificationDTO = {
    verified: accountLedger.ok && gatewayLedger.ok && signatureValid,
    hashAlgorithm: AUDIT_CHAIN_HASH_ALGORITHM,
    signatureAlgorithm: signedRes.publicKey.algorithm,
    accountLedger,
    gatewayLedger,
    checkpoint,
    signature: signedRes.signature,
    publicKey: signedRes.publicKey,
  };

  return c.json(response);
});
