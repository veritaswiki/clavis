import { Hono } from 'hono';
import type {
  ApprovalRequestDTO,
  TrustWindowDTO,
  WebAuthnCredentialDTO,
} from '@clavis/shared';
import type { AppEnv } from '../env';
import { getAccountStub, getGatewayStub, requestIp } from '../lib/account';
import { DOError, doRpcJson } from '../lib/do';
import { resolveRequestAppContext } from '../lib/domain';
import { broadcastRealtime } from '../lib/effects';
import {
  deleteWebAuthnSchema,
  registerWebAuthnSchema,
  resolveApprovalSchema,
  webAuthnChallengeSchema,
} from '../lib/gateway-schemas';
import { ApiError } from '../lib/http';
import type { OwnerAuthProof } from '../lib/owner-auth-proof';
import { parseJson, parseOptionalJson } from '../lib/validate';
import { requireAuth, requireWeb } from '../middleware';

/**
 * WebAuthn Biometric Passkeys, Server Challenges, Async Approvals & Trust Windows (H6).
 */
export const gatewayWebAuthnRoutes = new Hono<AppEnv>();

gatewayWebAuthnRoutes.post('/webauthn/challenges', requireAuth, requireWeb, async (c) => {
  const body = await parseOptionalJson(c, webAuthnChallengeSchema, {
    fallbackMessage: 'Invalid challenge request',
  });
  const reqCtx = resolveRequestAppContext(c.req.url, null);
  const created = await doRpcJson<{ id: string; purpose: string; challenge: string; expiresAt: string }>(
    'gateway.issueWebAuthnChallenge',
    () => getGatewayStub(c.env).issueWebAuthnChallengeRpc(JSON.stringify(body)),
  );
  let userId: string | undefined;
  if (body.purpose === 'register') {
    const ownerInfo = await doRpcJson<{ webauthnUserId: string }>(
      'account.getOwnerWebAuthnUser',
      () => getAccountStub(c.env).getOwnerWebAuthnUserRpc(),
    ).catch(() => null);
    userId = ownerInfo?.webauthnUserId;
  }
  return c.json(
    {
      ...created,
      rpId: reqCtx.expectedRpId,
      origin: reqCtx.expectedOrigin,
      ...(userId ? { userId } : {}),
    },
    201,
  );
});

gatewayWebAuthnRoutes.get('/webauthn/credentials', requireAuth, requireWeb, async (c) => {
  const data = await doRpcJson<{ items: WebAuthnCredentialDTO[] }>(
    'gateway.listWebAuthnCredentials',
    () => getGatewayStub(c.env).listWebAuthnCredentialsRpc(),
  );
  return c.json(data);
});

gatewayWebAuthnRoutes.post('/webauthn/credentials', requireAuth, requireWeb, async (c) => {
  const body = await parseJson(c, registerWebAuthnSchema);
  const reqCtx = resolveRequestAppContext(c.req.url, null);
  const created = await doRpcJson<WebAuthnCredentialDTO>(
    'gateway.registerWebAuthnCredential',
    () =>
      getGatewayStub(c.env).registerWebAuthnCredentialRpc(
        JSON.stringify({ ...body, expectedOrigin: reqCtx.expectedOrigin }),
      ),
  );
  return c.json(created, 201);
});

gatewayWebAuthnRoutes.delete('/webauthn/credentials/:id', requireAuth, requireWeb, async (c) => {
  const passkeyId = c.req.param('id');
  const body = await parseOptionalJson(c, deleteWebAuthnSchema, {
    fallbackMessage: 'Invalid passkey deletion payload',
  });
  const reqCtx = resolveRequestAppContext(c.req.url, null);
  let ownerAuthProof: OwnerAuthProof | undefined;

  if (body.ownerPassphrase) {
    // B8: Verify owner passphrase directly in AccountDO without minting or leaking a web session,
    // and mint a short-lived credential-bound HMAC-SHA256 authorization proof for GatewayDO.
    try {
      const verified = await doRpcJson<{ valid: true; ownerAuthProof?: OwnerAuthProof }>(
        'account.verifyOwnerPassphrase',
        () =>
          getAccountStub(c.env).verifyOwnerPassphraseRpc(
            JSON.stringify({
              secret: body.ownerPassphrase,
              ip: requestIp(c),
              credentialId: passkeyId,
              sessionId: c.get('auth').tokenId,
            }),
          ),
      );
      ownerAuthProof = verified.ownerAuthProof;
    } catch (err) {
      if (err instanceof DOError) {
        if (err.status === 429) {
          throw new ApiError(429, err.code, err.message);
        }
        throw new ApiError(403, 'invalid_passphrase', 'Owner master passphrase verification failed');
      }
      throw err;
    }
  }

  await doRpcJson('gateway.deleteWebAuthnCredential', () =>
    getGatewayStub(c.env).deleteWebAuthnCredentialRpc(
      passkeyId,
      JSON.stringify({
        challengeId: body.challengeId,
        assertion: body.assertion,
        expectedOrigin: reqCtx.expectedOrigin,
        expectedRpId: reqCtx.expectedRpId,
        ...(ownerAuthProof ? { ownerAuthProof } : {}),
      }),
    ),
  );
  return c.json({ ok: true });
});

gatewayWebAuthnRoutes.get('/approvals', requireAuth, async (c) => {
  const status = c.req.query('status') ?? null;
  const data = await doRpcJson<{ items: ApprovalRequestDTO[]; trustWindows: TrustWindowDTO[] }>(
    'gateway.listApprovals',
    () => getGatewayStub(c.env).listApprovalsRpc(status),
  );
  return c.json(data);
});

gatewayWebAuthnRoutes.post('/approvals/:id/resolve', requireAuth, requireWeb, async (c) => {
  const body = await parseJson(c, resolveApprovalSchema);
  const reqCtx = resolveRequestAppContext(c.req.url, null);
  const resolved = await doRpcJson<{
    approval: ApprovalRequestDTO;
    trustWindow: TrustWindowDTO | null;
  }>('gateway.resolveApproval', () =>
    getGatewayStub(c.env).resolveApprovalRpc(
      c.req.param('id'),
      JSON.stringify({
        ...body,
        expectedOrigin: reqCtx.expectedOrigin,
        expectedRpId: reqCtx.expectedRpId,
      }),
    ),
  );
  await broadcastRealtime(c.env, {
    type: 'gateway.approval_resolved',
    approvalId: resolved.approval.id,
    status: resolved.approval.status as 'approved' | 'refused' | 'expired',
  });
  return c.json(resolved);
});

gatewayWebAuthnRoutes.delete('/trust-windows/:id', requireAuth, requireWeb, async (c) => {
  await doRpcJson('gateway.deleteTrustWindow', () =>
    getGatewayStub(c.env).deleteTrustWindowRpc(c.req.param('id')),
  );
  return c.json({ ok: true });
});
