import { Hono } from 'hono';
import { z } from 'zod';
import {
  SESSION_TTL_SECONDS,
  type ActiveSessionDTO,
  type PairedDeviceDTO,
  type PairResponseDTO,
  type PasskeyLoginOptionsDTO,
  type SessionDTO,
} from '@clavis/shared';
import type { AppEnv } from '../env';
import { getAccountStub, getGatewayStub, requestIp } from '../lib/account';
import { DOError, doRpcJson } from '../lib/do';
import { resolveRequestAppContext } from '../lib/domain';
import { webAuthnAssertionSchema } from '../lib/gateway-schemas';
import { ApiError, clearSessionCookie, getSessionCookie, setSessionCookie } from '../lib/http';
import { getAccountState } from '../lib/setup-state';
import { parseJson, parseOptionalJson } from '../lib/validate';
import { optionalAuth, requireAuth, requireWeb } from '../middleware';

const auth = new Hono<AppEnv>();

const LoginSchema = z.object({
  email: z.string().trim().min(3).max(254),
  secret: z.string().min(1).max(200),
});

const PasskeyLoginSchema = z.object({
  challengeId: z.string().uuid(),
  assertion: webAuthnAssertionSchema,
});

const PairSchema = z.object({
  code: z.string().trim().min(4).max(20),
  label: z.string().trim().min(1).max(60).optional(),
});

const ChangePasswordSchema = z.object({
  currentSecret: z.string().min(1).max(200),
  newSecret: z.string().min(12).max(200),
});

const RevokeOtherSessionsSchema = z.object({
  includeExtensions: z.boolean().optional(),
});

auth.get('/session', optionalAuth, async (c) => {
  const { raw, setup } = await getAccountState(c.env, c.req.url);
  const current = c.get('auth');
  if (!current) {
    if (getSessionCookie(c)) clearSessionCookie(c);
    return c.json({ authenticated: false, owner: null, setup } satisfies SessionDTO);
  }
  return c.json({
    authenticated: true,
    owner: { id: raw.ownerId ?? undefined, email: raw.email ?? '' },
    setup,
  } satisfies SessionDTO);
});

auth.post('/login', async (c) => {
  const body = await parseJson(c, LoginSchema);
  const result = await doRpcJson<{ token: string; expiresAt: string; email: string; ownerId?: string }>(
    'account.loginOwner',
    () =>
      getAccountStub(c.env).loginOwnerRpc(
        JSON.stringify({
          email: body.email,
          secret: body.secret,
          ip: requestIp(c),
          userAgent: c.req.header('user-agent') ?? null,
        }),
      ),
  );
  setSessionCookie(c, result.token, SESSION_TTL_SECONDS);
  const { setup } = await getAccountState(c.env, c.req.url);
  return c.json({
    session: {
      authenticated: true,
      owner: { id: result.ownerId, email: result.email },
      setup,
    } satisfies SessionDTO,
  });
});

auth.get('/passkey/options', async (c) => {
  await doRpcJson('account.checkPasskeyOptionsRateLimit', () => getAccountStub(c.env).checkPasskeyOptionsRateLimitRpc(requestIp(c)));
  const { setup } = await getAccountState(c.env, c.req.url);
  if (!setup.ownerCreated) {
    return c.json({ enabled: false } satisfies PasskeyLoginOptionsDTO);
  }
  const reqCtx = resolveRequestAppContext(c.req.url, null);
  const opts = await doRpcJson<{
    enabled: boolean;
    challengeId?: string;
    challenge?: string;
    expiresAt?: string;
    allowCredentialIds?: string[];
  }>('gateway.issueLoginPasskeyOptions', () =>
    getGatewayStub(c.env).issueLoginPasskeyOptionsRpc(),
  );

  if (!opts.enabled) {
    return c.json({ enabled: false } satisfies PasskeyLoginOptionsDTO);
  }
  return c.json({
    enabled: true,
    challengeId: opts.challengeId,
    challenge: opts.challenge,
    expiresAt: opts.expiresAt,
    rpId: reqCtx.expectedRpId,
    allowCredentialIds: opts.allowCredentialIds ?? [],
  } satisfies PasskeyLoginOptionsDTO);
});

auth.post('/passkey/login', async (c) => {
  const body = await parseJson(c, PasskeyLoginSchema);
  const ip = requestIp(c);
  await doRpcJson('account.checkLoginRateLimit', () => getAccountStub(c.env).checkLoginRateLimitRpc(ip));

  const reqCtx = resolveRequestAppContext(c.req.url, null);
  let verified: { ok: true; passkeyId: string; label: string };
  try {
    verified = await doRpcJson<{ ok: true; passkeyId: string; label: string }>(
      'gateway.verifyLoginPasskeyAssertion',
      () =>
        getGatewayStub(c.env).verifyLoginPasskeyAssertionRpc(
          JSON.stringify({
            challengeId: body.challengeId,
            assertion: body.assertion,
            expectedOrigin: reqCtx.expectedOrigin,
            expectedRpId: reqCtx.expectedRpId,
          }),
        ),
    );
  } catch (err) {
    await doRpcJson('account.recordPasskeyLoginFailure', () =>
      getAccountStub(c.env).recordPasskeyLoginFailureRpc(
        JSON.stringify({
          ip,
          reason: err instanceof DOError ? err.code : 'verification_failed',
        }),
      ),
    ).catch(() => undefined);
    if (err instanceof DOError) {
      throw new ApiError(401, err.code, err.message);
    }
    throw err;
  }

  const result = await doRpcJson<{ token: string; expiresAt: string; email: string; ownerId?: string }>(
    'account.loginOwnerByPasskey',
    () =>
      getAccountStub(c.env).loginOwnerByPasskeyRpc(
        JSON.stringify({
          ip,
          userAgent: c.req.header('user-agent') ?? null,
          passkeyId: verified.passkeyId,
          label: verified.label,
        }),
      ),
  );
  setSessionCookie(c, result.token, SESSION_TTL_SECONDS);
  const { setup } = await getAccountState(c.env, c.req.url);
  return c.json({
    session: {
      authenticated: true,
      owner: { id: result.ownerId, email: result.email },
      setup,
    } satisfies SessionDTO,
  });
});

auth.post('/password', requireAuth, requireWeb, async (c) => {
  const body = await parseJson(c, ChangePasswordSchema);
  const result = await doRpcJson<{ token: string; expiresAt: string; email: string }>(
    'account.changeOwnerPassword',
    () =>
      getAccountStub(c.env).changeOwnerPasswordRpc(
        JSON.stringify({
          currentSecret: body.currentSecret,
          newSecret: body.newSecret,
          ip: requestIp(c),
          userAgent: c.req.header('user-agent') ?? null,
        }),
      ),
  );
  setSessionCookie(c, result.token, SESSION_TTL_SECONDS);
  return c.json({ ok: true });
});

auth.post('/logout', optionalAuth, async (c) => {
  const current = c.get('auth');
  if (current) {
    await doRpcJson('account.revokeSession', () => getAccountStub(c.env).revokeSessionRpc(current.token));
  }
  clearSessionCookie(c);
  return c.json({ ok: true });
});

auth.post('/pairing-token', requireAuth, requireWeb, async (c) => {
  const result = await doRpcJson<{ code: string; expiresAt: string }>(
    'account.createPairing',
    () => getAccountStub(c.env).createPairingRpc(),
  );
  return c.json(result);
});

auth.post('/pair', async (c) => {
  const body = await parseJson(c, PairSchema);
  const result = await doRpcJson<{
    token: string;
    expiresAt: string;
    label: string;
    ownerEmail: string;
  }>('account.consumePairing', () =>
    getAccountStub(c.env).consumePairingRpc(
      JSON.stringify({
        code: body.code,
        label: body.label ?? 'Chrome extension',
        ip: requestIp(c),
      }),
    ),
  );
  return c.json({
    token: result.token,
    expiresAt: result.expiresAt,
    apiBaseUrl: new URL(c.req.url).origin,
    ownerEmail: result.ownerEmail,
  } satisfies PairResponseDTO);
});

auth.get('/tokens', requireAuth, requireWeb, async (c) => {
  const items = await doRpcJson<PairedDeviceDTO[]>('account.listExtensionTokens', () => getAccountStub(c.env).listExtensionTokensRpc());
  return c.json({ items });
});

auth.delete('/tokens/:id', requireAuth, requireWeb, async (c) => {
  const id = c.req.param('id');
  if (!id || id.length > 80) throw new ApiError(400, 'invalid_token', 'Token id is invalid');
  await doRpcJson('account.revokeExtensionToken', () => getAccountStub(c.env).revokeExtensionTokenRpc(id));
  return c.json({ ok: true });
});

auth.get('/sessions', requireAuth, requireWeb, async (c) => {
  const current = c.get('auth');
  const items = await doRpcJson<ActiveSessionDTO[]>('account.listActiveSessions', () =>
    getAccountStub(c.env).listActiveSessionsRpc(current.tokenId),
  );
  return c.json({ items });
});

auth.post('/sessions/revoke-others', requireAuth, requireWeb, async (c) => {
  const current = c.get('auth');
  const body = await parseOptionalJson(c, RevokeOtherSessionsSchema, {
    fallbackMessage: 'Invalid session revocation request',
  });
  const result = await doRpcJson<{
    ok: true;
    revokedSessions: number;
    revokedExtensions: number;
  }>('account.revokeOtherSessions', () =>
    getAccountStub(c.env).revokeOtherSessionsRpc(
      JSON.stringify({
        currentSessionId: current.tokenId,
        includeExtensions: body.includeExtensions === true,
        ip: requestIp(c),
      }),
    ),
  );
  return c.json(result);
});

auth.delete('/sessions/:id', requireAuth, requireWeb, async (c) => {
  const id = c.req.param('id');
  if (!id || id.length > 80) throw new ApiError(400, 'invalid_session', 'Session id is invalid');
  const current = c.get('auth');
  await doRpcJson('account.revokeSessionById', () =>
    getAccountStub(c.env).revokeSessionByIdRpc(
      JSON.stringify({
        id,
        currentSessionId: current.tokenId,
        ip: requestIp(c),
      }),
    ),
  );
  if (id === current.tokenId) {
    clearSessionCookie(c);
  }
  return c.json({ ok: true });
});

export default auth;
