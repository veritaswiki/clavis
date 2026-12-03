import { Hono } from 'hono';
import { getCookie } from 'hono/cookie';
import { z } from 'zod';
import {
  SESSION_COOKIE,
  SESSION_TTL_SECONDS,
  type PairedDeviceDTO,
  type PairResponseDTO,
  type PasskeyLoginOptionsDTO,
  type SessionDTO,
} from '@clavis/shared';
import type { AppEnv } from '../env';
import { getAccountStub, getGatewayStub, requestIp } from '../lib/account';
import { DOError, doJson } from '../lib/do';
import { resolveRequestAppContext } from '../lib/domain';
import { webAuthnAssertionSchema } from '../lib/gateway-schemas';
import { ApiError, clearSessionCookie, setSessionCookie } from '../lib/http';
import { getAccountState } from '../lib/setup-state';
import { parseJson } from '../lib/validate';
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

auth.get('/session', optionalAuth, async (c) => {
  const setup = await getAccountState(c.env, c.req.url);
  const current = c.get('auth');
  if (!current) {
    if (getCookie(c, SESSION_COOKIE)) clearSessionCookie(c);
    return c.json({ authenticated: false, owner: null, setup } satisfies SessionDTO);
  }
  const state = await doJson<{ email: string | null; ownerId?: string | null }>(
    getAccountStub(c.env),
    '/state',
  );
  return c.json({
    authenticated: true,
    owner: { id: state.ownerId ?? undefined, email: state.email ?? '' },
    setup,
  } satisfies SessionDTO);
});

auth.post('/login', async (c) => {
  const body = await parseJson(c, LoginSchema);
  const result = await doJson<{ token: string; expiresAt: string; email: string; ownerId?: string }>(
    getAccountStub(c.env),
    '/login',
    {
      method: 'POST',
      body: JSON.stringify({
        email: body.email,
        secret: body.secret,
        ip: requestIp(c),
        userAgent: c.req.header('user-agent') ?? null,
      }),
    },
  );
  setSessionCookie(c, result.token, SESSION_TTL_SECONDS);
  const setup = await getAccountState(c.env, c.req.url);
  return c.json({
    session: {
      authenticated: true,
      owner: { id: result.ownerId, email: result.email },
      setup,
    } satisfies SessionDTO,
  });
});

auth.get('/passkey/options', async (c) => {
  await doJson(getAccountStub(c.env), '/login/passkey/options-rate', {
    method: 'POST',
    body: JSON.stringify({ ip: requestIp(c) }),
  });
  const setup = await getAccountState(c.env, c.req.url);
  if (!setup.ownerCreated) {
    return c.json({ enabled: false } satisfies PasskeyLoginOptionsDTO);
  }
  const reqCtx = resolveRequestAppContext(c.req.url, null);
  const opts = await doJson<{
    enabled: boolean;
    challengeId?: string;
    challenge?: string;
    expiresAt?: string;
    allowCredentialIds?: string[];
  }>(getGatewayStub(c.env), '/webauthn/login-options', { method: 'POST' });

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
  await doJson(getAccountStub(c.env), '/login/passkey/check-rate', {
    method: 'POST',
    body: JSON.stringify({ ip }),
  });

  const reqCtx = resolveRequestAppContext(c.req.url, null);
  let verified: { ok: true; passkeyId: string; label: string };
  try {
    verified = await doJson<{ ok: true; passkeyId: string; label: string }>(
      getGatewayStub(c.env),
      '/webauthn/verify-login',
      {
        method: 'POST',
        body: JSON.stringify({
          challengeId: body.challengeId,
          assertion: body.assertion,
          expectedOrigin: reqCtx.expectedOrigin,
          expectedRpId: reqCtx.expectedRpId,
        }),
      },
    );
  } catch (err) {
    await doJson(getAccountStub(c.env), '/login/passkey/fail', {
      method: 'POST',
      body: JSON.stringify({
        ip,
        reason: err instanceof DOError ? err.code : 'verification_failed',
      }),
    }).catch(() => undefined);
    if (err instanceof DOError) {
      throw new ApiError(401, err.code, err.message);
    }
    throw err;
  }

  const result = await doJson<{ token: string; expiresAt: string; email: string; ownerId?: string }>(
    getAccountStub(c.env),
    '/login/passkey',
    {
      method: 'POST',
      body: JSON.stringify({
        ip,
        userAgent: c.req.header('user-agent') ?? null,
        passkeyId: verified.passkeyId,
        label: verified.label,
      }),
    },
  );
  setSessionCookie(c, result.token, SESSION_TTL_SECONDS);
  const setup = await getAccountState(c.env, c.req.url);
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
  const result = await doJson<{ token: string; expiresAt: string; email: string }>(
    getAccountStub(c.env),
    '/owner/change-password',
    {
      method: 'POST',
      body: JSON.stringify({
        currentSecret: body.currentSecret,
        newSecret: body.newSecret,
        ip: requestIp(c),
        userAgent: c.req.header('user-agent') ?? null,
      }),
    },
  );
  setSessionCookie(c, result.token, SESSION_TTL_SECONDS);
  return c.json({ ok: true });
});

auth.post('/logout', optionalAuth, async (c) => {
  const current = c.get('auth');
  if (current) {
    await doJson(getAccountStub(c.env), '/sessions/revoke', {
      method: 'POST',
      body: JSON.stringify({ token: current.token }),
    });
  }
  clearSessionCookie(c);
  return c.json({ ok: true });
});

auth.post('/pairing-token', requireAuth, requireWeb, async (c) => {
  const result = await doJson<{ code: string; expiresAt: string }>(
    getAccountStub(c.env),
    '/pairing/create',
    { method: 'POST' },
  );
  return c.json(result);
});

auth.post('/pair', async (c) => {
  const body = await parseJson(c, PairSchema);
  const result = await doJson<{
    token: string;
    expiresAt: string;
    label: string;
    ownerEmail: string;
  }>(getAccountStub(c.env), '/pairing/consume', {
    method: 'POST',
    body: JSON.stringify({
      code: body.code,
      label: body.label ?? 'Chrome extension',
      ip: requestIp(c),
    }),
  });
  return c.json({
    token: result.token,
    expiresAt: result.expiresAt,
    apiBaseUrl: new URL(c.req.url).origin,
    ownerEmail: result.ownerEmail,
  } satisfies PairResponseDTO);
});

auth.get('/tokens', requireAuth, requireWeb, async (c) => {
  const items = await doJson<PairedDeviceDTO[]>(getAccountStub(c.env), '/tokens');
  return c.json({ items });
});

auth.delete('/tokens/:id', requireAuth, requireWeb, async (c) => {
  const id = c.req.param('id');
  if (!id || id.length > 80) throw new ApiError(400, 'invalid_token', 'Token id is invalid');
  await doJson(getAccountStub(c.env), '/tokens/revoke', {
    method: 'POST',
    body: JSON.stringify({ id }),
  });
  return c.json({ ok: true });
});

export default auth;
