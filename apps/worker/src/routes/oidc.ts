import { Hono, type MiddlewareHandler } from 'hono';
import { z } from 'zod';
import {
  CLAVIS_VERSION,
  type OidcAuthorizeContextDTO,
  type OidcClientCreatedDTO,
  type OidcClientDTO,
} from '@clavis/shared';
import type { AppEnv } from '../env';
import { getAccountStub, requestIp } from '../lib/account';
import { DOError, doJson } from '../lib/do';
import { apiError, extractBearerToken } from '../lib/http';
import { parseJson } from '../lib/validate';
import { requireAuth, requireWeb, resolveAuth } from '../middleware';

interface AuthorizeValidationPayload {
  ok: boolean;
  error?: string;
  errorDescription?: string;
  canRedirect?: boolean;
  redirectUri?: string;
  state?: string | null;
  context?: OidcAuthorizeContextDTO;
}

const createClientSchema = z.object({
  name: z.string().min(1).max(80),
  redirectUris: z.array(z.string().min(1).max(1024)).min(1).max(10),
  confidential: z.boolean().optional(),
  allowedScopes: z.array(z.string().min(1).max(32)).max(5).optional(),
  identityId: z.string().max(120).nullable().optional(),
});

const authorizeDecisionSchema = z.object({
  action: z.enum(['approve', 'deny']),
  clientId: z.string().min(1).max(120),
  redirectUri: z.string().min(1).max(1024),
  responseType: z.string().min(1).max(32).default('code'),
  scope: z.string().min(1).max(256),
  state: z.string().max(512).nullable().optional(),
  nonce: z.string().max(512).nullable().optional(),
  codeChallenge: z.string().min(43).max(128),
  codeChallengeMethod: z.string().min(1).max(16),
  identityId: z.string().max(120).nullable().optional(),
});

function buildRedirectUrl(baseUri: string, params: Record<string, string | null | undefined>): string {
  const url = new URL(baseUri);
  for (const [key, value] of Object.entries(params)) {
    if (value !== undefined && value !== null && value !== '') {
      url.searchParams.set(key, value);
    }
  }
  return url.toString();
}

function parseBasicClientAuth(header: string | undefined): {
  clientId: string;
  clientSecret: string;
} | null {
  if (!header) return null;
  const match = /^Basic\s+([A-Za-z0-9+/=]+)$/i.exec(header.trim());
  if (!match) return null;
  try {
    const decoded = atob(match[1]!);
    const sep = decoded.indexOf(':');
    if (sep <= 0) return null;
    const decodeFormPart = (v: string) => decodeURIComponent(v.replace(/\+/g, '%20'));
    return {
      clientId: decodeFormPart(decoded.slice(0, sep)),
      clientSecret: decodeFormPart(decoded.slice(sep + 1)),
    };
  } catch {
    return null;
  }
}

const oidcPublicCors: MiddlewareHandler<AppEnv> = async (c, next) => {
  c.header('Access-Control-Allow-Origin', '*');
  c.header('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
  c.header('Access-Control-Allow-Headers', 'Authorization, Content-Type');
  c.header('Access-Control-Max-Age', '600');
  if (c.req.method === 'OPTIONS') {
    return c.body(null, 204);
  }
  await next();
};

export const oidcPublicRoutes = new Hono<AppEnv>();

oidcPublicRoutes.use('/.well-known/openid-configuration', oidcPublicCors);
oidcPublicRoutes.use('/oauth/jwks', oidcPublicCors);
oidcPublicRoutes.use('/oauth/token', oidcPublicCors);
oidcPublicRoutes.use('/oauth/userinfo', oidcPublicCors);

oidcPublicRoutes.get('/.well-known/openid-configuration', (c) => {
  const issuer = new URL(c.req.url).origin;
  return c.json(
    {
      issuer,
      authorization_endpoint: `${issuer}/oauth/authorize`,
      token_endpoint: `${issuer}/oauth/token`,
      userinfo_endpoint: `${issuer}/oauth/userinfo`,
      jwks_uri: `${issuer}/oauth/jwks`,
      scopes_supported: ['openid', 'email', 'profile'],
      response_types_supported: ['code'],
      grant_types_supported: ['authorization_code'],
      subject_types_supported: ['public'],
      id_token_signing_alg_values_supported: ['ES256'],
      code_challenge_methods_supported: ['S256'],
      token_endpoint_auth_methods_supported: ['none', 'client_secret_post', 'client_secret_basic'],
      claims_supported: [
        'sub',
        'email',
        'email_verified',
        'preferred_username',
        'iss',
        'aud',
        'exp',
        'iat',
        'nonce',
        'auth_time',
      ],
      'clavis:idp_status': 'active',
      'clavis:version': CLAVIS_VERSION,
    },
    200,
    { 'Cache-Control': 'public, max-age=300' },
  );
});

oidcPublicRoutes.get('/oauth/jwks', async (c) => {
  const jwks = await doJson<{ keys: Record<string, unknown>[] }>(
    getAccountStub(c.env),
    '/oidc/jwks',
  );
  return c.json(jwks, 200, { 'Cache-Control': 'public, max-age=300' });
});

oidcPublicRoutes.get('/oauth/authorize', async (c) => {
  const q = c.req.query();
  const checked = await doJson<AuthorizeValidationPayload>(
    getAccountStub(c.env),
    '/oidc/authorize/validate',
    {
      method: 'POST',
      body: JSON.stringify({
        clientId: q.client_id ?? null,
        redirectUri: q.redirect_uri ?? null,
        responseType: q.response_type ?? null,
        scope: q.scope ?? null,
        state: q.state ?? null,
        nonce: q.nonce ?? null,
        codeChallenge: q.code_challenge ?? null,
        codeChallengeMethod: q.code_challenge_method ?? null,
      }),
    },
  );

  if (!checked.ok || !checked.context) {
    if (checked.canRedirect && checked.redirectUri) {
      return c.redirect(
        buildRedirectUrl(checked.redirectUri, {
          error: checked.error ?? 'invalid_request',
          error_description: checked.errorDescription ?? 'Invalid authorization request',
          state: checked.state ?? undefined,
        }),
        302,
      );
    }
    return c.json(
      {
        error: checked.error ?? 'invalid_request',
        error_description: checked.errorDescription ?? 'Invalid authorization request',
      },
      400,
    );
  }

  const consentSearch = new URLSearchParams({
    client_id: checked.context.client.clientId,
    redirect_uri: checked.context.redirectUri,
    response_type: 'code',
    scope: checked.context.scopes.join(' '),
    code_challenge: checked.context.codeChallenge,
    code_challenge_method: checked.context.codeChallengeMethod,
  });
  if (checked.context.state) consentSearch.set('state', checked.context.state);
  if (checked.context.nonce) consentSearch.set('nonce', checked.context.nonce);

  const consentUrl = `/oauth/consent?${consentSearch.toString()}`;
  const auth = await resolveAuth(c);
  if (!auth || auth.scope !== 'web') {
    return c.redirect(`/login?next=${encodeURIComponent(consentUrl)}`, 302);
  }
  return c.redirect(consentUrl, 302);
});

oidcPublicRoutes.post('/oauth/token', async (c) => {
  const contentType = (c.req.header('content-type') ?? '').toLowerCase();
  const params = new Map<string, string>();
  if (contentType.includes('application/json')) {
    const raw = (await c.req.json().catch(() => null)) as Record<string, unknown> | null;
    if (raw && typeof raw === 'object') {
      for (const [k, v] of Object.entries(raw)) {
        if (typeof v === 'string') params.set(k, v);
      }
    }
  } else {
    const text = await c.req.text();
    const form = new URLSearchParams(text);
    for (const [k, v] of form.entries()) {
      params.set(k, v);
    }
  }

  const basic = parseBasicClientAuth(c.req.header('authorization'));
  const clientId = basic?.clientId ?? params.get('client_id') ?? '';
  const clientSecret = basic?.clientSecret ?? params.get('client_secret') ?? null;
  const issuer = new URL(c.req.url).origin;

  try {
    const tokenResponse = await doJson<{
      access_token: string;
      token_type: string;
      expires_in: number;
      id_token: string;
      scope: string;
    }>(getAccountStub(c.env), '/oidc/token', {
      method: 'POST',
      body: JSON.stringify({
        grantType: params.get('grant_type') ?? '',
        code: params.get('code') ?? '',
        redirectUri: params.get('redirect_uri') ?? '',
        clientId,
        clientSecret,
        codeVerifier: params.get('code_verifier') ?? '',
        issuer,
        ip: requestIp(c),
      }),
    });
    return c.json(tokenResponse, 200, {
      'Cache-Control': 'no-store',
      Pragma: 'no-cache',
    });
  } catch (error) {
    if (error instanceof DOError) {
      const headers: Record<string, string> = {
        'Cache-Control': 'no-store',
        Pragma: 'no-cache',
      };
      if (error.status === 401 && basic) {
        headers['WWW-Authenticate'] = 'Basic realm="clavis"';
      }
      return c.json(
        {
          error: error.code,
          error_description: error.message,
        },
        error.status as 400,
        headers,
      );
    }
    throw error;
  }
});

async function handleUserInfo(c: Parameters<MiddlewareHandler<AppEnv>>[0]) {
  const token = extractBearerToken(c.req.header('authorization'));
  if (!token) {
    return c.json(
      { error: 'invalid_token', error_description: 'Bearer access token is required' },
      401,
      {
        'WWW-Authenticate': 'Bearer realm="clavis", error="invalid_token"',
        'Cache-Control': 'no-store',
      },
    );
  }
  try {
    const claims = await doJson<Record<string, unknown>>(
      getAccountStub(c.env),
      '/oidc/userinfo',
      {
        method: 'POST',
        body: JSON.stringify({ accessToken: token }),
      },
    );
    return c.json(claims, 200, { 'Cache-Control': 'no-store' });
  } catch (error) {
    if (error instanceof DOError) {
      return c.json(
        { error: error.code, error_description: error.message },
        401,
        {
          'WWW-Authenticate': 'Bearer realm="clavis", error="invalid_token"',
          'Cache-Control': 'no-store',
        },
      );
    }
    throw error;
  }
}

oidcPublicRoutes.get('/oauth/userinfo', (c) => handleUserInfo(c));
oidcPublicRoutes.post('/oauth/userinfo', (c) => handleUserInfo(c));

export const oidcAdminRoutes = new Hono<AppEnv>();
oidcAdminRoutes.use('*', requireAuth, requireWeb);

oidcAdminRoutes.get('/clients', async (c) => {
  const items = await doJson<OidcClientDTO[]>(getAccountStub(c.env), '/oidc/clients');
  return c.json({
    items,
    issuer: new URL(c.req.url).origin,
  });
});

oidcAdminRoutes.post('/clients', async (c) => {
  const data = await parseJson(c, createClientSchema);
  const created = await doJson<OidcClientCreatedDTO>(getAccountStub(c.env), '/oidc/clients', {
    method: 'POST',
    body: JSON.stringify({
      ...data,
      ip: requestIp(c),
    }),
  });
  return c.json(created, 201);
});

oidcAdminRoutes.delete('/clients/:clientId', async (c) => {
  const clientId = c.req.param('clientId');
  const ip = requestIp(c);
  const query = ip ? `?ip=${encodeURIComponent(ip)}` : '';
  const result = await doJson<{ ok: true }>(
    getAccountStub(c.env),
    `/oidc/clients/${encodeURIComponent(clientId)}${query}`,
    { method: 'DELETE' },
  );
  return c.json(result);
});

oidcAdminRoutes.get('/authorize/context', async (c) => {
  const q = c.req.query();
  const checked = await doJson<AuthorizeValidationPayload>(
    getAccountStub(c.env),
    '/oidc/authorize/validate',
    {
      method: 'POST',
      body: JSON.stringify({
        clientId: q.client_id ?? null,
        redirectUri: q.redirect_uri ?? null,
        responseType: q.response_type ?? null,
        scope: q.scope ?? null,
        state: q.state ?? null,
        nonce: q.nonce ?? null,
        codeChallenge: q.code_challenge ?? null,
        codeChallengeMethod: q.code_challenge_method ?? null,
      }),
    },
  );
  if (!checked.ok || !checked.context) {
    return apiError(
      c,
      400,
      checked.error ?? 'invalid_request',
      checked.errorDescription ?? 'Invalid OIDC authorization request',
    );
  }
  return c.json(checked.context);
});

oidcAdminRoutes.post('/authorize/decision', async (c) => {
  const data = await parseJson(c, authorizeDecisionSchema);

  if (data.action === 'deny') {
    const checked = await doJson<AuthorizeValidationPayload>(
      getAccountStub(c.env),
      '/oidc/authorize/validate',
      {
        method: 'POST',
        body: JSON.stringify({
          clientId: data.clientId,
          redirectUri: data.redirectUri,
          responseType: data.responseType,
          scope: data.scope,
          state: data.state ?? null,
          nonce: data.nonce ?? null,
          codeChallenge: data.codeChallenge,
          codeChallengeMethod: data.codeChallengeMethod,
        }),
      },
    );
    if (!checked.ok || !checked.context) {
      return apiError(
        c,
        400,
        checked.error ?? 'invalid_request',
        checked.errorDescription ?? 'Invalid OIDC authorization request',
      );
    }
    return c.json({
      redirectTo: buildRedirectUrl(checked.context.redirectUri, {
        error: 'access_denied',
        error_description: 'The owner denied the authorization request',
        state: checked.context.state ?? undefined,
      }),
    });
  }

  const approved = await doJson<{ code: string; redirectUri: string; state: string | null }>(
    getAccountStub(c.env),
    '/oidc/authorize/approve',
    {
      method: 'POST',
      body: JSON.stringify({
        clientId: data.clientId,
        redirectUri: data.redirectUri,
        responseType: data.responseType,
        scope: data.scope,
        state: data.state ?? null,
        nonce: data.nonce ?? null,
        codeChallenge: data.codeChallenge,
        codeChallengeMethod: data.codeChallengeMethod,
        identityId: data.identityId ?? null,
        ip: requestIp(c),
      }),
    },
  );
  return c.json({
    redirectTo: buildRedirectUrl(approved.redirectUri, {
      code: approved.code,
      state: approved.state ?? undefined,
    }),
  });
});
