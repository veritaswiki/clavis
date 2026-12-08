import { Hono, type MiddlewareHandler } from 'hono';
import { z } from 'zod';
import {
  CLAVIS_VERSION,
  type OidcClientCreatedDTO,
  type OidcClientDTO,
} from '@clavis/shared';
import { SUPPORTED_OIDC_SCOPES } from '../durable/account/oidc-claims';
import type { AuthorizeValidationResult } from '../durable/account/types';
import type { AppEnv } from '../env';
import { getAccountStub, requestIp } from '../lib/account';
import { DOError, doRpcJson } from '../lib/do';
import { apiError, extractBearerToken } from '../lib/http';
import { parseJson, parseOAuthFormOrJson } from '../lib/validate';
import { requireAuth, requireWeb, resolveAuth } from '../middleware';

const MAX_BASIC_AUTH_HEADER_LENGTH = 4096;
const MAX_CLIENT_ID_LENGTH = 128;
const CONTROL_CHAR_RE = /[\u0000-\u001f\u007f]/;

const federatedClaimsSchema = z
  .object({
    memorySpaces: z.array(z.string().min(1).max(64)).max(32).optional(),
    memoryPerms: z.array(z.string().min(1).max(32)).max(8).optional(),
    cardoRoles: z.array(z.string().min(1).max(32)).max(16).optional(),
  })
  .strict();

const createClientSchema = z.object({
  name: z.string().min(1).max(80),
  redirectUris: z.array(z.string().min(1).max(1024)).min(1).max(10),
  confidential: z.boolean().optional(),
  allowedScopes: z.array(z.string().min(1).max(32)).max(8).optional(),
  identityId: z.string().max(120).nullable().optional(),
  federatedClaims: federatedClaimsSchema.nullable().optional(),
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
  federatedClaims: federatedClaimsSchema.nullable().optional(),
});

interface OidcAuthorizeValidationInput {
  clientId?: string | null;
  redirectUri?: string | null;
  responseType?: string | null;
  scope?: string | null;
  state?: string | null;
  nonce?: string | null;
  codeChallenge?: string | null;
  codeChallengeMethod?: string | null;
}

function oidcAuthorizeInputFromQuery(q: Record<string, string>): OidcAuthorizeValidationInput {
  return {
    clientId: q.client_id ?? null,
    redirectUri: q.redirect_uri ?? null,
    responseType: q.response_type ?? null,
    scope: q.scope ?? null,
    state: q.state ?? null,
    nonce: q.nonce ?? null,
    codeChallenge: q.code_challenge ?? null,
    codeChallengeMethod: q.code_challenge_method ?? null,
  };
}

function validateOidcAuthorize(
  env: AppEnv['Bindings'],
  input: OidcAuthorizeValidationInput,
): Promise<AuthorizeValidationResult> {
  return doRpcJson<AuthorizeValidationResult>('account.validateOidcAuthorize', () =>
    getAccountStub(env).validateOidcAuthorizeRpc(
      JSON.stringify({
        clientId: input.clientId ?? null,
        redirectUri: input.redirectUri ?? null,
        responseType: input.responseType ?? null,
        scope: input.scope ?? null,
        state: input.state ?? null,
        nonce: input.nonce ?? null,
        codeChallenge: input.codeChallenge ?? null,
        codeChallengeMethod: input.codeChallengeMethod ?? null,
      }),
    ),
  );
}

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
  if (!header || header.length > MAX_BASIC_AUTH_HEADER_LENGTH) return null;
  const match = /^Basic\s+([A-Za-z0-9+/=]+)$/i.exec(header.trim());
  if (!match) return null;
  try {
    const decoded = atob(match[1]!);
    const sep = decoded.indexOf(':');
    if (sep <= 0) return null;
    const decodeFormPart = (v: string) => decodeURIComponent(v.replace(/\+/g, '%20'));
    const clientId = decodeFormPart(decoded.slice(0, sep));
    const clientSecret = decodeFormPart(decoded.slice(sep + 1));
    if (
      !clientId ||
      clientId.length > MAX_CLIENT_ID_LENGTH ||
      CONTROL_CHAR_RE.test(clientId) ||
      CONTROL_CHAR_RE.test(clientSecret)
    ) {
      return null;
    }
    return { clientId, clientSecret };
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
      scopes_supported: [...SUPPORTED_OIDC_SCOPES],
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
        'memory_spaces',
        'memory_perms',
        'cardo_roles',
      ],
      'clavis:idp_status': 'active',
      'clavis:version': CLAVIS_VERSION,
    },
    200,
    { 'Cache-Control': 'public, max-age=300' },
  );
});

oidcPublicRoutes.get('/oauth/jwks', async (c) => {
  const jwks = await doRpcJson<{ keys: Record<string, unknown>[] }>('account.getOidcJwks', () =>
    getAccountStub(c.env).getOidcJwksRpc(),
  );
  return c.json(jwks, 200, { 'Cache-Control': 'public, max-age=300' });
});

oidcPublicRoutes.get('/oauth/authorize', async (c) => {
  const checked = await validateOidcAuthorize(c.env, oidcAuthorizeInputFromQuery(c.req.query()));

  if (!checked.ok || !checked.context) {
    c.header('Cache-Control', 'no-store');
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
      { 'Cache-Control': 'no-store' },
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
  const params = await parseOAuthFormOrJson(c);

  const basic = parseBasicClientAuth(c.req.header('authorization'));
  const clientId = basic?.clientId ?? params.client_id ?? '';
  const clientSecret = basic?.clientSecret ?? params.client_secret ?? null;
  const issuer = new URL(c.req.url).origin;

  try {
    const tokenResponse = await doRpcJson<{
      access_token: string;
      token_type: string;
      expires_in: number;
      id_token: string;
      scope: string;
    }>('account.redeemOidcToken', () =>
      getAccountStub(c.env).redeemOidcTokenRpc(
        JSON.stringify({
          grantType: params.grant_type ?? '',
          code: params.code ?? '',
          redirectUri: params.redirect_uri ?? '',
          clientId,
          clientSecret,
          codeVerifier: params.code_verifier ?? '',
          issuer,
          ip: requestIp(c),
        }),
      ),
    );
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
    const claims = await doRpcJson<Record<string, unknown>>('account.resolveOidcUserInfo', () =>
      getAccountStub(c.env).resolveOidcUserInfoRpc(JSON.stringify({ accessToken: token })),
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
  const items = await doRpcJson<OidcClientDTO[]>('account.listOidcClients', () => getAccountStub(c.env).listOidcClientsRpc());
  return c.json({
    items,
    issuer: new URL(c.req.url).origin,
  });
});

oidcAdminRoutes.post('/clients', async (c) => {
  const data = await parseJson(c, createClientSchema);
  const created = await doRpcJson<OidcClientCreatedDTO>('account.createOidcClient', () =>
    getAccountStub(c.env).createOidcClientRpc(
      JSON.stringify({
        ...data,
        ip: requestIp(c),
      }),
    ),
  );
  return c.json(created, 201);
});

oidcAdminRoutes.delete('/clients/:clientId', async (c) => {
  const clientId = c.req.param('clientId');
  if (
    !clientId ||
    clientId.trim().length === 0 ||
    clientId.length > MAX_CLIENT_ID_LENGTH ||
    CONTROL_CHAR_RE.test(clientId)
  ) {
    return apiError(c, 400, 'invalid_client_id', 'Invalid clientId parameter');
  }
  const ip = requestIp(c);
  const result = await doRpcJson<{ ok: true }>('account.deleteOidcClient', () =>
    getAccountStub(c.env).deleteOidcClientRpc(clientId, ip),
  );
  return c.json(result);
});

oidcAdminRoutes.get('/authorize/context', async (c) => {
  const checked = await validateOidcAuthorize(c.env, oidcAuthorizeInputFromQuery(c.req.query()));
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
    const checked = await validateOidcAuthorize(c.env, data);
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

  const approved = await doRpcJson<{ code: string; redirectUri: string; state: string | null }>(
    'account.approveOidcAuthorize',
    () =>
      getAccountStub(c.env).approveOidcAuthorizeRpc(
        JSON.stringify({
          clientId: data.clientId,
          redirectUri: data.redirectUri,
          responseType: data.responseType,
          scope: data.scope,
          state: data.state ?? null,
          nonce: data.nonce ?? null,
          codeChallenge: data.codeChallenge,
          codeChallengeMethod: data.codeChallengeMethod,
          identityId: data.identityId ?? null,
          ...(data.federatedClaims !== undefined ? { federatedClaims: data.federatedClaims } : {}),
          ip: requestIp(c),
        }),
      ),
  );
  return c.json({
    redirectTo: buildRedirectUrl(approved.redirectUri, {
      code: approved.code,
      state: approved.state ?? undefined,
    }),
  });
});
