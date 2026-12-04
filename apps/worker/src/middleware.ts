import type { Context, MiddlewareHandler } from 'hono';
import { API_PREFIX } from '@clavis/shared';
import type { SessionValidation } from './durable/account/types';
import type { AppEnv, AuthContext } from './env';
import { getAccountStub } from './lib/account';
import { doPost } from './lib/do';
import {
  apiError,
  extractBearerToken,
  forbidden,
  getSessionCookie,
  unauthorized,
} from './lib/http';

const WEB_CSP = [
  "default-src 'self'",
  "script-src 'self'",
  "style-src 'self' 'unsafe-inline'",
  "img-src 'self' data:",
  "font-src 'self'",
  "connect-src 'self'",
  "frame-src 'self' blob: data:",
  "object-src 'none'",
  "base-uri 'none'",
  "form-action 'self'",
  "frame-ancestors 'none'",
  'upgrade-insecure-requests',
].join('; ');

const PUBLIC_SHARE_CLAIM_PREFIX = `${API_PREFIX}/shares/`;
const AUTH_PAIR_PATH = `${API_PREFIX}/auth/pair`;

export const securityHeaders: MiddlewareHandler<AppEnv> = async (c, next) => {
  if (c.req.header('upgrade')?.toLowerCase() === 'websocket') {
    await next();
    return;
  }
  await next();
  const url = new URL(c.req.url);
  if (url.protocol === 'https:') {
    c.header('Strict-Transport-Security', 'max-age=63072000; includeSubDomains; preload');
  }
  c.header('X-Content-Type-Options', 'nosniff');
  c.header('Referrer-Policy', 'no-referrer');
  c.header('X-Frame-Options', 'DENY');
  c.header('X-Permitted-Cross-Domain-Policies', 'none');
  c.header('Origin-Agent-Cluster', '?1');
  c.header(
    'Permissions-Policy',
    'camera=(), microphone=(), geolocation=(), payment=(), usb=(), bluetooth=(), interest-cohort=()',
  );
  c.header('Cross-Origin-Opener-Policy', 'same-origin');
  const acao = c.res.headers.get('access-control-allow-origin');
  const isCrossOriginResource =
    acao === '*' ||
    Boolean(acao && acao !== url.origin) ||
    url.pathname.startsWith('/.well-known/') ||
    url.pathname === '/oauth/jwks' ||
    url.pathname === '/oauth/token' ||
    url.pathname === '/oauth/userinfo';
  c.header('Cross-Origin-Resource-Policy', isCrossOriginResource ? 'cross-origin' : 'same-origin');
  const isNoStoreSurface =
    url.pathname.startsWith('/api/') ||
    url.pathname.startsWith('/identity/') ||
    url.pathname.startsWith('/oauth/') ||
    url.pathname === '/mcp' ||
    url.pathname.startsWith('/mcp/');
  if (isNoStoreSurface && !c.res.headers.has('cache-control')) {
    c.header('Cache-Control', 'no-store, private');
    c.header('Pragma', 'no-cache');
  }
  const isDocument =
    c.req.method === 'GET' &&
    !url.pathname.startsWith('/api/') &&
    !url.pathname.startsWith('/identity/') &&
    !url.pathname.startsWith('/notifications/') &&
    !url.pathname.startsWith('/mcp') &&
    !url.pathname.startsWith('/.well-known/') &&
    (!url.pathname.startsWith('/oauth/') || url.pathname === '/oauth/consent');
  if (isDocument) c.header('Content-Security-Policy', WEB_CSP);
};

export const corsMiddleware: MiddlewareHandler<AppEnv> = async (c, next) => {
  const origin = c.req.header('origin');
  const requestOrigin = new URL(c.req.url).origin;
  const allowed = Boolean(origin && (origin === requestOrigin || isExtensionOrigin(origin)));
  if (allowed && origin) {
    c.header('Access-Control-Allow-Origin', origin);
    c.header('Vary', 'Origin');
    c.header('Access-Control-Allow-Methods', 'GET, POST, PUT, PATCH, DELETE, OPTIONS');
    c.header(
      'Access-Control-Allow-Headers',
      'Authorization, Authentication, Content-Type, X-Clavis-Client, Device-Type, Bitwarden-Client-Name, Bitwarden-Client-Version, Auth-Email',
    );
    c.header('Access-Control-Max-Age', '600');
  }
  if (c.req.method === 'OPTIONS') {
    return allowed ? c.body(null, 204) : forbidden(c, 'Origin is not allowed');
  }
  await next();
};

export const csrfMiddleware: MiddlewareHandler<AppEnv> = async (c, next) => {
  const method = c.req.method;
  if (method === 'GET' || method === 'HEAD' || method === 'OPTIONS') {
    await next();
    return;
  }
  if (extractBearerToken(c.req.header('authorization'))) {
    await next();
    return;
  }
  const path = new URL(c.req.url).pathname;
  // SimpleLogin / Addy.io alias compatibility uses explicit API key headers (never cookies).
  if (
    (path.startsWith('/api/alias/') || path === '/api/v2/aliases') &&
    Boolean(c.req.header('authentication')?.trim())
  ) {
    await next();
    return;
  }
  // Bitwarden prelogin / OAuth token endpoints and public E2E share claims never authenticate via cookies.
  if (
    path === '/api/accounts/prelogin' ||
    path.startsWith('/identity/') ||
    (path.startsWith(PUBLIC_SHARE_CLAIM_PREFIX) &&
      path.endsWith('/claim') &&
      path.slice(PUBLIC_SHARE_CLAIM_PREFIX.length, -'/claim'.length).indexOf('/') === -1)
  ) {
    await next();
    return;
  }
  const isPairRequest = method === 'POST' && path === AUTH_PAIR_PATH;
  const origin = c.req.header('origin');
  if (
    isPairRequest &&
    ((origin && isExtensionOrigin(origin)) ||
      (!origin && c.req.header('x-clavis-client') === 'extension'))
  ) {
    // Extension service workers may omit Origin or use chrome-extension:// on initial pairing.
    // All authenticated extension requests carry Authorization: Bearer (exempt above).
    await next();
    return;
  }
  // Defense-in-depth against cross-site state-changing requests on cookie-authenticated web routes.
  const secFetchSite = c.req.header('sec-fetch-site')?.trim().toLowerCase();
  if (secFetchSite === 'cross-site') {
    return apiError(c, 403, 'CSRF_FAILED', 'Cross-site request rejected');
  }
  if (!origin) {
    return forbidden(c, 'Origin header is required for state-changing requests');
  }
  if (origin !== new URL(c.req.url).origin) {
    return forbidden(c, 'Cross-origin request rejected');
  }
  await next();
};

export async function resolveAuth(c: Context<AppEnv>): Promise<AuthContext | null> {
  const bearer = extractBearerToken(c.req.header('authorization'));
  const cookie = getSessionCookie(c);
  const token = bearer || cookie;
  if (!token) return null;

  const result = await doPost<SessionValidation>(getAccountStub(c.env), '/sessions/validate', {
    token,
  });
  if (!result.valid || !result.scope || !result.kind || !result.tokenId) return null;
  return {
    kind: result.kind,
    scope: result.scope,
    token,
    tokenId: result.tokenId,
    label: result.label ?? null,
  };
}

export const optionalAuth: MiddlewareHandler<AppEnv> = async (c, next) => {
  const auth = await resolveAuth(c);
  if (auth) c.set('auth', auth);
  await next();
};

export const requireAuth: MiddlewareHandler<AppEnv> = async (c, next) => {
  const auth = await resolveAuth(c);
  if (!auth) return unauthorized(c);
  c.set('auth', auth);
  await next();
};

export const requireWeb: MiddlewareHandler<AppEnv> = async (c, next) => {
  const auth = c.get('auth');
  if (!auth) return unauthorized(c);
  if (auth.scope !== 'web') {
    return apiError(c, 403, 'web_required', 'This action requires the web console');
  }
  await next();
};

export function isExtensionOrigin(origin: string): boolean {
  return origin.startsWith('chrome-extension://') || origin.startsWith('moz-extension://');
}
