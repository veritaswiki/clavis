import type { Context, MiddlewareHandler } from 'hono';
import { API_PREFIX } from '@clavis/shared';
import type { AppEnv, AuthContext } from './env';
import { getAccountStub } from './lib/account';
import { doRpc } from './lib/do';
import { apiError, extractBearerToken, forbidden, getSessionCookie, unauthorized } from './lib/http';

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

const STATIC_SECURITY_HEADERS: readonly (readonly [string, string])[] = [
  ['X-Content-Type-Options', 'nosniff'],
  ['Referrer-Policy', 'no-referrer'],
  ['X-Frame-Options', 'DENY'],
  ['X-Permitted-Cross-Domain-Policies', 'none'],
  ['Origin-Agent-Cluster', '?1'],
  [
    'Permissions-Policy',
    'camera=(), microphone=(), geolocation=(), payment=(), usb=(), bluetooth=(), interest-cohort=()',
  ],
  ['Cross-Origin-Opener-Policy', 'same-origin'],
];

const CROSS_ORIGIN_OAUTH_PATHS = new Set(['/oauth/jwks', '/oauth/token', '/oauth/userinfo']);
const NO_STORE_PREFIXES = ['/api/', '/identity/', '/oauth/', '/mcp/'] as const;
const NON_DOCUMENT_PREFIXES = ['/api/', '/identity/', '/notifications/', '/mcp', '/.well-known/'] as const;
const SAFE_METHODS = new Set(['GET', 'HEAD', 'OPTIONS']);
const PUBLIC_SHARE_CLAIM_PREFIX = `${API_PREFIX}/shares/`;
const SHARE_CLAIM_SUFFIX = '/claim';
const AUTH_PAIR_PATH = `${API_PREFIX}/auth/pair`;
const EXTENSION_ORIGIN_RE = /^(?:chrome|moz)-extension:\/\/[a-zA-Z0-9][a-zA-Z0-9-]*$/;

function isPublicShareClaimPath(path: string): boolean {
  if (!path.startsWith(PUBLIC_SHARE_CLAIM_PREFIX) || !path.endsWith(SHARE_CLAIM_SUFFIX)) {
    return false;
  }
  const shareId = path.slice(PUBLIC_SHARE_CLAIM_PREFIX.length, -SHARE_CLAIM_SUFFIX.length);
  return shareId.length > 0 && !shareId.includes('/');
}

export const securityHeaders: MiddlewareHandler<AppEnv> = async (c, next) => {
  if (c.req.header('upgrade')?.toLowerCase() === 'websocket') {
    await next();
    return;
  }
  await next();
  const url = new URL(c.req.url);
  const path = url.pathname;
  if (url.protocol === 'https:') {
    c.header('Strict-Transport-Security', 'max-age=63072000; includeSubDomains; preload');
  }
  for (const [name, value] of STATIC_SECURITY_HEADERS) {
    c.header(name, value);
  }
  const acao = c.res.headers.get('access-control-allow-origin');
  const isCrossOriginResource =
    acao === '*' ||
    Boolean(acao && acao !== url.origin) ||
    path.startsWith('/.well-known/') ||
    CROSS_ORIGIN_OAUTH_PATHS.has(path);
  c.header('Cross-Origin-Resource-Policy', isCrossOriginResource ? 'cross-origin' : 'same-origin');
  const isNoStoreSurface = path === '/mcp' || NO_STORE_PREFIXES.some((p) => path.startsWith(p));
  if (isNoStoreSurface && !c.res.headers.has('cache-control')) {
    c.header('Cache-Control', 'no-store, private');
    c.header('Pragma', 'no-cache');
  }
  const isDocument =
    c.req.method === 'GET' &&
    !NON_DOCUMENT_PREFIXES.some((p) => path.startsWith(p)) &&
    (!path.startsWith('/oauth/') || path === '/oauth/consent');
  if (isDocument) c.header('Content-Security-Policy', WEB_CSP);
};

export const corsMiddleware: MiddlewareHandler<AppEnv> = async (c, next) => {
  const origin = c.req.header('origin');
  const allowed = Boolean(
    origin && (origin === new URL(c.req.url).origin || isExtensionOrigin(origin)),
  );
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
  if (SAFE_METHODS.has(method) || extractBearerToken(c.req.header('authorization'))) {
    await next();
    return;
  }
  const url = new URL(c.req.url);
  const path = url.pathname;
  if (
    (path.startsWith('/api/alias/') || path === '/api/v2/aliases') &&
    Boolean(c.req.header('authentication')?.trim())
  ) {
    await next();
    return;
  }
  if (
    path === '/api/accounts/prelogin' ||
    path.startsWith('/identity/') ||
    isPublicShareClaimPath(path)
  ) {
    await next();
    return;
  }
  const origin = c.req.header('origin');
  if (
    method === 'POST' &&
    path === AUTH_PAIR_PATH &&
    (origin ? isExtensionOrigin(origin) : c.req.header('x-clavis-client') === 'extension')
  ) {
    await next();
    return;
  }
  if (c.req.header('sec-fetch-site')?.trim().toLowerCase() === 'cross-site') {
    return apiError(c, 403, 'CSRF_FAILED', 'Cross-site request rejected');
  }
  if (!origin) {
    return forbidden(c, 'Origin header is required for state-changing requests');
  }
  if (origin !== url.origin) {
    return forbidden(c, 'Cross-origin request rejected');
  }
  await next();
};

export async function resolveAuth(c: Context<AppEnv>): Promise<AuthContext | null> {
  const token = extractBearerToken(c.req.header('authorization')) || getSessionCookie(c);
  if (!token) return null;
  const result = await doRpc('account.validateSession', () =>
    getAccountStub(c.env).validateSessionRpc(token),
  );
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
  return EXTENSION_ORIGIN_RE.test(origin);
}
