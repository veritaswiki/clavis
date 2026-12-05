import { Hono } from 'hono';
import {
  API_PATHS,
  API_PREFIX,
  CLAVIS_VERSION,
  redactObject,
  redactString,
  type AuditEntryDTO,
} from '@clavis/shared';
import { CNSA2_SUITE_SPEC } from '@clavis/shared/pq';
import type { AppEnv } from './env';
import { getAccountStub } from './lib/account';
import { chaosMiddleware } from './lib/chaos';
import { DOError, doJson } from './lib/do';
import { ApiError, apiError, errorBody } from './lib/http';
import { idempotencyMiddleware } from './lib/idempotency';
import { requestContextMiddleware } from './lib/request-context';
import { getTrafficControlSnapshot, trafficControlMiddleware } from './lib/traffic-control';
import { corsMiddleware, csrfMiddleware, requireAuth, requireWeb, securityHeaders } from './middleware';
import setupRoutes from './routes/setup';
import authRoutes from './routes/auth';
import identityRoutes from './routes/identities';
import vaultRoutes from './routes/vault';
import mailRoutes from './routes/mail';
import realtimeRoutes from './routes/realtime';
import { bitwardenAdminRoutes } from './routes/bitwarden-admin';
import {
  bitwardenApiRoutes,
  bitwardenIdentityRoutes,
  bitwardenNotificationsRoutes,
} from './routes/bitwarden-protocol';
import {
  addyAliasRoutes,
  aliasKeyRoutes,
  mobileSettingsRoutes,
  simpleLoginRoutes,
} from './routes/alias-compat';
import { gatewayAdminRoutes } from './routes/gateway-admin';
import { gatewayAgentRoutes } from './routes/gateway-agent';
import { gatewayDraftsSharesRoutes, publicShareRoutes } from './routes/gateway-drafts-shares';
import { gatewayWebAuthnRoutes } from './routes/gateway-webauthn';
import { domainSettingsRoutes } from './routes/domain-settings';
import { mcpRoutes } from './routes/mcp';
import { oidcAdminRoutes, oidcPublicRoutes } from './routes/oidc';
import { auditVerifyRoutes, securityRoutes } from './routes/security';

export function createApp(): Hono<AppEnv> {
  const app = new Hono<AppEnv>();
  const api = new Hono<AppEnv>();

  app.use('*', requestContextMiddleware);
  app.use('*', securityHeaders);
  app.use('*', trafficControlMiddleware);
  app.use('*', chaosMiddleware);
  app.use('/api/*', corsMiddleware);
  app.use('/identity/*', corsMiddleware);
  app.use(API_PATHS.mcp, corsMiddleware);
  app.use('/api/*', csrfMiddleware);
  app.use('/api/*', idempotencyMiddleware);

  api.get('/health', (c) => {
    const reqCtx = c.get('requestContext');
    const traffic = getTrafficControlSnapshot();
    return c.json({
      ok: true,
      name: 'clavis',
      version: CLAVIS_VERSION,
      traceId: reqCtx?.traceId ?? null,
      planes: {
        current: reqCtx?.plane ?? 'control',
        supported: ['control', 'data'],
      },
      cnsa2: {
        suite: CNSA2_SUITE_SPEC.suite,
        kemAlgorithm: CNSA2_SUITE_SPEC.kemAlgorithm,
        sigAlgorithm: CNSA2_SUITE_SPEC.sigAlgorithm,
        symmetricCipher: CNSA2_SUITE_SPEC.symmetricCipher,
      },
      admission: traffic.admission,
      flags: reqCtx ? reqCtx.flags.snapshot({ environment: c.env?.ENVIRONMENT }) : {},
    });
  });
  api.route('/setup', setupRoutes);
  api.route('/auth', authRoutes);
  api.route('/identities', identityRoutes);
  api.route('/vault', vaultRoutes);
  api.route('/mail', mailRoutes);
  api.route('/realtime', realtimeRoutes);
  api.route('/bitwarden', bitwardenAdminRoutes);
  api.route('/alias-keys', aliasKeyRoutes);
  api.route('/settings/domain', domainSettingsRoutes);
  api.route('/settings', mobileSettingsRoutes);
  api.route('/oidc', oidcAdminRoutes);
  api.route('/gateway', gatewayAgentRoutes);
  api.route('/gateway', gatewayAdminRoutes);
  api.route('/gateway', gatewayWebAuthnRoutes);
  api.route('/gateway', gatewayDraftsSharesRoutes);
  api.route('/shares', publicShareRoutes);
  // Addy.io compatible endpoint (strictly scoped to `alias_gen` keys)
  api.route('/aliases', addyAliasRoutes);
  api.route('/security', securityRoutes);
  api.route('/audit', auditVerifyRoutes);

  api.get('/audit', requireAuth, requireWeb, async (c) => {
    const limit = c.req.query('limit') ?? '50';
    const entries = await doJson<AuditEntryDTO[]>(
      getAccountStub(c.env),
      `/audit?limit=${encodeURIComponent(limit)}`,
    );
    return c.json({ items: entries });
  });

  api.all('*', (c) => apiError(c, 404, 'not_found', 'Unknown API route'));
  app.route(API_PREFIX, api);

  // Single Remote MCP endpoint (AI Key-Custody Gateway, v0.1.2)
  app.route(API_PATHS.mcp, mcpRoutes);

  // Clean-room Bitwarden-compatible protocol endpoints + SimpleLogin alias endpoints
  app.route('/identity', bitwardenIdentityRoutes);
  app.route('/notifications', bitwardenNotificationsRoutes);
  app.route('/api', simpleLoginRoutes);
  app.route('/api', bitwardenApiRoutes);

  // Native OIDC Identity Provider (Authorization Code + PKCE S256, ES256 ID tokens)
  app.route('/', oidcPublicRoutes);

  app.get('/healthz', (c) => c.json({ ok: true, version: CLAVIS_VERSION }));

  app.all('*', async (c) => {
    if (c.req.path === '/api' || c.req.path.startsWith('/api/')) {
      return apiError(c, 404, 'not_found', 'Unknown API route');
    }
    if ((c.req.method === 'GET' || c.req.method === 'HEAD') && c.env.ASSETS) {
      const assetRes = await c.env.ASSETS.fetch(c.req.raw);
      const headers = new Headers(assetRes.headers);
      if (c.req.path.startsWith('/assets/') && (assetRes.ok || assetRes.status === 304)) {
        headers.set('Cache-Control', 'public, max-age=31536000, immutable');
      }
      const body = assetRes.status === 204 || assetRes.status === 304 ? null : assetRes.body;
      return new Response(body, {
        status: assetRes.status,
        statusText: assetRes.statusText,
        headers,
      });
    }
    return c.text('Clavis API is running. Build the web console to serve the UI.', 404);
  });

  app.onError((error, c) => {
    const reqCtx = c.get('requestContext');
    const traceId = reqCtx?.traceId;
    if (error instanceof ApiError) {
      const safeDetails = error.details !== undefined ? redactObject(error.details) : undefined;
      return c.json(
        errorBody(
          error.code,
          redactString(error.message),
          traceId ? { ...(typeof safeDetails === 'object' && safeDetails !== null ? (safeDetails as Record<string, unknown>) : safeDetails !== undefined ? { detail: safeDetails } : {}), traceId } : safeDetails,
        ),
        error.status as 400,
      );
    }
    if (error instanceof DOError) {
      const safeDetails = error.details !== undefined ? redactObject(error.details) : undefined;
      return c.json(
        errorBody(
          error.code,
          redactString(error.message),
          traceId ? { ...(typeof safeDetails === 'object' && safeDetails !== null ? (safeDetails as Record<string, unknown>) : safeDetails !== undefined ? { detail: safeDetails } : {}), traceId } : safeDetails,
        ),
        error.status as 400,
      );
    }
    const safeErr = redactString(error instanceof Error ? error.stack ?? error.message : String(error));
    if (reqCtx) {
      reqCtx.logger.error('Unhandled request error', { error: safeErr });
    } else {
      console.error('Unhandled request error', safeErr);
    }
    return c.json(
      errorBody('internal_error', 'Something went wrong', traceId ? { traceId } : undefined),
      500,
    );
  });

  return app;
}
