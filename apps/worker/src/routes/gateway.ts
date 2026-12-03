import { Hono, type Context } from 'hono';
import {
  API_PATHS,
  normalizeDomainPattern,
  type AgentConnectionCreatedDTO,
  type AgentConnectionDTO,
  type ApprovalRequestDTO,
  type CapabilityTokenCreatedDTO,
  type CapabilityTokenDTO,
  type CustodyAuditEntryDTO,
  type GatewayStatsDTO,
  type GatewaySummaryDTO,
  type IdentityDTO,
  type MailDraftDTO,
  type PermissionRuleDTO,
  type SecretShareDTO,
  type SecretSharePublicDTO,
  type ServiceCredentialDTO,
  type ToolQuotaDTO,
  type ToolUsageDTO,
  type TrustWindowDTO,
  type WebAuthnCredentialDTO,
} from '@clavis/shared';
import type { AgentPrincipal } from '../durable/gateway';
import type { AppEnv } from '../env';
import { getAccountStub, getGatewayStub, requestIp } from '../lib/account';
import {
  authenticateAgentRequest,
  executeCustodyHttp,
  executeCustodyProbe,
  executeOwnerProbe,
  filterVisibleCredentials,
} from '../lib/custody-engine';
import { executeCustodyJitLease } from '../lib/custody-tools';
import { DOError, doJson } from '../lib/do';
import { resolveRequestAppContext } from '../lib/domain';
import { broadcastRealtime } from '../lib/effects';
import {
  createAgentSchema,
  createCapabilitySchema,
  createCredentialSchema,
  createMailDraftSchema,
  createShareSchema,
  deleteWebAuthnSchema,
  invokeSchema,
  leaseSchema,
  probeSchema,
  registerWebAuthnSchema,
  resetQuotaSchema,
  resolveApprovalSchema,
  sendMailDraftSchema,
  updateAgentSchema,
  updateCredentialSchema,
  updateMailDraftSchema,
  upsertQuotaSchema,
  upsertRuleSchema,
  webAuthnChallengeSchema,
} from '../lib/gateway-schemas';
import { ApiError, safeJsonObject, unauthorized } from '../lib/http';
import { buildDraftEml, sendMailDraft } from '../lib/mail-send';
import { parseJson } from '../lib/validate';
import { requireAuth, requireWeb } from '../middleware';

export const gatewayRoutes = new Hono<AppEnv>();

// ─── Agent-authenticated runtime endpoints (CLI & external agents) ─────────
async function requireAgent(
  c: Context<AppEnv>,
  options: { allowInactiveForAudit?: boolean } = {},
): Promise<AgentPrincipal> {
  const principal = await authenticateAgentRequest(c.env, c.req.raw);
  if (!principal) {
    throw new ApiError(401, 'agent_unauthorized', 'Valid agent or capability Bearer token required');
  }
  // H7: Enforce kill switch & expiry immediately on all agent routes
  if (!options.allowInactiveForAudit) {
    if (principal.status === 'killed') {
      throw new ApiError(403, 'agent_killed', 'Connection has been shut off by the kill switch');
    }
    if (principal.status === 'expired') {
      throw new ApiError(403, 'agent_expired', 'Connection access deadline has expired');
    }
  }
  return principal;
}

gatewayRoutes.get('/agent/status', async (c) => {
  const principal = await requireAgent(c);
  const creds = await doJson<{ items: ServiceCredentialDTO[] }>(
    getGatewayStub(c.env),
    '/credentials',
  );
  return c.json({
    principal: {
      id: principal.id,
      name: principal.name,
      kind: principal.kind,
      status: principal.status,
      expiresAt: principal.expiresAt,
      defaultTier: principal.defaultTier,
    },
    services: filterVisibleCredentials(creds.items, principal),
  });
});

gatewayRoutes.post('/invoke', async (c) => {
  const principal = await requireAgent(c, { allowInactiveForAudit: true });
  const body = await parseJson(c, invokeSchema);
  const { status, result } = await executeCustodyHttp(c.env, principal, body);
  return c.json(result, status as 200);
});

gatewayRoutes.post('/probe', async (c) => {
  const principal = await requireAgent(c, { allowInactiveForAudit: true });
  const body = await parseJson(c, probeSchema);
  const out = await executeCustodyProbe(c.env, principal, body);
  if (out.status !== 200) {
    return c.json(
      { error: { code: 'probe_refused', message: out.error ?? 'Probe refused' }, auditId: out.auditId },
      out.status as 403,
    );
  }
  return c.json({ probe: out.probe, auditId: out.auditId });
});

gatewayRoutes.post('/lease', async (c) => {
  const principal = await requireAgent(c, { allowInactiveForAudit: true });
  const body = await parseJson(c, leaseSchema);
  const out = await executeCustodyJitLease(c.env, principal, body);
  if (out.status === 202 && out.approval) {
    return c.json({ outcome: 'pending_approval', approval: out.approval, auditId: out.auditId }, 202);
  }
  if (out.status !== 200) {
    return c.json(
      { error: { code: 'lease_refused', message: out.error ?? 'Lease refused' }, auditId: out.auditId },
      out.status as 403,
    );
  }
  return c.json({ lease: out.lease, auditId: out.auditId });
});

gatewayRoutes.get('/approvals/:id/status', async (c) => {
  const principal = await requireAgent(c);
  const approval = await doJson<ApprovalRequestDTO>(
    getGatewayStub(c.env),
    `/approvals/${encodeURIComponent(c.req.param('id'))}`,
  );
  if (approval.agentId !== principal.id) {
    return unauthorized(c, 'Approval does not belong to this agent');
  }
  return c.json({ approval });
});

// ─── Owner / Extension management endpoints ────────────────────────────────

gatewayRoutes.get('/summary', requireAuth, async (c) => {
  const stats = await doJson<GatewayStatsDTO>(getGatewayStub(c.env), '/summary');
  const origin = new URL(c.req.url).origin;
  return c.json({
    ...stats,
    mcpUrl: `${origin}${API_PATHS.mcp}`,
  } satisfies GatewaySummaryDTO);
});

// Credentials: web + extension can create & list (supports Chrome extension one-click API key capture)
gatewayRoutes.get('/credentials', requireAuth, async (c) => {
  const data = await doJson<{ items: ServiceCredentialDTO[] }>(
    getGatewayStub(c.env),
    '/credentials',
  );
  return c.json(data);
});

gatewayRoutes.post('/credentials', requireAuth, async (c) => {
  const auth = c.get('auth');
  const body = await parseJson(c, createCredentialSchema);
  const normalizedDomains = body.allowedDomains.map((d) => normalizeDomainPattern(d));
  if (normalizedDomains.some((d) => !d)) {
    throw new ApiError(400, 'invalid_domain', 'One or more allowedDomains are malformed');
  }
  const source = body.source ?? (auth.scope === 'extension' ? 'extension_capture' : 'console');
  const created = await doJson<ServiceCredentialDTO>(getGatewayStub(c.env), '/credentials', {
    method: 'POST',
    body: JSON.stringify({
      ...body,
      allowedDomains: normalizedDomains as string[],
      source,
    }),
  });
  return c.json(created, 201);
});

gatewayRoutes.patch('/credentials/:id', requireAuth, requireWeb, async (c) => {
  const body = await parseJson(c, updateCredentialSchema);
  if (body.allowedDomains) {
    const normalized = body.allowedDomains.map((d) => normalizeDomainPattern(d));
    if (normalized.some((d) => !d)) {
      throw new ApiError(400, 'invalid_domain', 'One or more allowedDomains are malformed');
    }
    body.allowedDomains = normalized as string[];
  }
  const updated = await doJson<ServiceCredentialDTO>(
    getGatewayStub(c.env),
    `/credentials/${encodeURIComponent(c.req.param('id'))}`,
    { method: 'PATCH', body: JSON.stringify(body) },
  );
  return c.json(updated);
});

gatewayRoutes.delete('/credentials/:id', requireAuth, requireWeb, async (c) => {
  await doJson(getGatewayStub(c.env), `/credentials/${encodeURIComponent(c.req.param('id'))}`, {
    method: 'DELETE',
  });
  return c.json({ ok: true });
});

// Agents: extension can list agents (to assign captured keys); web manages create/update/kill/delete
gatewayRoutes.get('/agents', requireAuth, async (c) => {
  const data = await doJson<{ items: AgentConnectionDTO[] }>(getGatewayStub(c.env), '/agents');
  return c.json(data);
});

gatewayRoutes.post('/agents', requireAuth, requireWeb, async (c) => {
  const body = await parseJson(c, createAgentSchema);
  const created = await doJson<AgentConnectionCreatedDTO>(getGatewayStub(c.env), '/agents', {
    method: 'POST',
    body: JSON.stringify(body),
  });
  return c.json(created, 201);
});

gatewayRoutes.patch('/agents/:id', requireAuth, requireWeb, async (c) => {
  const body = await parseJson(c, updateAgentSchema);
  const updated = await doJson<AgentConnectionDTO>(
    getGatewayStub(c.env),
    `/agents/${encodeURIComponent(c.req.param('id'))}`,
    { method: 'PATCH', body: JSON.stringify(body) },
  );
  return c.json(updated);
});

gatewayRoutes.post('/agents/:id/kill', requireAuth, requireWeb, async (c) => {
  const raw = (await safeJsonObject(c)) as { killed?: boolean };
  const result = await doJson<AgentConnectionDTO & { revokedApprovalIds?: string[] }>(
    getGatewayStub(c.env),
    `/agents/${encodeURIComponent(c.req.param('id'))}/kill`,
    { method: 'POST', body: JSON.stringify(raw) },
  );
  const { revokedApprovalIds, ...agentDto } = result;
  if (Array.isArray(revokedApprovalIds)) {
    for (const approvalId of revokedApprovalIds) {
      await broadcastRealtime(c.env, {
        type: 'gateway.approval_resolved',
        approvalId,
        status: 'refused',
      });
    }
  }
  return c.json(agentDto);
});

gatewayRoutes.delete('/agents/:id', requireAuth, requireWeb, async (c) => {
  await doJson(getGatewayStub(c.env), `/agents/${encodeURIComponent(c.req.param('id'))}`, {
    method: 'DELETE',
  });
  return c.json({ ok: true });
});

// Semantic Permission Matrix Rules
gatewayRoutes.get('/rules', requireAuth, requireWeb, async (c) => {
  const agentId = c.req.query('agentId');
  const q = agentId ? `?agentId=${encodeURIComponent(agentId)}` : '';
  const data = await doJson<{ items: PermissionRuleDTO[] }>(getGatewayStub(c.env), `/rules${q}`);
  return c.json(data);
});

gatewayRoutes.put('/rules', requireAuth, requireWeb, async (c) => {
  const body = await parseJson(c, upsertRuleSchema);
  const saved = await doJson<PermissionRuleDTO>(getGatewayStub(c.env), '/rules', {
    method: 'PUT',
    body: JSON.stringify(body),
  });
  return c.json(saved);
});

gatewayRoutes.delete('/rules/:id', requireAuth, requireWeb, async (c) => {
  await doJson(getGatewayStub(c.env), `/rules/${encodeURIComponent(c.req.param('id'))}`, {
    method: 'DELETE',
  });
  return c.json({ ok: true });
});

// Daily Tool Quotas & Circuit Breaker
gatewayRoutes.get('/quotas', requireAuth, requireWeb, async (c) => {
  const data = await doJson<{ quotas: ToolQuotaDTO[]; usage: ToolUsageDTO[] }>(
    getGatewayStub(c.env),
    '/quotas',
  );
  return c.json(data);
});

gatewayRoutes.put('/quotas', requireAuth, requireWeb, async (c) => {
  const body = await parseJson(c, upsertQuotaSchema);
  const saved = await doJson<ToolQuotaDTO>(getGatewayStub(c.env), '/quotas', {
    method: 'PUT',
    body: JSON.stringify(body),
  });
  return c.json(saved);
});

gatewayRoutes.post('/quotas/reset', requireAuth, requireWeb, async (c) => {
  const body = await parseJson(c, resetQuotaSchema);
  await doJson(getGatewayStub(c.env), '/quotas/reset', {
    method: 'POST',
    body: JSON.stringify(body),
  });
  return c.json({ ok: true });
});

// Owner plaintext-free probe directly from Console
gatewayRoutes.post('/credentials/:id/probe', requireAuth, requireWeb, async (c) => {
  const raw = (await safeJsonObject(c)) as { url?: string };
  const probeUrl = typeof raw.url === 'string' && raw.url.trim() ? raw.url.trim() : undefined;
  const out = await executeOwnerProbe(c.env, c.req.param('id'), probeUrl);
  if (!out.ok) {
    return c.json(
      { ok: false, error: out.error, auditId: out.auditId },
      out.status as 400,
    );
  }
  return c.json({ ok: true, probe: out.probe, auditId: out.auditId });
});

// Immutable Custody Audit & Cost Ledger
gatewayRoutes.get('/audit', requireAuth, requireWeb, async (c) => {
  const limit = c.req.query('limit') ?? '50';
  const data = await doJson<{ items: CustodyAuditEntryDTO[] }>(
    getGatewayStub(c.env),
    `/audit?limit=${encodeURIComponent(limit)}`,
  );
  return c.json(data);
});

// WebAuthn Biometric Passkeys, Server Challenges & Async Approvals (H6)
gatewayRoutes.post('/webauthn/challenges', requireAuth, requireWeb, async (c) => {
  const raw = await safeJsonObject(c);
  const parsed = webAuthnChallengeSchema.safeParse(raw);
  if (!parsed.success) {
    throw new ApiError(400, 'invalid_request', parsed.error.issues[0]?.message ?? 'Invalid challenge request');
  }
  const reqCtx = resolveRequestAppContext(c.req.url, null);
  const created = await doJson<{ id: string; purpose: string; challenge: string; expiresAt: string }>(
    getGatewayStub(c.env),
    '/webauthn/challenges',
    { method: 'POST', body: JSON.stringify(parsed.data) },
  );
  let userId: string | undefined;
  if (parsed.data.purpose === 'register') {
    const ownerInfo = await doJson<{ webauthnUserId: string }>(
      getAccountStub(c.env),
      '/owner/webauthn-user',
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

gatewayRoutes.get('/webauthn/credentials', requireAuth, requireWeb, async (c) => {
  const data = await doJson<{ items: WebAuthnCredentialDTO[] }>(
    getGatewayStub(c.env),
    '/webauthn/credentials',
  );
  return c.json(data);
});

gatewayRoutes.post('/webauthn/credentials', requireAuth, requireWeb, async (c) => {
  const body = await parseJson(c, registerWebAuthnSchema);
  const reqCtx = resolveRequestAppContext(c.req.url, null);
  const created = await doJson<WebAuthnCredentialDTO>(
    getGatewayStub(c.env),
    '/webauthn/credentials',
    {
      method: 'POST',
      body: JSON.stringify({ ...body, expectedOrigin: reqCtx.expectedOrigin }),
    },
  );
  return c.json(created, 201);
});

gatewayRoutes.delete('/webauthn/credentials/:id', requireAuth, requireWeb, async (c) => {
  const raw = await safeJsonObject(c);
  const parsed = deleteWebAuthnSchema.safeParse(raw);
  if (!parsed.success) {
    throw new ApiError(400, 'invalid_request', parsed.error.issues[0]?.message ?? 'Invalid passkey deletion payload');
  }
  const body = parsed.data;
  const reqCtx = resolveRequestAppContext(c.req.url, null);
  let ownerPassphraseVerified = false;

  if (body.ownerPassphrase) {
    // B8: Verify owner passphrase directly in AccountDO without minting or leaking a web session.
    try {
      await doJson<{ valid: true }>(getAccountStub(c.env), '/owner/verify-passphrase', {
        method: 'POST',
        body: JSON.stringify({
          secret: body.ownerPassphrase,
          ip: requestIp(c),
        }),
      });
      ownerPassphraseVerified = true;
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

  await doJson(
    getGatewayStub(c.env),
    `/webauthn/credentials/${encodeURIComponent(c.req.param('id'))}`,
    {
      method: 'DELETE',
      body: JSON.stringify({
        challengeId: body.challengeId,
        assertion: body.assertion,
        expectedOrigin: reqCtx.expectedOrigin,
        expectedRpId: reqCtx.expectedRpId,
        ownerPassphraseVerified,
      }),
    },
  );
  return c.json({ ok: true });
});

gatewayRoutes.get('/approvals', requireAuth, async (c) => {
  const status = c.req.query('status');
  const q = status ? `?status=${encodeURIComponent(status)}` : '';
  const data = await doJson<{ items: ApprovalRequestDTO[]; trustWindows: TrustWindowDTO[] }>(
    getGatewayStub(c.env),
    `/approvals${q}`,
  );
  return c.json(data);
});

gatewayRoutes.post('/approvals/:id/resolve', requireAuth, requireWeb, async (c) => {
  const body = await parseJson(c, resolveApprovalSchema);
  const reqCtx = resolveRequestAppContext(c.req.url, null);
  const resolved = await doJson<{
    approval: ApprovalRequestDTO;
    trustWindow: TrustWindowDTO | null;
  }>(getGatewayStub(c.env), `/approvals/${encodeURIComponent(c.req.param('id'))}/resolve`, {
    method: 'POST',
    body: JSON.stringify({
      ...body,
      expectedOrigin: reqCtx.expectedOrigin,
      expectedRpId: reqCtx.expectedRpId,
    }),
  });
  await broadcastRealtime(c.env, {
    type: 'gateway.approval_resolved',
    approvalId: resolved.approval.id,
    status: resolved.approval.status as 'approved' | 'refused' | 'expired',
  });
  return c.json(resolved);
});

gatewayRoutes.delete('/trust-windows/:id', requireAuth, requireWeb, async (c) => {
  await doJson(
    getGatewayStub(c.env),
    `/trust-windows/${encodeURIComponent(c.req.param('id'))}`,
    { method: 'DELETE' },
  );
  return c.json({ ok: true });
});

// Human E2E Encrypted Shares (owner management)
gatewayRoutes.get('/shares', requireAuth, requireWeb, async (c) => {
  const data = await doJson<{ items: SecretShareDTO[] }>(getGatewayStub(c.env), '/shares');
  return c.json(data);
});

gatewayRoutes.post('/shares', requireAuth, requireWeb, async (c) => {
  const body = await parseJson(c, createShareSchema);
  const created = await doJson<SecretShareDTO>(getGatewayStub(c.env), '/shares', {
    method: 'POST',
    body: JSON.stringify(body),
  });
  return c.json(created, 201);
});

gatewayRoutes.delete('/shares/:id', requireAuth, requireWeb, async (c) => {
  await doJson(getGatewayStub(c.env), `/shares/${encodeURIComponent(c.req.param('id'))}`, {
    method: 'DELETE',
  });
  return c.json({ ok: true });
});

// Scoped Capability Tokens (external/team agent delegation)
gatewayRoutes.get('/capabilities', requireAuth, requireWeb, async (c) => {
  const data = await doJson<{ items: CapabilityTokenDTO[] }>(
    getGatewayStub(c.env),
    '/capabilities',
  );
  return c.json(data);
});

gatewayRoutes.post('/capabilities', requireAuth, requireWeb, async (c) => {
  const body = await parseJson(c, createCapabilitySchema);
  const created = await doJson<CapabilityTokenCreatedDTO>(getGatewayStub(c.env), '/capabilities', {
    method: 'POST',
    body: JSON.stringify(body),
  });
  return c.json(created, 201);
});

gatewayRoutes.delete('/capabilities/:id', requireAuth, requireWeb, async (c) => {
  const res = await doJson<{ ok: true; revokedApprovalIds?: string[] }>(
    getGatewayStub(c.env),
    `/capabilities/${encodeURIComponent(c.req.param('id'))}`,
    { method: 'DELETE' },
  );
  for (const approvalId of res.revokedApprovalIds ?? []) {
    await broadcastRealtime(c.env, { type: 'gateway.approval_resolved', approvalId, status: 'refused' });
  }
  return c.json({ ok: true });
});

// Mail Drafts (AI-authored via mail.draft + Owner Console management & zero-plaintext sending)
gatewayRoutes.get('/mail-drafts', requireAuth, requireWeb, async (c) => {
  const status = c.req.query('status');
  const q = status ? `?status=${encodeURIComponent(status)}` : '';
  const data = await doJson<{ items: MailDraftDTO[] }>(getGatewayStub(c.env), `/mail-drafts${q}`);
  return c.json(data);
});

gatewayRoutes.post('/mail-drafts', requireAuth, requireWeb, async (c) => {
  const body = await parseJson(c, createMailDraftSchema);
  await doJson<IdentityDTO>(
    getAccountStub(c.env),
    `/identities/${encodeURIComponent(body.identityId)}`,
  );
  const created = await doJson<MailDraftDTO>(getGatewayStub(c.env), '/mail-drafts', {
    method: 'POST',
    body: JSON.stringify({ ...body, agentId: 'owner-console' }),
  });
  return c.json(created, 201);
});

gatewayRoutes.patch('/mail-drafts/:id', requireAuth, requireWeb, async (c) => {
  const body = await parseJson(c, updateMailDraftSchema);
  if (body.identityId) {
    await doJson<IdentityDTO>(
      getAccountStub(c.env),
      `/identities/${encodeURIComponent(body.identityId)}`,
    );
  }
  const updated = await doJson<MailDraftDTO>(
    getGatewayStub(c.env),
    `/mail-drafts/${encodeURIComponent(c.req.param('id'))}`,
    { method: 'PATCH', body: JSON.stringify(body) },
  );
  return c.json(updated);
});

gatewayRoutes.delete('/mail-drafts/:id', requireAuth, requireWeb, async (c) => {
  await doJson(getGatewayStub(c.env), `/mail-drafts/${encodeURIComponent(c.req.param('id'))}`, {
    method: 'DELETE',
  });
  return c.json({ ok: true });
});

gatewayRoutes.get('/mail-drafts/:id/eml', requireAuth, requireWeb, async (c) => {
  const draft = await doJson<MailDraftDTO>(
    getGatewayStub(c.env),
    `/mail-drafts/${encodeURIComponent(c.req.param('id'))}`,
  );
  const identity = await doJson<IdentityDTO>(
    getAccountStub(c.env),
    `/identities/${encodeURIComponent(draft.identityId)}`,
  );
  const eml = buildDraftEml(identity.alias, draft);
  return new Response(eml, {
    headers: {
      'Content-Type': 'message/rfc822; charset=utf-8',
      'Content-Disposition': `attachment; filename="clavis-draft-${draft.id}.eml"`,
      'Cache-Control': 'no-store',
    },
  });
});

gatewayRoutes.post('/mail-drafts/:id/send', requireAuth, requireWeb, async (c) => {
  const raw = await safeJsonObject(c);
  const parsed = sendMailDraftSchema.safeParse(raw);
  if (!parsed.success) {
    throw new ApiError(400, 'invalid_request', parsed.error.issues[0]?.message ?? 'Invalid send request');
  }
  const out = await sendMailDraft(c.env, {
    draftId: c.req.param('id'),
    credentialId: parsed.data.credentialId,
    markSentManually: parsed.data.markSentManually,
  });
  if (!out.ok) {
    return c.json(
      {
        ok: false,
        error: out.error,
        ...(out.errorCode ? { errorCode: out.errorCode } : {}),
        draft: out.draft,
        provider: out.provider,
        ...(out.fallbackFrom ? { fallbackFrom: out.fallbackFrom, fallbackReason: out.fallbackReason } : {}),
      },
      out.status as 400,
    );
  }
  return c.json({
    ok: true,
    draft: out.draft,
    provider: out.provider,
    ...(out.messageId ? { messageId: out.messageId } : {}),
    ...(out.fallbackFrom ? { fallbackFrom: out.fallbackFrom, fallbackReason: out.fallbackReason } : {}),
  });
});

// Public E2E Share Claim route (recipient never sends decryption key to server)
export const publicShareRoutes = new Hono<AppEnv>();

publicShareRoutes.post('/:id/claim', async (c) => {
  const claimed = await doJson<SecretSharePublicDTO>(
    getGatewayStub(c.env),
    `/shares/${encodeURIComponent(c.req.param('id'))}/claim`,
    { method: 'POST' },
  );
  return c.json(claimed);
});
