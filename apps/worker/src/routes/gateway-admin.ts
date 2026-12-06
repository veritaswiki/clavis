import { Hono } from 'hono';
import {
  API_PATHS,
  type AgentConnectionCreatedDTO,
  type AgentConnectionDTO,
  type CapabilityTokenCreatedDTO,
  type CapabilityTokenDTO,
  type CustodyAuditEntryDTO,
  type GatewayStatsDTO,
  type GatewaySummaryDTO,
  type PermissionRuleDTO,
  type ServiceCredentialDTO,
  type ToolQuotaDTO,
  type ToolUsageDTO,
} from '@clavis/shared';
import type { AppEnv } from '../env';
import { getGatewayStub } from '../lib/account';
import { executeOwnerProbe } from '../lib/custody-probe';
import { doDelete, doJson, doPatch, doPost, doPut, doRpc } from '../lib/do';
import { broadcastRealtime } from '../lib/effects';
import {
  createAgentSchema,
  createCapabilitySchema,
  createCredentialSchema,
  resetQuotaSchema,
  updateAgentSchema,
  updateCredentialSchema,
  upsertQuotaSchema,
  upsertRuleSchema,
} from '../lib/gateway-schemas';
import { safeJsonObject } from '../lib/http';
import { parseJson } from '../lib/validate';
import { requireAuth, requireWeb } from '../middleware';

/**
 * Owner / Extension AI Custody Gateway management routes:
 * summary KPIs, credentials, agents, permission rules, daily quotas, audit, and capabilities.
 */
export const gatewayAdminRoutes = new Hono<AppEnv>();

gatewayAdminRoutes.get('/summary', requireAuth, async (c) => {
  const stats = await doJson<GatewayStatsDTO>(getGatewayStub(c.env), '/summary');
  const origin = new URL(c.req.url).origin;
  return c.json({
    ...stats,
    mcpUrl: `${origin}${API_PATHS.mcp}`,
  } satisfies GatewaySummaryDTO);
});

// Credentials: web + extension can create & list (supports Chrome extension one-click API key capture)
gatewayAdminRoutes.get('/credentials', requireAuth, async (c) => {
  const data = await doRpc('gateway.listCredentials', () =>
    getGatewayStub(c.env).listCredentialsRpc(),
  );
  return c.json(data);
});

gatewayAdminRoutes.post('/credentials', requireAuth, async (c) => {
  const auth = c.get('auth');
  const body = await parseJson(c, createCredentialSchema);
  const source = body.source ?? (auth.scope === 'extension' ? 'extension_capture' : 'console');
  const created = await doPost<ServiceCredentialDTO>(getGatewayStub(c.env), '/credentials', {
    ...body,
    source,
  });
  return c.json(created, 201);
});

gatewayAdminRoutes.patch('/credentials/:id', requireAuth, requireWeb, async (c) => {
  const body = await parseJson(c, updateCredentialSchema);
  const updated = await doPatch<ServiceCredentialDTO>(
    getGatewayStub(c.env),
    `/credentials/${encodeURIComponent(c.req.param('id'))}`,
    body,
  );
  return c.json(updated);
});

gatewayAdminRoutes.delete('/credentials/:id', requireAuth, requireWeb, async (c) => {
  await doDelete(getGatewayStub(c.env), `/credentials/${encodeURIComponent(c.req.param('id'))}`);
  return c.json({ ok: true });
});

// Owner plaintext-free probe directly from Console
gatewayAdminRoutes.post('/credentials/:id/probe', requireAuth, requireWeb, async (c) => {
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

// Agents: extension can list agents (to assign captured keys); web manages create/update/kill/delete
gatewayAdminRoutes.get('/agents', requireAuth, async (c) => {
  const data = await doJson<{ items: AgentConnectionDTO[] }>(getGatewayStub(c.env), '/agents');
  return c.json(data);
});

gatewayAdminRoutes.post('/agents', requireAuth, requireWeb, async (c) => {
  const body = await parseJson(c, createAgentSchema);
  const created = await doPost<AgentConnectionCreatedDTO>(getGatewayStub(c.env), '/agents', body);
  return c.json(created, 201);
});

gatewayAdminRoutes.patch('/agents/:id', requireAuth, requireWeb, async (c) => {
  const body = await parseJson(c, updateAgentSchema);
  const updated = await doPatch<AgentConnectionDTO>(
    getGatewayStub(c.env),
    `/agents/${encodeURIComponent(c.req.param('id'))}`,
    body,
  );
  return c.json(updated);
});

gatewayAdminRoutes.post('/agents/:id/kill', requireAuth, requireWeb, async (c) => {
  const raw = (await safeJsonObject(c)) as { killed?: boolean };
  const result = await doPost<AgentConnectionDTO & { revokedApprovalIds?: string[] }>(
    getGatewayStub(c.env),
    `/agents/${encodeURIComponent(c.req.param('id'))}/kill`,
    raw,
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

gatewayAdminRoutes.delete('/agents/:id', requireAuth, requireWeb, async (c) => {
  await doDelete(getGatewayStub(c.env), `/agents/${encodeURIComponent(c.req.param('id'))}`);
  return c.json({ ok: true });
});

// Semantic Permission Matrix Rules
gatewayAdminRoutes.get('/rules', requireAuth, requireWeb, async (c) => {
  const agentId = c.req.query('agentId');
  const q = agentId ? `?agentId=${encodeURIComponent(agentId)}` : '';
  const data = await doJson<{ items: PermissionRuleDTO[] }>(getGatewayStub(c.env), `/rules${q}`);
  return c.json(data);
});

gatewayAdminRoutes.put('/rules', requireAuth, requireWeb, async (c) => {
  const body = await parseJson(c, upsertRuleSchema);
  const saved = await doPut<PermissionRuleDTO>(getGatewayStub(c.env), '/rules', body);
  return c.json(saved);
});

gatewayAdminRoutes.delete('/rules/:id', requireAuth, requireWeb, async (c) => {
  await doDelete(getGatewayStub(c.env), `/rules/${encodeURIComponent(c.req.param('id'))}`);
  return c.json({ ok: true });
});

// Daily Tool Quotas & Circuit Breaker
gatewayAdminRoutes.get('/quotas', requireAuth, requireWeb, async (c) => {
  const data = await doJson<{ quotas: ToolQuotaDTO[]; usage: ToolUsageDTO[] }>(
    getGatewayStub(c.env),
    '/quotas',
  );
  return c.json(data);
});

gatewayAdminRoutes.put('/quotas', requireAuth, requireWeb, async (c) => {
  const body = await parseJson(c, upsertQuotaSchema);
  const saved = await doPut<ToolQuotaDTO>(getGatewayStub(c.env), '/quotas', body);
  return c.json(saved);
});

gatewayAdminRoutes.post('/quotas/reset', requireAuth, requireWeb, async (c) => {
  const body = await parseJson(c, resetQuotaSchema);
  await doPost(getGatewayStub(c.env), '/quotas/reset', body);
  return c.json({ ok: true });
});

// Immutable Custody Audit & Cost Ledger
gatewayAdminRoutes.get('/audit', requireAuth, requireWeb, async (c) => {
  const limit = c.req.query('limit') ?? '50';
  const data = await doJson<{ items: CustodyAuditEntryDTO[] }>(
    getGatewayStub(c.env),
    `/audit?limit=${encodeURIComponent(limit)}`,
  );
  return c.json(data);
});

// Scoped Capability Tokens (external/team agent delegation)
gatewayAdminRoutes.get('/capabilities', requireAuth, requireWeb, async (c) => {
  const data = await doJson<{ items: CapabilityTokenDTO[] }>(
    getGatewayStub(c.env),
    '/capabilities',
  );
  return c.json(data);
});

gatewayAdminRoutes.post('/capabilities', requireAuth, requireWeb, async (c) => {
  const body = await parseJson(c, createCapabilitySchema);
  const created = await doPost<CapabilityTokenCreatedDTO>(
    getGatewayStub(c.env),
    '/capabilities',
    body,
  );
  return c.json(created, 201);
});

gatewayAdminRoutes.delete('/capabilities/:id', requireAuth, requireWeb, async (c) => {
  const res = await doDelete<{ ok: true; revokedApprovalIds?: string[] }>(
    getGatewayStub(c.env),
    `/capabilities/${encodeURIComponent(c.req.param('id'))}`,
  );
  for (const approvalId of res.revokedApprovalIds ?? []) {
    await broadcastRealtime(c.env, { type: 'gateway.approval_resolved', approvalId, status: 'refused' });
  }
  return c.json({ ok: true });
});
