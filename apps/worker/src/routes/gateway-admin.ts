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
import { doRpc, doRpcJson } from '../lib/do';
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
  const stats = await doRpcJson<GatewayStatsDTO>('gateway.getSummary', () => getGatewayStub(c.env).getSummaryRpc());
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
  const created = await doRpcJson<ServiceCredentialDTO>('gateway.createCredential', () =>
    getGatewayStub(c.env).createCredentialRpc(JSON.stringify({ ...body, source })),
  );
  return c.json(created, 201);
});

gatewayAdminRoutes.patch('/credentials/:id', requireAuth, requireWeb, async (c) => {
  const body = await parseJson(c, updateCredentialSchema);
  const updated = await doRpcJson<ServiceCredentialDTO>('gateway.updateCredential', () =>
    getGatewayStub(c.env).updateCredentialRpc(c.req.param('id'), JSON.stringify(body)),
  );
  return c.json(updated);
});

gatewayAdminRoutes.delete('/credentials/:id', requireAuth, requireWeb, async (c) => {
  await doRpcJson('gateway.deleteCredential', () => getGatewayStub(c.env).deleteCredentialRpc(c.req.param('id')));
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
  const data = await doRpcJson<{ items: AgentConnectionDTO[] }>('gateway.listAgents', () => getGatewayStub(c.env).listAgentsRpc());
  return c.json(data);
});

gatewayAdminRoutes.post('/agents', requireAuth, requireWeb, async (c) => {
  const body = await parseJson(c, createAgentSchema);
  const created = await doRpcJson<AgentConnectionCreatedDTO>('gateway.createAgent', () => getGatewayStub(c.env).createAgentRpc(JSON.stringify(body)));
  return c.json(created, 201);
});

gatewayAdminRoutes.patch('/agents/:id', requireAuth, requireWeb, async (c) => {
  const body = await parseJson(c, updateAgentSchema);
  const updated = await doRpcJson<AgentConnectionDTO>('gateway.updateAgent', () =>
    getGatewayStub(c.env).updateAgentRpc(c.req.param('id'), JSON.stringify(body)),
  );
  return c.json(updated);
});

gatewayAdminRoutes.post('/agents/:id/kill', requireAuth, requireWeb, async (c) => {
  const raw = (await safeJsonObject(c)) as { killed?: boolean };
  const result = await doRpcJson<AgentConnectionDTO & { revokedApprovalIds?: string[] }>(
    'gateway.toggleAgentKill',
    () => getGatewayStub(c.env).toggleAgentKillRpc(c.req.param('id'), JSON.stringify(raw)),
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
  await doRpcJson('gateway.deleteAgent', () => getGatewayStub(c.env).deleteAgentRpc(c.req.param('id')));
  return c.json({ ok: true });
});

// Semantic Permission Matrix Rules
gatewayAdminRoutes.get('/rules', requireAuth, requireWeb, async (c) => {
  const agentId = c.req.query('agentId') ?? null;
  const data = await doRpcJson<{ items: PermissionRuleDTO[] }>('gateway.listRules', () =>
    getGatewayStub(c.env).listRulesRpc(agentId),
  );
  return c.json(data);
});

gatewayAdminRoutes.put('/rules', requireAuth, requireWeb, async (c) => {
  const body = await parseJson(c, upsertRuleSchema);
  const saved = await doRpcJson<PermissionRuleDTO>('gateway.upsertRule', () => getGatewayStub(c.env).upsertRuleRpc(JSON.stringify(body)));
  return c.json(saved);
});

gatewayAdminRoutes.delete('/rules/:id', requireAuth, requireWeb, async (c) => {
  await doRpcJson('gateway.deleteRule', () => getGatewayStub(c.env).deleteRuleRpc(c.req.param('id')));
  return c.json({ ok: true });
});

// Daily Tool Quotas & Circuit Breaker
gatewayAdminRoutes.get('/quotas', requireAuth, requireWeb, async (c) => {
  const data = await doRpcJson<{ quotas: ToolQuotaDTO[]; usage: ToolUsageDTO[] }>(
    'gateway.listQuotas',
    () => getGatewayStub(c.env).listQuotasRpc(),
  );
  return c.json(data);
});

gatewayAdminRoutes.put('/quotas', requireAuth, requireWeb, async (c) => {
  const body = await parseJson(c, upsertQuotaSchema);
  const saved = await doRpcJson<ToolQuotaDTO>('gateway.upsertQuota', () => getGatewayStub(c.env).upsertQuotaRpc(JSON.stringify(body)));
  return c.json(saved);
});

gatewayAdminRoutes.post('/quotas/reset', requireAuth, requireWeb, async (c) => {
  const body = await parseJson(c, resetQuotaSchema);
  await doRpcJson('gateway.resetQuotaCircuit', () => getGatewayStub(c.env).resetQuotaCircuitRpc(JSON.stringify(body)));
  return c.json({ ok: true });
});

// Immutable Custody Audit & Cost Ledger
gatewayAdminRoutes.get('/audit', requireAuth, requireWeb, async (c) => {
  const limit = c.req.query('limit') ?? '50';
  const data = await doRpcJson<{ items: CustodyAuditEntryDTO[] }>('gateway.listAudit', () =>
    getGatewayStub(c.env).listAuditRpc(limit),
  );
  return c.json(data);
});

// Scoped Capability Tokens (external/team agent delegation)
gatewayAdminRoutes.get('/capabilities', requireAuth, requireWeb, async (c) => {
  const data = await doRpcJson<{ items: CapabilityTokenDTO[] }>('gateway.listCapabilities', () =>
    getGatewayStub(c.env).listCapabilitiesRpc(),
  );
  return c.json(data);
});

gatewayAdminRoutes.post('/capabilities', requireAuth, requireWeb, async (c) => {
  const body = await parseJson(c, createCapabilitySchema);
  const created = await doRpcJson<CapabilityTokenCreatedDTO>('gateway.createCapability', () =>
    getGatewayStub(c.env).createCapabilityRpc(JSON.stringify(body)),
  );
  return c.json(created, 201);
});

gatewayAdminRoutes.delete('/capabilities/:id', requireAuth, requireWeb, async (c) => {
  const res = await doRpcJson<{ ok: true; revokedApprovalIds?: string[] }>(
    'gateway.revokeCapability',
    () => getGatewayStub(c.env).revokeCapabilityRpc(c.req.param('id')),
  );
  for (const approvalId of res.revokedApprovalIds ?? []) {
    await broadcastRealtime(c.env, { type: 'gateway.approval_resolved', approvalId, status: 'refused' });
  }
  return c.json({ ok: true });
});
