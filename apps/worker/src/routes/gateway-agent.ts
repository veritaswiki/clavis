import { Hono } from 'hono';
import { DOError, doRpc } from '../lib/do';
import type { AppEnv } from '../env';
import { getGatewayStub } from '../lib/account';
import { executeCustodyHttp, filterVisibleCredentials } from '../lib/custody-engine';
import { executeCustodyProbe } from '../lib/custody-probe';
import { executeCustodyJitLease } from '../lib/custody-tools';
import { requireAgent } from '../lib/gateway-http';
import { invokeSchema, leaseSchema, probeSchema } from '../lib/gateway-schemas';
import { unauthorized } from '../lib/http';
import { parseJson } from '../lib/validate';

/**
 * Agent-authenticated AI Custody Gateway runtime endpoints (CLI & external agents).
 */
export const gatewayAgentRoutes = new Hono<AppEnv>();

gatewayAgentRoutes.get('/agent/status', async (c) => {
  const principal = await requireAgent(c);
  const creds = await doRpc('gateway.listCredentials', () =>
    getGatewayStub(c.env).listCredentialsRpc(),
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

gatewayAgentRoutes.post('/invoke', async (c) => {
  const principal = await requireAgent(c, { allowInactiveForAudit: true });
  const body = await parseJson(c, invokeSchema);
  const { status, result } = await executeCustodyHttp(c.env, principal, body);
  return c.json(result, status as 200);
});

gatewayAgentRoutes.post('/probe', async (c) => {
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

gatewayAgentRoutes.post('/lease', async (c) => {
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

gatewayAgentRoutes.get('/approvals/:id/status', async (c) => {
  const principal = await requireAgent(c);
  const approvalId = c.req.param('id');
  const approval = await doRpc('gateway.getApproval', () =>
    getGatewayStub(c.env).getApprovalRpc(approvalId),
  );
  if (!approval) {
    throw new DOError(404, 'approval_not_found', 'Approval request not found');
  }
  if (approval.agentId !== principal.id) {
    return unauthorized(c, 'Approval does not belong to this agent');
  }
  return c.json({ approval });
});
