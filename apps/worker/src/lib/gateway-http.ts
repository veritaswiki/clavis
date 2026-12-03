import type { Context } from 'hono';
import type { AgentPrincipal } from '../durable/gateway';
import type { AppEnv } from '../env';
import { authenticateAgentRequest } from './custody-engine';
import { ApiError } from './http';

/**
 * Shared HTTP authentication guard for agent-facing AI Custody Gateway routes.
 * Enforces kill switch and access deadline immediately unless the caller
 * explicitly allows inactive principals so the CustodyAuthorizer can audit the refusal.
 */
export async function requireAgent(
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
