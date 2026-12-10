import { validateUpstreamTarget } from '@clavis/shared';
import type { DoSql } from '../../lib/do-sql';
import { nowIso } from '../../lib/ids';
import type { OwnerUnwrapRpcResult } from '../rpc-contracts';
import type { QuotasAuditStore } from './quotas-audit';
import type { SecretBox } from './secret-box';
import { toCredentialDto, type CredentialRow } from './types';

type OwnerUnwrapInput = {
  credentialId?: unknown;
  toolName?: unknown;
  httpMethod?: unknown;
  url?: unknown;
  allowLocalhostHttp?: unknown;
};

function parseAllowedDomains(raw: string): string[] | null {
  try {
    const parsed: unknown = JSON.parse(raw);
    if (!Array.isArray(parsed)) return null;
    const domains: string[] = [];
    for (const item of parsed) {
      if (typeof item !== 'string' || !item.trim()) return null;
      domains.push(item.trim());
    }
    return domains;
  } catch {
    return null;
  }
}

export async function executeOwnerUnwrap(
  deps: { sql: DoSql; secrets: SecretBox; quotas: QuotasAuditStore },
  body: unknown,
): Promise<OwnerUnwrapRpcResult> {
  const input = (body && typeof body === 'object' ? body : null) as OwnerUnwrapInput | null;
  const credentialId = typeof input?.credentialId === 'string' ? input.credentialId.trim() : '';
  const cred = credentialId
    ? deps.sql.one<CredentialRow>('SELECT * FROM service_credentials WHERE id = ?', credentialId)
    : null;
  if (!cred) {
    return {
      authorized: false,
      status: 404,
      code: 'credential_not_found',
      error: 'Service credential not found',
    };
  }
  const toolName = input?.toolName === 'mail.send' ? 'mail.send' : 'credential.probe';
  const httpMethod =
    typeof input?.httpMethod === 'string' && input.httpMethod.trim()
      ? input.httpMethod.trim().toUpperCase()
      : toolName === 'mail.send'
        ? 'POST'
        : 'GET';
  const refuseOwner = async (reason: string, actionSummary: string): Promise<OwnerUnwrapRpcResult> => {
    const auditId = await deps.quotas.insertAudit({
      outcome: 'refused',
      refusalReason: reason,
      agentId: 'owner-console',
      agentName: 'Owner Console',
      credentialId: cred.id,
      service: cred.service,
      toolName,
      actionSummary,
      targetHost: null,
      httpMethod,
      httpStatus: 403,
      costEstimateUsd: 0,
      latencyMs: 0,
    });
    return { authorized: false, status: 403, error: reason, auditId };
  };
  if (cred.status !== 'active') {
    return refuseOwner(
      `Credential "${cred.label}" is ${cred.status}`,
      `Owner ${toolName} blocked (credential ${cred.status})`,
    );
  }
  const allowedDomains = parseAllowedDomains(cred.allowed_domains_json);
  if (!allowedDomains) {
    return refuseOwner(
      'Invalid allowed domains configuration',
      `Owner ${toolName} blocked (malformed allowed domains)`,
    );
  }
  const url = typeof input?.url === 'string' ? input.url : undefined;
  const defaultHost = allowedDomains[0]?.replace(/^\*\./, '');
  const targetUrl = url ?? cred.probe_url ?? (defaultHost ? `https://${defaultHost}/` : '');
  if (!targetUrl) {
    return refuseOwner('No allowed target domain configured', `Owner ${toolName} blocked`);
  }
  const targetCheck = validateUpstreamTarget(targetUrl, allowedDomains, {
    allowLocalhostHttp: input?.allowLocalhostHttp === true,
  });
  if (!targetCheck.ok) {
    return refuseOwner(targetCheck.reason, `Owner ${toolName} blocked (${targetUrl})`);
  }
  const secretValue = await deps.secrets.decryptSecret(cred);
  deps.sql.exec('UPDATE service_credentials SET last_used_at = ? WHERE id = ?', nowIso(), cred.id);
  return {
    authorized: true,
    credential: toCredentialDto(cred),
    secretValue,
    targetUrl: targetCheck.url.toString(),
    targetHost: targetCheck.hostname,
  };
}
