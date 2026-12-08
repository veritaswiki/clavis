import {
  isLocalhost,
  type OidcClientCreatedDTO,
  type OidcClientDTO,
  type OidcFederatedClaimsDTO,
} from '@clavis/shared';
import {
  DEFAULT_OIDC_SCOPES,
  SUPPORTED_OIDC_SCOPES,
  parseStoredFederatedClaims,
  validateClientFederatedClaims,
} from './oidc-claims';
import { internalError, internalJson } from '../../lib/do';
import { nowIso, randomToken, sha256Hex } from '../../lib/ids';
import { recordAudit } from './audit-ledger';
import {
  sanitizeLabel,
  type AccountStore,
  type IdentityRow,
} from './types';

/**
 * AccountDO OIDC client registration & lifecycle management.
 */

export { SUPPORTED_OIDC_SCOPES };
const MAX_CLIENTS = 50;
const MAX_REDIRECT_URIS = 10;

export interface OAuthClientRow {
  client_id: string;
  name: string;
  client_secret_hash: string | null;
  redirect_uris_json: string;
  allowed_scopes_json: string;
  identity_id: string | null;
  federated_claims_json?: string | null;
  created_at: string;
  updated_at: string;
}

function validateRedirectUri(raw: unknown): string | null {
  if (typeof raw !== 'string') return null;
  if (/[\u0000-\u001f\u007f]/.test(raw)) return null;
  const trimmed = raw.trim();
  if (!trimmed || trimmed.length > 1024 || /[\u0000-\u001f\u007f\s]/.test(trimmed)) return null;
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return null;
  }
  if (parsed.hash || parsed.username || parsed.password) return null;
  if (parsed.protocol !== 'https:' && !(parsed.protocol === 'http:' && isLocalhost(parsed.hostname))) {
    return null;
  }
  return trimmed;
}

function normalizeScopes(raw: unknown): string[] {
  const list = Array.isArray(raw)
    ? raw.filter((v): v is string => typeof v === 'string')
    : typeof raw === 'string'
      ? raw.trim().split(/\s+/).filter(Boolean)
      : [...DEFAULT_OIDC_SCOPES];
  const valid = new Set<string>(['openid']);
  for (const item of list) {
    if ((SUPPORTED_OIDC_SCOPES as readonly string[]).includes(item)) valid.add(item);
  }
  return [...valid];
}

function toClientDto(row: OAuthClientRow): OidcClientDTO {
  const federatedClaims = parseStoredFederatedClaims(row.federated_claims_json);
  return {
    clientId: row.client_id,
    name: row.name,
    confidential: row.client_secret_hash !== null,
    redirectUris: JSON.parse(row.redirect_uris_json) as string[],
    allowedScopes: JSON.parse(row.allowed_scopes_json) as string[],
    identityId: row.identity_id,
    ...(federatedClaims ? { federatedClaims } : {}),
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

export function listOidcClients(store: AccountStore): OidcClientDTO[] {
  const rows = store.db.all<OAuthClientRow>(
    'SELECT * FROM oauth_clients ORDER BY created_at DESC',
  );
  return rows.map(toClientDto);
}

export async function createOidcClient(
  store: AccountStore,
  body: {
    name?: string;
    redirectUris?: string[];
    confidential?: boolean;
    allowedScopes?: string[];
    identityId?: string | null;
    federatedClaims?: OidcFederatedClaimsDTO | null;
    ip?: string | null;
  },
): Promise<Response> {
  const existingCount =
    store.db.one<{ count: number }>('SELECT COUNT(*) AS count FROM oauth_clients')?.count ?? 0;
  if (existingCount >= MAX_CLIENTS) {
    return internalError(409, 'limit_reached', `Maximum of ${MAX_CLIENTS} OIDC clients reached`);
  }

  const name = sanitizeLabel(body.name);
  if (!name) return internalError(400, 'invalid_name', 'Client name is required');

  const rawUris = Array.isArray(body.redirectUris) ? body.redirectUris : [];
  const uniqueUris: string[] = [];
  for (const entry of rawUris) {
    const valid = validateRedirectUri(entry);
    if (!valid) {
      return internalError(
        400,
        'invalid_redirect_uri',
        'Each redirect URI must use HTTPS (or http://localhost / 127.0.0.1) with no fragment or credentials',
      );
    }
    if (!uniqueUris.includes(valid)) uniqueUris.push(valid);
  }
  if (uniqueUris.length === 0 || uniqueUris.length > MAX_REDIRECT_URIS) {
    return internalError(
      400,
      'invalid_redirect_uri',
      `Provide between 1 and ${MAX_REDIRECT_URIS} redirect URIs`,
    );
  }

  let identityId: string | null = null;
  if (typeof body.identityId === 'string' && body.identityId.trim()) {
    const identity = store.db.one<IdentityRow>(
      'SELECT * FROM identities WHERE id = ?',
      body.identityId.trim(),
    );
    if (!identity || identity.status !== 'active') {
      return internalError(400, 'invalid_identity', 'Default alias must be an active identity');
    }
    identityId = identity.id;
  }

  const allowedScopes = normalizeScopes(body.allowedScopes);
  const claimsCheck = validateClientFederatedClaims(body.federatedClaims, allowedScopes);
  if (!claimsCheck.ok) {
    return internalError(400, claimsCheck.code, claimsCheck.message);
  }
  const federatedClaims = claimsCheck.claims;
  const federatedClaimsJson = federatedClaims ? JSON.stringify(federatedClaims) : null;

  const confidential = body.confidential === true;
  const clientId = `clv_${randomToken(18)}`;
  const clientSecret = confidential ? `clvs_${randomToken(32)}` : null;
  const clientSecretHash = clientSecret ? await sha256Hex(clientSecret) : null;
  const now = nowIso();

  store.db.exec(
    `INSERT INTO oauth_clients (
      client_id, name, client_secret_hash, redirect_uris_json,
      allowed_scopes_json, identity_id, federated_claims_json, created_at, updated_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    clientId,
    name,
    clientSecretHash,
    JSON.stringify(uniqueUris),
    JSON.stringify(allowedScopes),
    identityId,
    federatedClaimsJson,
    now,
    now,
  );
  await recordAudit(
    store,
    'oidc.client_created',
    'owner',
    { clientId, name, confidential, redirectUriCount: uniqueUris.length },
    body.ip ?? null,
  );

  const created: OidcClientCreatedDTO = {
    clientId,
    name,
    confidential,
    redirectUris: uniqueUris,
    allowedScopes,
    identityId,
    ...(federatedClaims ? { federatedClaims } : {}),
    createdAt: now,
    updatedAt: now,
    clientSecret,
  };
  return internalJson(created, 201);
}

export async function deleteOidcClient(
  store: AccountStore,
  clientId: string,
  ip: string | null,
): Promise<Response> {
  const existing = store.storage.transactionSync(() => {
    const row = store.db.one<OAuthClientRow>(
      'SELECT * FROM oauth_clients WHERE client_id = ?',
      clientId,
    );
    if (!row) return null;
    store.db.exec('DELETE FROM oauth_codes WHERE client_id = ?', clientId);
    store.db.exec('DELETE FROM oauth_access_tokens WHERE client_id = ?', clientId);
    store.db.exec('DELETE FROM oauth_clients WHERE client_id = ?', clientId);
    return row;
  });
  if (!existing) return internalError(404, 'not_found', 'OIDC client not found');
  await recordAudit(store, 'oidc.client_deleted', 'owner', { clientId, name: existing.name }, ip);
  return internalJson({ ok: true });
}
