import { bytesToBase64Url, timingSafeEqualAsync, utf8 } from '@clavis/shared';
import { internalError, internalJson } from '../../lib/do';
import { futureIso, nowIso, randomToken, sha256Hex } from '../../lib/ids';
import type { OidcFederatedClaimsDTO } from '@clavis/shared';
import {
  applyFederatedClaimsToPayload,
  parseStoredFederatedClaims,
  projectFederatedClaims,
} from './oidc-claims';
import type { OAuthClientRow } from './oidc-clients';
import { ensureOidcSigningKey, getOidcJwks, signEs256Jwt } from './oidc-keys';
import { recordAudit } from './audit-ledger';
import {
  type AccountStore,
  type AuthorizeValidationResult,
  type IdentityRow,
  type OwnerRow,
} from './types';

export { getOidcJwks };
export type { AuthorizeValidationResult };

const AUTH_CODE_TTL_SECONDS = 60;
const ACCESS_TOKEN_TTL_SECONDS = 3600;
const ID_TOKEN_TTL_SECONDS = 3600;

interface OAuthCodeRow {
  code_hash: string;
  client_id: string;
  redirect_uri: string;
  scope: string;
  nonce: string | null;
  code_challenge: string;
  code_challenge_method: string;
  sub: string;
  email: string;
  auth_time: number;
  federated_claims_json?: string | null;
  expires_at: string;
  used_at: string | null;
  created_at: string;
}

interface OAuthAccessTokenRow {
  token_hash: string;
  client_id: string;
  scope: string;
  sub: string;
  email: string;
  federated_claims_json?: string | null;
  expires_at: string;
  created_at: string;
}

export interface AuthorizeParamsInput {
  clientId?: string | null;
  redirectUri?: string | null;
  responseType?: string | null;
  scope?: string | null;
  state?: string | null;
  nonce?: string | null;
  codeChallenge?: string | null;
  codeChallengeMethod?: string | null;
}

function validateAuthorizeCore(
  store: AccountStore,
  input: AuthorizeParamsInput,
): AuthorizeValidationResult {
  const clientId = typeof input.clientId === 'string' ? input.clientId.trim() : '';
  const redirectUri = typeof input.redirectUri === 'string' ? input.redirectUri.trim() : '';
  const state = typeof input.state === 'string' && input.state.length <= 512 ? input.state : null;
  const nonce = typeof input.nonce === 'string' && input.nonce.length <= 512 ? input.nonce : null;

  if (!clientId) {
    return { ok: false, error: 'invalid_request', errorDescription: 'client_id is required', canRedirect: false };
  }
  const client = store.db.one<OAuthClientRow>(
    'SELECT * FROM oauth_clients WHERE client_id = ?',
    clientId,
  );
  if (!client) {
    return { ok: false, error: 'unauthorized_client', errorDescription: 'Unknown client_id', canRedirect: false };
  }

  const allowedUris = JSON.parse(client.redirect_uris_json) as string[];
  if (!redirectUri || !allowedUris.includes(redirectUri)) {
    return {
      ok: false,
      error: 'invalid_request',
      errorDescription: 'redirect_uri does not match any registered redirect URI for this client',
      canRedirect: false,
    };
  }
  if (input.responseType !== 'code') {
    return {
      ok: false,
      error: 'unsupported_response_type',
      errorDescription: 'Only response_type=code is supported',
      canRedirect: true,
      redirectUri,
      state,
    };
  }

  const rawScopes = (typeof input.scope === 'string' ? input.scope : '').trim().split(/\s+/).filter(Boolean);
  const allowedScopes = new Set(JSON.parse(client.allowed_scopes_json) as string[]);
  if (rawScopes.length === 0 || !rawScopes.includes('openid')) {
    return {
      ok: false,
      error: 'invalid_scope',
      errorDescription: 'scope must include openid',
      canRedirect: true,
      redirectUri,
      state,
    };
  }
  const dedupedScopes: string[] = [];
  for (const s of rawScopes) {
    if (!allowedScopes.has(s)) {
      return {
        ok: false,
        error: 'invalid_scope',
        errorDescription: `Unsupported or disallowed scope: ${s}`,
        canRedirect: true,
        redirectUri,
        state,
      };
    }
    if (!dedupedScopes.includes(s)) dedupedScopes.push(s);
  }

  const codeChallenge = typeof input.codeChallenge === 'string' ? input.codeChallenge.trim() : '';
  if (input.codeChallengeMethod !== 'S256' || !/^[A-Za-z0-9_-]{43,128}$/.test(codeChallenge)) {
    return {
      ok: false,
      error: 'invalid_request',
      errorDescription: 'PKCE S256 code_challenge is required',
      canRedirect: true,
      redirectUri,
      state,
    };
  }

  const owner = store.db.one<OwnerRow>('SELECT * FROM owner LIMIT 1');
  if (!owner) {
    return {
      ok: false,
      error: 'temporarily_unavailable',
      errorDescription: 'Clavis owner account is not initialized yet',
      canRedirect: false,
    };
  }

  const identities = store.db
    .all<IdentityRow>("SELECT * FROM identities WHERE status = 'active' ORDER BY updated_at DESC LIMIT 200")
    .map((row) => ({
      id: row.id,
      label: row.label,
      site: row.site,
      alias: row.alias,
      status: row.status,
    }));

  const clientFederatedClaims = parseStoredFederatedClaims(client.federated_claims_json);
  const projected = projectFederatedClaims(dedupedScopes, clientFederatedClaims);
  const projectedClaims = projected.ok ? projected.claims : null;

  return {
    ok: true,
    redirectUri,
    state,
    context: {
      client: {
        clientId: client.client_id,
        name: client.name,
        confidential: client.client_secret_hash !== null,
        defaultIdentityId: client.identity_id,
      },
      redirectUri,
      redirectHost: new URL(redirectUri).host,
      scopes: dedupedScopes,
      ...(projectedClaims ? { federatedClaims: projectedClaims } : {}),
      state,
      nonce,
      codeChallenge,
      codeChallengeMethod: 'S256',
      ownerEmail: owner.email,
      identities,
    },
  };
}

export function validateOidcAuthorize(store: AccountStore, body: AuthorizeParamsInput): Response {
  return internalJson(validateAuthorizeCore(store, body));
}

export async function approveOidcAuthorize(
  store: AccountStore,
  body: AuthorizeParamsInput & { identityId?: string | null; federatedClaims?: OidcFederatedClaimsDTO | null; ip?: string | null },
): Promise<Response> {
  const checked = validateAuthorizeCore(store, body);
  if (!checked.ok || !checked.context) {
    return internalError(400, checked.error ?? 'invalid_request', checked.errorDescription ?? 'Invalid OIDC request');
  }

  const owner = store.db.one<OwnerRow>('SELECT * FROM owner LIMIT 1');
  if (!owner) return internalError(409, 'not_initialized', 'Owner account is not initialized');

  let sub = `owner:${owner.id}`;
  let email = owner.email;
  let chosenIdentityId: string | null = null;
  if (typeof body.identityId === 'string' && body.identityId.trim()) {
    const identity = store.db.one<IdentityRow>(
      'SELECT * FROM identities WHERE id = ?',
      body.identityId.trim(),
    );
    if (!identity || identity.status !== 'active') {
      return internalError(400, 'invalid_identity', 'Selected alias is not active');
    }
    sub = `alias:${identity.id}`;
    email = identity.alias;
    chosenIdentityId = identity.id;
  }

  const clientRow = store.db.one<OAuthClientRow>(
    'SELECT * FROM oauth_clients WHERE client_id = ?',
    checked.context.client.clientId,
  );
  const clientClaims = parseStoredFederatedClaims(clientRow?.federated_claims_json);
  const projection = projectFederatedClaims(
    checked.context.scopes,
    clientClaims,
    body.federatedClaims,
  );
  if (!projection.ok) {
    return internalError(400, projection.code, projection.message);
  }
  const federatedClaimsJson = projection.claims ? JSON.stringify(projection.claims) : null;

  const now = nowIso();
  store.db.exec('DELETE FROM oauth_codes WHERE expires_at < ?', now);

  const code = randomToken(32);
  const codeHash = await sha256Hex(code);
  const authTime = Math.floor(Date.now() / 1000);
  store.db.exec(
    `INSERT INTO oauth_codes (
      code_hash, client_id, redirect_uri, scope, nonce,
      code_challenge, code_challenge_method, sub, email,
      auth_time, federated_claims_json, expires_at, used_at, created_at
    ) VALUES (?, ?, ?, ?, ?, ?, 'S256', ?, ?, ?, ?, ?, NULL, ?)`,
    codeHash,
    checked.context.client.clientId,
    checked.context.redirectUri,
    checked.context.scopes.join(' '),
    checked.context.nonce,
    checked.context.codeChallenge,
    sub,
    email,
    authTime,
    federatedClaimsJson,
    futureIso(AUTH_CODE_TTL_SECONDS),
    now,
  );

  await recordAudit(
    store,
    'oidc.authorized',
    'owner',
    {
      clientId: checked.context.client.clientId,
      clientName: checked.context.client.name,
      scopes: checked.context.scopes,
      identityId: chosenIdentityId,
    },
    body.ip ?? null,
  );

  return internalJson({ code, redirectUri: checked.context.redirectUri, state: checked.context.state });
}

export async function redeemOidcToken(
  store: AccountStore,
  body: {
    grantType?: string;
    code?: string;
    redirectUri?: string;
    clientId?: string;
    clientSecret?: string | null;
    codeVerifier?: string;
    issuer?: string;
    ip?: string | null;
  },
): Promise<Response> {
  if (body.grantType !== 'authorization_code') {
    return internalError(400, 'unsupported_grant_type', 'Only grant_type=authorization_code is supported');
  }
  const clientId = typeof body.clientId === 'string' ? body.clientId.trim() : '';
  const code = typeof body.code === 'string' ? body.code.trim() : '';
  const redirectUri = typeof body.redirectUri === 'string' ? body.redirectUri.trim() : '';
  const codeVerifier = typeof body.codeVerifier === 'string' ? body.codeVerifier.trim() : '';
  const issuer = typeof body.issuer === 'string' ? body.issuer.trim() : '';

  if (!clientId || !code || !redirectUri || !codeVerifier || !issuer) {
    return internalError(400, 'invalid_request', 'client_id, code, redirect_uri, and code_verifier are required');
  }
  if (!/^[A-Za-z0-9._~-]{43,128}$/.test(codeVerifier)) {
    return internalError(400, 'invalid_grant', 'Invalid PKCE code_verifier format');
  }

  const client = store.db.one<OAuthClientRow>('SELECT * FROM oauth_clients WHERE client_id = ?', clientId);
  if (!client) return internalError(401, 'invalid_client', 'Client authentication failed');
  if (client.client_secret_hash !== null) {
    const provided = typeof body.clientSecret === 'string' ? body.clientSecret : '';
    const providedHash = provided ? await sha256Hex(provided) : '';
    const secretMatches = await timingSafeEqualAsync(providedHash, client.client_secret_hash);
    if (!providedHash || !secretMatches) {
      return internalError(401, 'invalid_client', 'Client authentication failed');
    }
  }

  const codeHash = await sha256Hex(code);
  const digest = await crypto.subtle.digest('SHA-256', utf8(codeVerifier));
  const computedChallenge = bytesToBase64Url(new Uint8Array(digest));
  const candidateRow = store.db.one<Pick<OAuthCodeRow, 'code_challenge'>>(
    'SELECT code_challenge FROM oauth_codes WHERE code_hash = ?',
    codeHash,
  );
  const expectedChallenge = candidateRow?.code_challenge ?? null;
  const pkceMatches = expectedChallenge
    ? await timingSafeEqualAsync(computedChallenge, expectedChallenge)
    : false;
  const now = nowIso();
  const nowMs = Date.now();

  type RedeemAttempt =
    | { ok: true; row: OAuthCodeRow }
    | { ok: false; status: number; code: string; message: string };

  const attempt: RedeemAttempt = store.storage.transactionSync(() => {
    const freshRow = store.db.one<OAuthCodeRow>('SELECT * FROM oauth_codes WHERE code_hash = ?', codeHash);
    if (!freshRow) {
      return { ok: false, status: 400, code: 'invalid_grant', message: 'Authorization code is invalid or expired' };
    }
    if (freshRow.used_at !== null) {
      store.db.exec('DELETE FROM oauth_access_tokens WHERE client_id = ? AND sub = ?', freshRow.client_id, freshRow.sub);
      return { ok: false, status: 400, code: 'invalid_grant', message: 'Authorization code has already been redeemed' };
    }
    if (nowMs > Date.parse(freshRow.expires_at)) {
      store.db.exec('DELETE FROM oauth_codes WHERE code_hash = ?', codeHash);
      return { ok: false, status: 400, code: 'invalid_grant', message: 'Authorization code has expired' };
    }
    if (freshRow.client_id !== client.client_id || freshRow.redirect_uri !== redirectUri) {
      return { ok: false, status: 400, code: 'invalid_grant', message: 'Authorization code binding mismatch' };
    }
    if (!pkceMatches || freshRow.code_challenge !== expectedChallenge) {
      return { ok: false, status: 400, code: 'invalid_grant', message: 'PKCE code_verifier mismatch' };
    }
    const updated = store.db.all<{ code_hash: string }>(
      'UPDATE oauth_codes SET used_at = ? WHERE code_hash = ? AND used_at IS NULL RETURNING code_hash',
      now,
      codeHash,
    );
    if (updated.length !== 1) {
      store.db.exec('DELETE FROM oauth_access_tokens WHERE client_id = ? AND sub = ?', freshRow.client_id, freshRow.sub);
      return { ok: false, status: 400, code: 'invalid_grant', message: 'Authorization code has already been redeemed' };
    }
    return { ok: true, row: freshRow };
  });

  if (!attempt.ok) {
    return internalError(attempt.status, attempt.code, attempt.message);
  }
  const row = attempt.row;

  const scopes = row.scope.split(/\s+/).filter(Boolean);
  const nowSec = Math.floor(Date.now() / 1000);
  const claims: Record<string, unknown> = {
    iss: issuer,
    sub: row.sub,
    aud: client.client_id,
    iat: nowSec,
    exp: nowSec + ID_TOKEN_TTL_SECONDS,
    auth_time: row.auth_time,
  };
  if (row.nonce) claims.nonce = row.nonce;
  if (scopes.includes('email')) {
    claims.email = row.email;
    claims.email_verified = true;
  }
  if (scopes.includes('profile')) {
    claims.preferred_username = row.email.split('@')[0] ?? row.email;
  }
  const projectedClaims = parseStoredFederatedClaims(row.federated_claims_json);
  applyFederatedClaimsToPayload(claims, scopes, projectedClaims);

  const signingKey = await ensureOidcSigningKey(store);
  const idToken = await signEs256Jwt(signingKey, claims);

  store.db.exec('DELETE FROM oauth_access_tokens WHERE expires_at < ?', now);
  const accessToken = `clvat_${randomToken(32)}`;
  store.db.exec(
    `INSERT INTO oauth_access_tokens (
      token_hash, client_id, scope, sub, email, federated_claims_json, expires_at, created_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
    await sha256Hex(accessToken),
    client.client_id,
    row.scope,
    row.sub,
    row.email,
    row.federated_claims_json ?? null,
    futureIso(ACCESS_TOKEN_TTL_SECONDS),
    now,
  );

  await recordAudit(store, 'oidc.token_issued', `oidc:${client.client_id}`, { clientId: client.client_id, scope: row.scope }, body.ip ?? null);

  return internalJson({
    access_token: accessToken,
    token_type: 'Bearer',
    expires_in: ACCESS_TOKEN_TTL_SECONDS,
    id_token: idToken,
    scope: row.scope,
  });
}

export async function resolveOidcUserInfo(
  store: AccountStore,
  body: { accessToken?: string },
): Promise<Response> {
  const token = typeof body.accessToken === 'string' ? body.accessToken.trim() : '';
  if (!token) return internalError(401, 'invalid_token', 'Bearer access token is required');
  const row = store.db.one<OAuthAccessTokenRow>(
    'SELECT * FROM oauth_access_tokens WHERE token_hash = ?',
    await sha256Hex(token),
  );
  if (!row || Date.now() > Date.parse(row.expires_at)) {
    return internalError(401, 'invalid_token', 'Access token is invalid or expired');
  }
  const scopes = row.scope.split(/\s+/).filter(Boolean);
  const claims: Record<string, unknown> = { sub: row.sub };
  if (scopes.includes('email')) {
    claims.email = row.email;
    claims.email_verified = true;
  }
  if (scopes.includes('profile')) {
    claims.preferred_username = row.email.split('@')[0] ?? row.email;
  }
  applyFederatedClaimsToPayload(
    claims,
    scopes,
    parseStoredFederatedClaims(row.federated_claims_json),
  );
  return internalJson(claims);
}
