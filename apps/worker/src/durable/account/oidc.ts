import {
  bytesToBase64Url,
  timingSafeEqual,
  utf8,
  type OidcAuthorizeContextDTO,
  type OidcClientCreatedDTO,
  type OidcClientDTO,
} from '@clavis/shared';
import { internalError, internalJson } from '../../lib/do';
import { futureIso, nowIso, randomToken, sha256Hex } from '../../lib/ids';
import { ensureOidcSigningKey, getOidcJwks, signEs256Jwt } from './oidc-keys';
import {
  recordAudit,
  sanitizeLabel,
  type AccountStore,
  type IdentityRow,
  type OwnerRow,
} from './types';

export { getOidcJwks };

const SUPPORTED_SCOPES = ['openid', 'email', 'profile'] as const;
const AUTH_CODE_TTL_SECONDS = 60;
const ACCESS_TOKEN_TTL_SECONDS = 3600;
const ID_TOKEN_TTL_SECONDS = 3600;
const MAX_CLIENTS = 50;
const MAX_REDIRECT_URIS = 10;

interface OAuthClientRow {
  client_id: string;
  name: string;
  client_secret_hash: string | null;
  redirect_uris_json: string;
  allowed_scopes_json: string;
  identity_id: string | null;
  created_at: string;
  updated_at: string;
}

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

export interface AuthorizeValidationResult {
  ok: boolean;
  error?: string;
  errorDescription?: string;
  canRedirect?: boolean;
  redirectUri?: string;
  state?: string | null;
  context?: OidcAuthorizeContextDTO;
}

function validateRedirectUri(raw: unknown): string | null {
  if (typeof raw !== 'string') return null;
  const trimmed = raw.trim();
  if (!trimmed || trimmed.length > 1024) return null;
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return null;
  }
  if (parsed.hash || parsed.username || parsed.password) return null;
  const host = parsed.hostname.toLowerCase();
  const isLoopback = host === 'localhost' || host === '127.0.0.1' || host === '[::1]';
  if (parsed.protocol !== 'https:' && !(parsed.protocol === 'http:' && isLoopback)) {
    return null;
  }
  return trimmed;
}

function normalizeScopes(raw: unknown): string[] {
  const list = Array.isArray(raw)
    ? raw.filter((v): v is string => typeof v === 'string')
    : typeof raw === 'string'
      ? raw.trim().split(/\s+/).filter(Boolean)
      : [...SUPPORTED_SCOPES];
  const valid = new Set<string>(['openid']);
  for (const item of list) {
    if ((SUPPORTED_SCOPES as readonly string[]).includes(item)) valid.add(item);
  }
  return [...valid];
}

function toClientDto(row: OAuthClientRow): OidcClientDTO {
  return {
    clientId: row.client_id,
    name: row.name,
    confidential: row.client_secret_hash !== null,
    redirectUris: JSON.parse(row.redirect_uris_json) as string[],
    allowedScopes: JSON.parse(row.allowed_scopes_json) as string[],
    identityId: row.identity_id,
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
  const confidential = body.confidential === true;
  const clientId = `clv_${randomToken(18)}`;
  const clientSecret = confidential ? `clvs_${randomToken(32)}` : null;
  const clientSecretHash = clientSecret ? await sha256Hex(clientSecret) : null;
  const now = nowIso();

  store.db.exec(
    `INSERT INTO oauth_clients (
      client_id, name, client_secret_hash, redirect_uris_json,
      allowed_scopes_json, identity_id, created_at, updated_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
    clientId,
    name,
    clientSecretHash,
    JSON.stringify(uniqueUris),
    JSON.stringify(allowedScopes),
    identityId,
    now,
    now,
  );
  recordAudit(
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
    createdAt: now,
    updatedAt: now,
    clientSecret,
  };
  return internalJson(created, 201);
}

export function deleteOidcClient(
  store: AccountStore,
  clientId: string,
  ip: string | null,
): Response {
  const existing = store.db.one<OAuthClientRow>(
    'SELECT * FROM oauth_clients WHERE client_id = ?',
    clientId,
  );
  if (!existing) return internalError(404, 'not_found', 'OIDC client not found');
  store.db.exec('DELETE FROM oauth_codes WHERE client_id = ?', clientId);
  store.db.exec('DELETE FROM oauth_access_tokens WHERE client_id = ?', clientId);
  store.db.exec('DELETE FROM oauth_clients WHERE client_id = ?', clientId);
  recordAudit(store, 'oidc.client_deleted', 'owner', { clientId, name: existing.name }, ip);
  return internalJson({ ok: true });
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
  body: AuthorizeParamsInput & { identityId?: string | null; ip?: string | null },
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

  const now = nowIso();
  store.db.exec('DELETE FROM oauth_codes WHERE expires_at < ?', now);

  const code = randomToken(32);
  const codeHash = await sha256Hex(code);
  const authTime = Math.floor(Date.now() / 1000);
  store.db.exec(
    `INSERT INTO oauth_codes (
      code_hash, client_id, redirect_uri, scope, nonce,
      code_challenge, code_challenge_method, sub, email,
      auth_time, expires_at, used_at, created_at
    ) VALUES (?, ?, ?, ?, ?, ?, 'S256', ?, ?, ?, ?, NULL, ?)`,
    codeHash,
    checked.context.client.clientId,
    checked.context.redirectUri,
    checked.context.scopes.join(' '),
    checked.context.nonce,
    checked.context.codeChallenge,
    sub,
    email,
    authTime,
    futureIso(AUTH_CODE_TTL_SECONDS),
    now,
  );

  recordAudit(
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
    if (!providedHash || !timingSafeEqual(providedHash, client.client_secret_hash)) {
      return internalError(401, 'invalid_client', 'Client authentication failed');
    }
  }

  const codeHash = await sha256Hex(code);
  const digest = await crypto.subtle.digest('SHA-256', utf8(codeVerifier));
  const computedChallenge = bytesToBase64Url(new Uint8Array(digest));
  const now = nowIso();
  const nowMs = Date.now();

  type RedeemAttempt =
    | { ok: true; row: OAuthCodeRow }
    | { ok: false; status: number; code: string; message: string };

  const attempt: RedeemAttempt = store.storage.transactionSync(() => {
    const row = store.db.one<OAuthCodeRow>('SELECT * FROM oauth_codes WHERE code_hash = ?', codeHash);
    if (!row) {
      return { ok: false, status: 400, code: 'invalid_grant', message: 'Authorization code is invalid or expired' };
    }
    if (row.used_at !== null) {
      store.db.exec('DELETE FROM oauth_access_tokens WHERE client_id = ? AND sub = ?', row.client_id, row.sub);
      return { ok: false, status: 400, code: 'invalid_grant', message: 'Authorization code has already been redeemed' };
    }
    if (nowMs > Date.parse(row.expires_at)) {
      store.db.exec('DELETE FROM oauth_codes WHERE code_hash = ?', codeHash);
      return { ok: false, status: 400, code: 'invalid_grant', message: 'Authorization code has expired' };
    }
    if (row.client_id !== client.client_id || row.redirect_uri !== redirectUri) {
      return { ok: false, status: 400, code: 'invalid_grant', message: 'Authorization code binding mismatch' };
    }
    if (!timingSafeEqual(computedChallenge, row.code_challenge)) {
      return { ok: false, status: 400, code: 'invalid_grant', message: 'PKCE code_verifier mismatch' };
    }
    const updated = store.db.all<{ code_hash: string }>(
      'UPDATE oauth_codes SET used_at = ? WHERE code_hash = ? AND used_at IS NULL RETURNING code_hash',
      now,
      codeHash,
    );
    if (updated.length !== 1) {
      store.db.exec('DELETE FROM oauth_access_tokens WHERE client_id = ? AND sub = ?', row.client_id, row.sub);
      return { ok: false, status: 400, code: 'invalid_grant', message: 'Authorization code has already been redeemed' };
    }
    return { ok: true, row };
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

  const signingKey = await ensureOidcSigningKey(store);
  const idToken = await signEs256Jwt(signingKey, claims);

  store.db.exec('DELETE FROM oauth_access_tokens WHERE expires_at < ?', now);
  const accessToken = `clvat_${randomToken(32)}`;
  store.db.exec(
    `INSERT INTO oauth_access_tokens (
      token_hash, client_id, scope, sub, email, expires_at, created_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?)`,
    await sha256Hex(accessToken),
    client.client_id,
    row.scope,
    row.sub,
    row.email,
    futureIso(ACCESS_TOKEN_TTL_SECONDS),
    now,
  );

  recordAudit(store, 'oidc.token_issued', `oidc:${client.client_id}`, { clientId: client.client_id, scope: row.scope }, body.ip ?? null);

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
  return internalJson(claims);
}
