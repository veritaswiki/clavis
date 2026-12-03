import {
  EXTENSION_TOKEN_TTL_SECONDS,
  PAIRING_TTL_SECONDS,
  REALTIME_TICKET_TTL_SECONDS,
  SESSION_TTL_SECONDS,
  type AuditEntryDTO,
  type PairedDeviceDTO,
  type VaultBlobDTO,
  type VaultKdf,
} from '@clavis/shared';
import { internalError, internalJson } from '../../lib/do';
import { safeJsonParse } from '../../lib/http';
import {
  futureIso,
  generatePairingCode,
  normalizePairingCode,
  nowIso,
  randomToken,
  sha256Hex,
} from '../../lib/ids';
import { burnPasswordCheck, hashPassword, verifyPassword } from '../../lib/owner-auth';
import {
  getMeta,
  normalizeEmail,
  recordAudit,
  sanitizeLabel,
  SESSION_LIMIT,
  setMeta,
  type AccountState,
  type AccountStore,
  type AuditRow,
  type ExtensionTokenRow,
  type OwnerRow,
  type PairingRow,
  type SessionRow,
  type SessionValidation,
  type VaultKeyRow,
} from './types';

function getOwner(store: AccountStore): OwnerRow | null {
  return store.db.all<OwnerRow>('SELECT * FROM owner LIMIT 1')[0] ?? null;
}

export function getAccountStateSnapshot(store: AccountStore): AccountState {
  const owner = getOwner(store);
  const vault = store.db.all<{ count: number }>('SELECT COUNT(*) AS count FROM vault_key')[0];
  return {
    ownerCreated: owner !== null,
    ownerId: owner?.id ?? null,
    email: owner?.email ?? null,
    domain: getMeta(store, 'domain'),
    domainMxOk: getMeta(store, 'domain_mx_ok') === '1',
    customDomain: getMeta(store, 'custom_domain'),
    customDomainClearedEnv: getMeta(store, 'custom_domain_cleared_env'),
    vaultConfigured: (vault?.count ?? 0) > 0,
    completed: getMeta(store, 'completed_at') !== null,
  };
}

export async function setupOwner(
  store: AccountStore,
  body: { email?: string; secret?: string },
): Promise<Response> {
  if (getOwner(store)) return internalError(409, 'already_setup', 'Owner account already exists');
  const email = normalizeEmail(body.email);
  const secret = typeof body.secret === 'string' ? body.secret : '';
  if (!email) return internalError(400, 'invalid_email', 'Enter a valid email address');
  if (secret.length < 12 || secret.length > 200) {
    return internalError(400, 'weak_secret', 'Use a passphrase between 12 and 200 characters');
  }
  const ownerId = crypto.randomUUID();
  const passwordHash = await hashPassword(secret);
  const token = randomToken();
  const tokenHash = await sha256Hex(token);
  const webauthnUserId = randomToken(24);
  const now = nowIso();
  const expiresAt = futureIso(SESSION_TTL_SECONDS);
  let alreadySetup = false;
  try {
    store.storage.transactionSync(() => {
      if (getOwner(store)) {
        alreadySetup = true;
        return;
      }
      store.db.exec(
        `INSERT INTO owner (id, email, password_hash, created_at, webauthn_user_id) VALUES (?, ?, ?, ?, ?)`,
        ownerId,
        email,
        passwordHash,
        now,
        webauthnUserId,
      );
      store.db.exec(
        `INSERT INTO sessions (token_hash, scope, created_at, expires_at) VALUES (?, 'web', ?, ?)`,
        tokenHash,
        now,
        expiresAt,
      );
      setMeta(store, 'owner_created_at', now);
      recordAudit(store, 'setup.owner_created', 'owner', { email }, null);
    });
  } catch (error) {
    if (getOwner(store)) return internalError(409, 'already_setup', 'Owner account already exists');
    throw error;
  }
  if (alreadySetup) {
    return internalError(409, 'already_setup', 'Owner account already exists');
  }
  return internalJson({ token, expiresAt, email, ownerId });
}

export function setDomain(
  store: AccountStore,
  body: { domain?: string; mxOk?: boolean },
): Response {
  const domain = typeof body.domain === 'string' ? body.domain.trim().toLowerCase() : '';
  if (!domain || domain.length > 253) {
    return internalError(400, 'invalid_domain', 'Enter a valid email domain');
  }
  setMeta(store, 'domain', domain);
  setMeta(store, 'domain_mx_ok', body.mxOk === true ? '1' : '0');
  recordAudit(store, 'setup.domain_configured', 'owner', { domain, mxOk: body.mxOk === true }, null);
  return internalJson(getAccountStateSnapshot(store));
}

export function setVaultKey(
  store: AccountStore,
  body: { kdf?: VaultKdf; check?: VaultBlobDTO },
): Response {
  if (store.db.all<{ count: number }>('SELECT COUNT(*) AS count FROM vault_key')[0]?.count) {
    return internalError(409, 'vault_key_exists', 'The vault key is already configured');
  }
  if (!body.kdf || !body.check) {
    return internalError(400, 'invalid_vault_key', 'Vault key material is incomplete');
  }
  const now = nowIso();
  store.db.exec(
    `INSERT INTO vault_key (id, kdf_json, check_json, created_at) VALUES (1, ?, ?, ?)`,
    JSON.stringify(body.kdf),
    JSON.stringify(body.check),
    now,
  );
  setMeta(store, 'vault_configured_at', now);
  recordAudit(store, 'setup.vault_configured', 'owner', { kdf: body.kdf.name }, null);
  return internalJson(getAccountStateSnapshot(store));
}

export function getVaultKey(store: AccountStore): Response {
  const row = store.db.all<VaultKeyRow>('SELECT * FROM vault_key WHERE id = 1')[0];
  if (!row) return internalError(404, 'vault_key_missing', 'Vault key has not been configured');
  const owner = getOwner(store);
  return internalJson({
    accountId: owner?.id,
    kdf: JSON.parse(row.kdf_json) as VaultKdf,
    check: JSON.parse(row.check_json) as VaultBlobDTO,
    createdAt: row.created_at,
  });
}

export function completeSetup(store: AccountStore): Response {
  const state = getAccountStateSnapshot(store);
  if (!state.ownerCreated || !state.domain || !state.vaultConfigured) {
    return internalError(409, 'setup_incomplete', 'Finish the owner, domain, and vault steps first');
  }
  if (!state.completed) {
    setMeta(store, 'completed_at', nowIso());
    recordAudit(store, 'setup.completed', 'owner', {}, null);
  }
  return internalJson(getAccountStateSnapshot(store));
}

export async function loginOwner(
  store: AccountStore,
  body: { email?: string; secret?: string; ip?: string; userAgent?: string },
): Promise<Response> {
  const ip = body.ip ?? 'unknown';
  const rate = store.rateLimiter.check(`login:${ip}`, SESSION_LIMIT);
  if (!rate.allowed) {
    return internalError(429, 'rate_limited', `Too many attempts. Try again in ${rate.retryAfter} seconds.`);
  }
  const email = normalizeEmail(body.email);
  const secret = typeof body.secret === 'string' ? body.secret : '';
  const owner = getOwner(store);
  let valid = false;
  if (owner && email === owner.email) {
    valid = await verifyPassword(secret, owner.password_hash);
  } else {
    await burnPasswordCheck(secret);
  }
  if (!valid || !owner) {
    store.rateLimiter.recordFailure(`login:${ip}`, SESSION_LIMIT);
    recordAudit(store, 'auth.login_failed', 'anonymous', { email: email ?? 'invalid' }, ip);
    return internalError(401, 'invalid_credentials', 'Invalid email or passphrase');
  }

  store.rateLimiter.clear(`login:${ip}`);
  const token = randomToken();
  const tokenHash = await sha256Hex(token);
  const now = nowIso();
  const expiresAt = futureIso(SESSION_TTL_SECONDS);
  store.db.exec(
    `INSERT INTO sessions (token_hash, scope, created_at, expires_at, user_agent) VALUES (?, 'web', ?, ?, ?)`,
    tokenHash,
    now,
    expiresAt,
    body.userAgent ?? null,
  );
  recordAudit(store, 'auth.login', 'owner', {}, ip);
  return internalJson({ token, expiresAt, email: owner.email, ownerId: owner.id });
}

export async function verifyOwnerPassphrase(
  store: AccountStore,
  body: { secret?: string; ip?: string },
): Promise<Response> {
  const ip = body.ip ?? 'unknown';
  const rateKey = `reauth:${ip}`;
  const rate = store.rateLimiter.check(rateKey, SESSION_LIMIT);
  if (!rate.allowed) {
    return internalError(429, 'rate_limited', `Too many attempts. Try again in ${rate.retryAfter} seconds.`);
  }
  const owner = getOwner(store);
  const secret = typeof body.secret === 'string' ? body.secret : '';
  if (!owner) {
    await burnPasswordCheck(secret);
    return internalError(403, 'reauth_failed', 'Owner account not initialized');
  }
  const valid = await verifyPassword(secret, owner.password_hash);
  if (!valid) {
    store.rateLimiter.recordFailure(rateKey, SESSION_LIMIT);
    recordAudit(store, 'auth.reauth_failed', 'owner', {}, ip);
    return internalError(403, 'invalid_passphrase', 'Owner master passphrase verification failed');
  }
  store.rateLimiter.clear(rateKey);
  return internalJson({ valid: true });
}

export async function changeOwnerPassword(
  store: AccountStore,
  body: {
    currentSecret?: string;
    newSecret?: string;
    ip?: string;
    userAgent?: string | null;
  },
): Promise<Response> {
  const ip = body.ip ?? 'unknown';
  const rateKey = `login:${ip}`;
  const rate = store.rateLimiter.check(rateKey, SESSION_LIMIT);
  if (!rate.allowed) {
    return internalError(
      429,
      'rate_limited',
      `Too many attempts. Try again in ${rate.retryAfter} seconds.`,
    );
  }

  const currentSecret = typeof body.currentSecret === 'string' ? body.currentSecret : '';
  const newSecret = typeof body.newSecret === 'string' ? body.newSecret : '';
  if (newSecret.length < 12 || newSecret.length > 200) {
    return internalError(400, 'weak_secret', 'Use a passphrase between 12 and 200 characters');
  }

  const owner = getOwner(store);
  if (!owner) {
    await burnPasswordCheck(currentSecret);
    return internalError(404, 'owner_not_found', 'Owner account not initialized');
  }

  const valid = await verifyPassword(currentSecret, owner.password_hash);
  if (!valid) {
    store.rateLimiter.recordFailure(rateKey, SESSION_LIMIT);
    recordAudit(store, 'auth.password_change_failed', 'owner', {}, ip);
    return internalError(401, 'invalid_credentials', 'Current passphrase is incorrect');
  }

  if (newSecret === currentSecret) {
    return internalError(
      400,
      'same_password',
      'New passphrase must be different from your current passphrase',
    );
  }

  const nextHash = await hashPassword(newSecret);
  const token = randomToken();
  const tokenHash = await sha256Hex(token);
  const now = nowIso();
  const expiresAt = futureIso(SESSION_TTL_SECONDS);

  store.storage.transactionSync(() => {
    store.db.exec('UPDATE owner SET password_hash = ? WHERE id = ?', nextHash, owner.id);
    store.db.exec('DELETE FROM sessions');
    store.db.exec(
      `INSERT INTO sessions (token_hash, scope, created_at, expires_at, user_agent) VALUES (?, 'web', ?, ?, ?)`,
      tokenHash,
      now,
      expiresAt,
      body.userAgent ?? null,
    );
    recordAudit(store, 'auth.password_changed', 'owner', { sessionsRotated: true }, ip);
  });

  store.rateLimiter.clear(rateKey);
  return internalJson({ token, expiresAt, email: owner.email, ownerId: owner.id });
}

export function ensureOwnerWebAuthnUserId(store: AccountStore): Response {
  const owner = getOwner(store);
  if (!owner) return internalError(404, 'owner_not_found', 'Owner account not initialized');
  let webauthnUserId = owner.webauthn_user_id;
  if (!webauthnUserId) {
    webauthnUserId = randomToken(24);
    store.db.exec('UPDATE owner SET webauthn_user_id = ? WHERE id = ?', webauthnUserId, owner.id);
  }
  return internalJson({ webauthnUserId, email: owner.email });
}

const PASSKEY_OPTIONS_LIMIT = 20;

export function checkPasskeyOptionsRateLimit(
  store: AccountStore,
  body: { ip?: string },
): Response {
  const ip = body.ip ?? 'unknown';
  const rate = store.rateLimiter.consume(`passkey_opts:${ip}`, PASSKEY_OPTIONS_LIMIT);
  if (!rate.allowed) {
    return internalError(
      429,
      'rate_limited',
      `Too many requests. Try again in ${rate.retryAfter} seconds.`,
    );
  }
  return internalJson({ allowed: true });
}

export function checkLoginRateLimit(
  store: AccountStore,
  body: { ip?: string },
): Response {
  const ip = body.ip ?? 'unknown';
  const rate = store.rateLimiter.check(`login:${ip}`, SESSION_LIMIT);
  if (!rate.allowed) {
    return internalError(
      429,
      'rate_limited',
      `Too many attempts. Try again in ${rate.retryAfter} seconds.`,
    );
  }
  return internalJson({ allowed: true });
}

export function recordPasskeyLoginFailure(
  store: AccountStore,
  body: { ip?: string; reason?: string },
): Response {
  const ip = body.ip ?? 'unknown';
  store.rateLimiter.recordFailure(`login:${ip}`, SESSION_LIMIT);
  recordAudit(
    store,
    'auth.passkey_login_failed',
    'anonymous',
    { reason: (body.reason ?? 'verification_failed').slice(0, 120) },
    ip,
  );
  return internalJson({ ok: true });
}

export async function loginOwnerByPasskey(
  store: AccountStore,
  body: { ip?: string; userAgent?: string | null; passkeyId?: string; label?: string },
): Promise<Response> {
  const ip = body.ip ?? 'unknown';
  const rate = store.rateLimiter.check(`login:${ip}`, SESSION_LIMIT);
  if (!rate.allowed) {
    return internalError(
      429,
      'rate_limited',
      `Too many attempts. Try again in ${rate.retryAfter} seconds.`,
    );
  }
  const owner = getOwner(store);
  if (!owner) {
    return internalError(404, 'owner_not_found', 'Owner account not initialized');
  }
  store.rateLimiter.clear(`login:${ip}`);
  const token = randomToken();
  const tokenHash = await sha256Hex(token);
  const now = nowIso();
  const expiresAt = futureIso(SESSION_TTL_SECONDS);
  store.db.exec(
    `INSERT INTO sessions (token_hash, scope, created_at, expires_at, user_agent) VALUES (?, 'web', ?, ?, ?)`,
    tokenHash,
    now,
    expiresAt,
    body.userAgent ?? null,
  );
  recordAudit(
    store,
    'auth.passkey_login',
    'owner',
    { passkeyId: body.passkeyId ?? null, label: body.label ?? null },
    ip,
  );
  return internalJson({ token, expiresAt, email: owner.email, ownerId: owner.id });
}

export async function validateSession(
  store: AccountStore,
  body: { token?: string },
): Promise<Response> {
  const token = typeof body.token === 'string' ? body.token : '';
  if (!token || token.length > 256) return internalJson({ valid: false } satisfies SessionValidation);
  const hash = await sha256Hex(token);
  const now = Date.now();
  const session = store.db.all<SessionRow>('SELECT * FROM sessions WHERE token_hash = ?', hash)[0];
  if (session && Date.parse(session.expires_at) > now) {
    store.db.exec('UPDATE sessions SET last_used_at = ? WHERE token_hash = ?', nowIso(), hash);
    return internalJson({
      valid: true,
      kind: 'web',
      scope: 'web',
      tokenId: hash.slice(0, 16),
      label: null,
    } satisfies SessionValidation);
  }
  const extension = store.db.all<ExtensionTokenRow>(
    'SELECT * FROM extension_tokens WHERE token_hash = ? AND revoked_at IS NULL',
    hash,
  )[0];
  if (extension && Date.parse(extension.expires_at) > now) {
    store.db.exec('UPDATE extension_tokens SET last_used_at = ? WHERE id = ?', nowIso(), extension.id);
    return internalJson({
      valid: true,
      kind: 'extension',
      scope: 'extension',
      tokenId: extension.id,
      label: extension.label,
    } satisfies SessionValidation);
  }
  store.db.exec('DELETE FROM sessions WHERE expires_at <= ?', new Date(now).toISOString());
  return internalJson({ valid: false } satisfies SessionValidation);
}

export async function revokeSession(
  store: AccountStore,
  body: { token?: string },
): Promise<Response> {
  const token = typeof body.token === 'string' ? body.token : '';
  if (token) {
    const hash = await sha256Hex(token);
    store.db.exec('DELETE FROM sessions WHERE token_hash = ?', hash);
    store.db.exec(
      'UPDATE extension_tokens SET revoked_at = ? WHERE token_hash = ? AND revoked_at IS NULL',
      nowIso(),
      hash,
    );
  }
  return internalJson({ ok: true });
}

export function listExtensionTokens(store: AccountStore): PairedDeviceDTO[] {
  return store.db
    .all<ExtensionTokenRow>(
      'SELECT * FROM extension_tokens WHERE revoked_at IS NULL ORDER BY created_at DESC',
    )
    .map((row) => ({
      id: row.id,
      label: row.label,
      createdAt: row.created_at,
      lastUsedAt: row.last_used_at,
      expiresAt: row.expires_at,
    }));
}

export function revokeExtensionToken(store: AccountStore, body: { id?: string }): Response {
  const id = typeof body.id === 'string' ? body.id : '';
  if (!id) return internalError(400, 'invalid_request', 'Token id is required');
  store.db.exec('UPDATE extension_tokens SET revoked_at = ? WHERE id = ?', nowIso(), id);
  recordAudit(store, 'auth.extension_revoked', 'owner', { tokenId: id }, null);
  return internalJson({ ok: true });
}

async function hashPairingCode(code: string): Promise<string> {
  return sha256Hex(`pairing:${code}`);
}

export async function createPairing(store: AccountStore): Promise<Response> {
  store.db.exec(
    'DELETE FROM pairing_codes WHERE expires_at <= ? OR used_at IS NOT NULL',
    new Date(Date.now() - 60_000).toISOString(),
  );
  const code = generatePairingCode();
  const codeHash = await hashPairingCode(normalizePairingCode(code));
  const now = nowIso();
  const expiresAt = futureIso(PAIRING_TTL_SECONDS);
  store.db.exec(
    'INSERT INTO pairing_codes (code_hash, created_at, expires_at) VALUES (?, ?, ?)',
    codeHash,
    now,
    expiresAt,
  );
  recordAudit(store, 'auth.pairing_created', 'owner', {}, null);
  return internalJson({ code, expiresAt });
}

export async function consumePairing(
  store: AccountStore,
  body: { code?: string; label?: string; ip?: string },
): Promise<Response> {
  const ip = body.ip ?? 'unknown';
  const rate = store.rateLimiter.check(`pair:${ip}`, SESSION_LIMIT);
  if (!rate.allowed) {
    return internalError(429, 'rate_limited', `Too many attempts. Try again in ${rate.retryAfter} seconds.`);
  }
  const code = normalizePairingCode(typeof body.code === 'string' ? body.code : '');
  const label = sanitizeLabel(body.label) ?? 'Chrome extension';
  if (code.length !== 8) {
    store.rateLimiter.recordFailure(`pair:${ip}`, SESSION_LIMIT);
    return internalError(401, 'invalid_pairing_code', 'Pairing code is invalid or expired');
  }
  const codeHash = await hashPairingCode(code);
  // Precompute extension token hash before touching SQLite so no await separates code check and consumption.
  const token = randomToken();
  const tokenHash = await sha256Hex(token);
  const now = nowIso();
  const expiresAt = futureIso(EXTENSION_TOKEN_TTL_SECONDS);
  const id = crypto.randomUUID();
  let ownerEmail: string | null = null;

  store.storage.transactionSync(() => {
    const row = store.db.all<PairingRow>(
      'SELECT * FROM pairing_codes WHERE code_hash = ?',
      codeHash,
    )[0];
    const owner = getOwner(store);
    if (!row || !owner || row.used_at || Date.parse(row.expires_at) <= Date.now()) {
      return;
    }
    store.db.exec(
      'UPDATE pairing_codes SET used_at = ? WHERE code_hash = ? AND used_at IS NULL',
      now,
      codeHash,
    );
    store.db.exec(
      `INSERT INTO extension_tokens (id, token_hash, label, created_at, expires_at)
       VALUES (?, ?, ?, ?, ?)`,
      id,
      tokenHash,
      label,
      now,
      expiresAt,
    );
    recordAudit(store, 'auth.paired', 'owner', { label, tokenId: id }, ip);
    ownerEmail = owner.email;
  });

  if (!ownerEmail) {
    store.rateLimiter.recordFailure(`pair:${ip}`, SESSION_LIMIT);
    recordAudit(store, 'auth.pairing_failed', 'anonymous', {}, ip);
    return internalError(401, 'invalid_pairing_code', 'Pairing code is invalid or expired');
  }
  store.rateLimiter.clear(`pair:${ip}`);
  return internalJson({ token, expiresAt, label, ownerEmail });
}

export function listAudit(store: AccountStore, url: URL): AuditEntryDTO[] {
  const limit = Math.min(100, Math.max(1, Number(url.searchParams.get('limit') ?? 50) || 50));
  return store.db
    .all<AuditRow>('SELECT * FROM audit_log ORDER BY created_at DESC LIMIT ?', limit)
    .map((row) => ({
      id: row.id,
      event: row.event,
      actor: row.actor,
      detail: safeJsonParse(row.detail_json),
      ip: row.ip,
      createdAt: row.created_at,
    }));
}

export function addAudit(
  store: AccountStore,
  body: { event?: string; actor?: string; detail?: unknown; ip?: string },
): Response {
  const event = typeof body.event === 'string' ? body.event.slice(0, 80) : '';
  if (!event) return internalError(400, 'invalid_event', 'Audit event is required');
  const actor = typeof body.actor === 'string' ? body.actor.slice(0, 80) : 'system';
  const detail =
    body.detail && typeof body.detail === 'object' ? (body.detail as Record<string, unknown>) : {};
  recordAudit(store, event, actor, detail, body.ip ?? null);
  return internalJson({ ok: true });
}

export async function createRealtimeTicket(store: AccountStore): Promise<Response> {
  store.db.exec('DELETE FROM realtime_tickets WHERE expires_at <= ? OR used_at IS NOT NULL', nowIso());
  const ticket = randomToken(24);
  const hash = await sha256Hex(`realtime:${ticket}`);
  const expiresAt = futureIso(REALTIME_TICKET_TTL_SECONDS);
  store.db.exec('INSERT INTO realtime_tickets (ticket_hash, expires_at) VALUES (?, ?)', hash, expiresAt);
  return internalJson({ ticket, expiresAt });
}

export async function consumeRealtimeTicket(
  store: AccountStore,
  body: { ticket?: string },
): Promise<Response> {
  const ticket = typeof body.ticket === 'string' ? body.ticket : '';
  if (!ticket) return internalError(401, 'invalid_ticket', 'Realtime ticket is invalid');
  const hash = await sha256Hex(`realtime:${ticket}`);
  const row = store.db.all<{ ticket_hash: string; expires_at: string; used_at: string | null }>(
    'SELECT * FROM realtime_tickets WHERE ticket_hash = ?',
    hash,
  )[0];
  if (!row || row.used_at || Date.parse(row.expires_at) <= Date.now()) {
    return internalError(401, 'invalid_ticket', 'Realtime ticket is invalid or expired');
  }
  store.db.exec('UPDATE realtime_tickets SET used_at = ? WHERE ticket_hash = ?', nowIso(), hash);
  return internalJson({ ok: true });
}
