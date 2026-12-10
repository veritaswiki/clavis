import {
  SESSION_TTL_SECONDS,
  timingSafeEqual,
  timingSafeEqualAsync,
  type VaultBlobDTO,
  type VaultKdf,
} from '@clavis/shared';
import { internalError, internalJson } from '../../lib/do';
import { futureIso, normalizeEmail, nowIso, randomToken, sha256Hex } from '../../lib/ids';
import { burnPasswordCheck, hashPassword, verifyPassword } from '../../lib/owner-auth';
import {
  isOwnerAuthProofShape,
  PASSKEY_DELETE_PROOF_TTL_SECONDS,
  signPasskeyDeleteProof,
  signPasskeyDeleteProofWithSecret,
  verifyPasskeyDeleteProofWithSecret,
} from '../../lib/owner-auth-proof';
import { observeAccountAnomaly } from './anomaly-guard';
import { recordAudit } from './audit-ledger';
import {
  getMeta,
  getOwner,
  sanitizeUserAgent,
  SESSION_LIMIT,
  setMeta,
  type AccountState,
  type AccountStore,
  type VaultKeyRow,
} from './types';

const OWNER_AUTH_PROOF_META_KEY = 'owner_auth_proof_key_v1';
const PASSKEY_OPTIONS_LIMIT = 20;

interface PreparedWebSession {
  token: string;
  tokenHash: string;
  sessionId: string;
  now: string;
  expiresAt: string;
  ip: string | null;
  userAgent: string | null;
}

function isExpiredTimestamp(iso: string | null | undefined, nowMs: number): boolean {
  const ms = iso ? Date.parse(iso) : Number.NaN;
  return !Number.isFinite(ms) || ms <= nowMs;
}

function rateLimitedError(retryAfter: number, noun: 'attempts' | 'requests' = 'attempts'): Response {
  return internalError(429, 'rate_limited', `Too many ${noun}. Try again in ${retryAfter} seconds.`);
}

async function prepareWebSession(
  ip: string | null,
  userAgent: string | null | undefined,
): Promise<PreparedWebSession> {
  const token = randomToken();
  return {
    token,
    tokenHash: await sha256Hex(token),
    sessionId: crypto.randomUUID(),
    now: nowIso(),
    expiresAt: futureIso(SESSION_TTL_SECONDS),
    ip,
    userAgent: sanitizeUserAgent(userAgent),
  };
}

function insertWebSession(store: AccountStore, s: PreparedWebSession): void {
  store.db.exec(
    `INSERT INTO sessions (token_hash, id, scope, created_at, expires_at, last_used_at, ip, user_agent, reauthenticated_at)
     VALUES (?, ?, 'web', ?, ?, ?, ?, ?, ?)`,
    s.tokenHash, s.sessionId, s.now, s.expiresAt, s.now, s.ip, s.userAgent, s.now,
  );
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
  body: { email?: string; secret?: string; ip?: string; userAgent?: string | null },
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
  const webauthnUserId = randomToken(24);
  const ip = typeof body.ip === 'string' ? body.ip : null;
  const session = await prepareWebSession(ip, body.userAgent);
  let alreadySetup = false;
  try {
    store.storage.transactionSync(() => {
      if (getOwner(store)) {
        alreadySetup = true;
        return;
      }
      store.db.exec(
        'INSERT INTO owner (id, email, password_hash, created_at, webauthn_user_id) VALUES (?, ?, ?, ?, ?)',
        ownerId, email, passwordHash, session.now, webauthnUserId,
      );
      insertWebSession(store, session);
    });
  } catch (error) {
    if (getOwner(store)) return internalError(409, 'already_setup', 'Owner account already exists');
    throw error;
  }
  if (alreadySetup) return internalError(409, 'already_setup', 'Owner account already exists');
  await recordAudit(store, 'setup.owner_created', 'owner', { email }, ip);
  return internalJson({ token: session.token, expiresAt: session.expiresAt, email, ownerId });
}

export async function setDomain(
  store: AccountStore,
  body: { domain?: string; mxOk?: boolean },
): Promise<Response> {
  const domain = typeof body.domain === 'string' ? body.domain.trim().toLowerCase() : '';
  if (!domain || domain.length > 253) {
    return internalError(400, 'invalid_domain', 'Enter a valid email domain');
  }
  const mxOk = body.mxOk === true;
  store.storage.transactionSync(() => {
    setMeta(store, 'domain', domain);
    setMeta(store, 'domain_mx_ok', mxOk ? '1' : '0');
  });
  await recordAudit(store, 'setup.domain_configured', 'owner', { domain, mxOk }, null);
  return internalJson(getAccountStateSnapshot(store));
}

export async function setVaultKey(
  store: AccountStore,
  body: { kdf?: VaultKdf; check?: VaultBlobDTO },
): Promise<Response> {
  if (!body.kdf || !body.check) {
    return internalError(400, 'invalid_vault_key', 'Vault key material is incomplete');
  }
  const kdfJson = JSON.stringify(body.kdf);
  const checkJson = JSON.stringify(body.check);
  const now = nowIso();
  const inserted = store.storage.transactionSync(() => {
    if (store.db.all<{ count: number }>('SELECT COUNT(*) AS count FROM vault_key')[0]?.count) return false;
    store.db.exec(
      'INSERT INTO vault_key (id, kdf_json, check_json, created_at) VALUES (1, ?, ?, ?)',
      kdfJson, checkJson, now,
    );
    return true;
  });
  if (!inserted) return internalError(409, 'vault_key_exists', 'The vault key is already configured');
  await recordAudit(store, 'setup.vault_configured', 'owner', { kdf: body.kdf.name }, null);
  return internalJson(getAccountStateSnapshot(store));
}

export function getVaultKey(store: AccountStore): Response {
  const row = store.db.all<VaultKeyRow>('SELECT * FROM vault_key WHERE id = 1')[0];
  if (!row) return internalError(404, 'vault_key_missing', 'Vault key has not been configured');
  return internalJson({
    accountId: getOwner(store)?.id,
    kdf: JSON.parse(row.kdf_json) as VaultKdf,
    check: JSON.parse(row.check_json) as VaultBlobDTO,
    createdAt: row.created_at,
  });
}

export async function completeSetup(store: AccountStore): Promise<Response> {
  const result = store.storage.transactionSync(() => {
    const state = getAccountStateSnapshot(store);
    if (!state.ownerCreated || !state.domain || !state.vaultConfigured) return { ok: false, newlyCompleted: false };
    if (!state.completed) {
      setMeta(store, 'completed_at', nowIso());
      return { ok: true, newlyCompleted: true };
    }
    return { ok: true, newlyCompleted: false };
  });
  if (!result.ok) return internalError(409, 'setup_incomplete', 'Finish the owner, domain, and vault steps first');
  if (result.newlyCompleted) await recordAudit(store, 'setup.completed', 'owner', {}, null);
  return internalJson(getAccountStateSnapshot(store));
}

export async function loginOwner(
  store: AccountStore,
  body: { email?: string; secret?: string; ip?: string; userAgent?: string | null },
): Promise<Response> {
  const ip = body.ip ?? 'unknown';
  const rate = store.rateLimiter.check(`login:${ip}`, SESSION_LIMIT);
  if (!rate.allowed) return rateLimitedError(rate.retryAfter);
  const email = normalizeEmail(body.email);
  const secret = typeof body.secret === 'string' ? body.secret : '';
  const owner = getOwner(store);
  const valid =
    owner && email === owner.email
      ? await verifyPassword(secret, owner.password_hash)
      : (await burnPasswordCheck(secret), false);
  if (!valid || !owner) {
    store.rateLimiter.recordFailure(`login:${ip}`, SESSION_LIMIT);
    await recordAudit(store, 'auth.login_failed', 'anonymous', { email: email ?? 'invalid' }, ip);
    await observeAccountAnomaly(store, {
      actorId: 'anonymous',
      eventType: 'auth.login',
      outcome: 'failure',
      ip,
      userAgent: sanitizeUserAgent(body.userAgent),
      timestampMs: Date.now(),
    });
    return internalError(401, 'invalid_credentials', 'Invalid email or passphrase');
  }

  const session = await prepareWebSession(ip, body.userAgent);
  store.storage.transactionSync(() => {
    store.rateLimiter.clear(`login:${ip}`);
    insertWebSession(store, session);
  });
  await recordAudit(store, 'auth.login', 'owner', {}, ip);
  await observeAccountAnomaly(store, {
    actorId: owner.id,
    eventType: 'auth.login',
    outcome: 'success',
    ip,
    userAgent: session.userAgent,
    tokenId: session.sessionId,
    timestampMs: Date.now(),
  });
  return internalJson({ token: session.token, expiresAt: session.expiresAt, email: owner.email, ownerId: owner.id });
}

function getOrCreateAccountProofSecret(store: AccountStore): string {
  return store.storage.transactionSync(() => {
    const existing = getMeta(store, OWNER_AUTH_PROOF_META_KEY);
    if (existing) return existing;
    const created = randomToken(32);
    setMeta(store, OWNER_AUTH_PROOF_META_KEY, created);
    return created;
  });
}

export async function verifyOwnerPassphrase(
  store: AccountStore,
  body: { secret?: string; ip?: string; credentialId?: string; sessionId?: string },
): Promise<Response> {
  const ip = body.ip ?? 'unknown';
  const rateKey = `reauth:${ip}`;
  const rate = store.rateLimiter.check(rateKey, SESSION_LIMIT);
  if (!rate.allowed) return rateLimitedError(rate.retryAfter);
  const owner = getOwner(store);
  const secret = typeof body.secret === 'string' ? body.secret : '';
  if (!owner) {
    await burnPasswordCheck(secret);
    return internalError(403, 'reauth_failed', 'Owner account not initialized');
  }
  if (!(await verifyPassword(secret, owner.password_hash))) {
    store.rateLimiter.recordFailure(rateKey, SESSION_LIMIT);
    await recordAudit(store, 'auth.reauth_failed', 'owner', {}, ip);
    return internalError(403, 'invalid_passphrase', 'Owner master passphrase verification failed');
  }
  const sessionId = typeof body.sessionId === 'string' ? body.sessionId.trim() : '';
  const reauthNow = nowIso();
  store.storage.transactionSync(() => {
    store.rateLimiter.clear(rateKey);
    if (sessionId) store.db.exec('UPDATE sessions SET reauthenticated_at = ? WHERE id = ?', reauthNow, sessionId);
  });

  const credentialId = typeof body.credentialId === 'string' ? body.credentialId.trim() : '';
  if (!credentialId) return internalJson({ valid: true });

  const expiresAt = futureIso(PASSKEY_DELETE_PROOF_TTL_SECONDS);
  let ownerAuthProof = await signPasskeyDeleteProof(store.env, credentialId, expiresAt);
  if (!ownerAuthProof) {
    const accountSecret = getOrCreateAccountProofSecret(store);
    ownerAuthProof = await signPasskeyDeleteProofWithSecret(accountSecret, credentialId, expiresAt);
    const sigHash = await sha256Hex(ownerAuthProof.sig);
    const now = nowIso();
    store.storage.transactionSync(() => {
      store.db.exec('DELETE FROM owner_auth_proofs WHERE expires_at <= ?', now);
      store.db.exec(
        'INSERT INTO owner_auth_proofs (sig_hash, credential_id, expires_at) VALUES (?, ?, ?)',
        sigHash, credentialId, expiresAt,
      );
    });
  }
  return internalJson({ valid: true, ownerAuthProof });
}

export async function consumeOwnerAuthProofResult(
  store: AccountStore,
  body: unknown,
): Promise<{ valid: boolean }> {
  if (!isOwnerAuthProofShape(body)) return { valid: false };
  const accountSecret = getMeta(store, OWNER_AUTH_PROOF_META_KEY);
  if (!accountSecret || !(await verifyPasskeyDeleteProofWithSecret(accountSecret, body.credentialId, body))) {
    return { valid: false };
  }
  const sigHash = await sha256Hex(body.sig);
  const now = nowIso();
  const nowMs = Date.now();
  const valid = store.storage.transactionSync(() => {
    store.db.exec('DELETE FROM owner_auth_proofs WHERE expires_at <= ?', now);
    const row = store.db.one<{ sig_hash: string; credential_id: string; expires_at: string }>(
      'SELECT * FROM owner_auth_proofs WHERE sig_hash = ?',
      sigHash,
    );
    if (
      !row ||
      !timingSafeEqual(row.sig_hash, sigHash) ||
      !timingSafeEqual(row.credential_id, body.credentialId) ||
      isExpiredTimestamp(row.expires_at, nowMs)
    ) {
      return false;
    }
    store.db.exec('DELETE FROM owner_auth_proofs WHERE sig_hash = ?', sigHash);
    return true;
  });
  return { valid };
}

export async function consumeOwnerAuthProof(store: AccountStore, body: unknown): Promise<Response> {
  return internalJson(await consumeOwnerAuthProofResult(store, body));
}

export async function changeOwnerPassword(
  store: AccountStore,
  body: { currentSecret?: string; newSecret?: string; ip?: string; userAgent?: string | null },
): Promise<Response> {
  const ip = body.ip ?? 'unknown';
  const rateKey = `login:${ip}`;
  const rate = store.rateLimiter.check(rateKey, SESSION_LIMIT);
  if (!rate.allowed) return rateLimitedError(rate.retryAfter);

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
  if (!(await verifyPassword(currentSecret, owner.password_hash))) {
    store.rateLimiter.recordFailure(rateKey, SESSION_LIMIT);
    await recordAudit(store, 'auth.password_change_failed', 'owner', {}, ip);
    return internalError(401, 'invalid_credentials', 'Current passphrase is incorrect');
  }
  if (await timingSafeEqualAsync(newSecret, currentSecret)) {
    return internalError(400, 'same_password', 'New passphrase must be different from your current passphrase');
  }

  const nextHash = await hashPassword(newSecret);
  const session = await prepareWebSession(ip, body.userAgent);
  store.storage.transactionSync(() => {
    store.db.exec('UPDATE owner SET password_hash = ? WHERE id = ?', nextHash, owner.id);
    store.db.exec('DELETE FROM sessions');
    insertWebSession(store, session);
    store.rateLimiter.clear(rateKey);
  });
  await recordAudit(store, 'auth.password_changed', 'owner', { sessionsRotated: true }, ip);
  return internalJson({ token: session.token, expiresAt: session.expiresAt, email: owner.email, ownerId: owner.id });
}

export function ensureOwnerWebAuthnUserId(store: AccountStore): Response {
  const result = store.storage.transactionSync(() => {
    const owner = getOwner(store);
    if (!owner) return null;
    const webauthnUserId = owner.webauthn_user_id || randomToken(24);
    if (!owner.webauthn_user_id) {
      store.db.exec('UPDATE owner SET webauthn_user_id = ? WHERE id = ?', webauthnUserId, owner.id);
    }
    return { webauthnUserId, email: owner.email };
  });
  if (!result) return internalError(404, 'owner_not_found', 'Owner account not initialized');
  return internalJson(result);
}

export function checkPasskeyOptionsRateLimit(store: AccountStore, body: { ip?: string }): Response {
  const rate = store.rateLimiter.consume(`passkey_opts:${body.ip ?? 'unknown'}`, PASSKEY_OPTIONS_LIMIT);
  return rate.allowed ? internalJson({ allowed: true }) : rateLimitedError(rate.retryAfter, 'requests');
}

export function checkLoginRateLimit(store: AccountStore, body: { ip?: string }): Response {
  const rate = store.rateLimiter.check(`login:${body.ip ?? 'unknown'}`, SESSION_LIMIT);
  return rate.allowed ? internalJson({ allowed: true }) : rateLimitedError(rate.retryAfter);
}

export async function recordPasskeyLoginFailure(
  store: AccountStore,
  body: { ip?: string; reason?: string },
): Promise<Response> {
  const ip = body.ip ?? 'unknown';
  store.rateLimiter.recordFailure(`login:${ip}`, SESSION_LIMIT);
  await recordAudit(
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
  if (!rate.allowed) return rateLimitedError(rate.retryAfter);
  const owner = getOwner(store);
  if (!owner) return internalError(404, 'owner_not_found', 'Owner account not initialized');
  const session = await prepareWebSession(ip, body.userAgent);
  store.storage.transactionSync(() => {
    store.rateLimiter.clear(`login:${ip}`);
    insertWebSession(store, session);
  });
  await recordAudit(
    store,
    'auth.passkey_login',
    'owner',
    { passkeyId: body.passkeyId ?? null, label: body.label ?? null },
    ip,
  );
  return internalJson({ token: session.token, expiresAt: session.expiresAt, email: owner.email, ownerId: owner.id });
}
