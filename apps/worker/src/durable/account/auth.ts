import {
  SESSION_TTL_SECONDS,
  type VaultBlobDTO,
  type VaultKdf,
} from '@clavis/shared';
import { internalError, internalJson } from '../../lib/do';
import {
  futureIso,
  normalizeEmail,
  nowIso,
  randomToken,
  sha256Hex,
} from '../../lib/ids';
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
  const token = randomToken();
  const tokenHash = await sha256Hex(token);
  const sessionId = crypto.randomUUID();
  const webauthnUserId = randomToken(24);
  const now = nowIso();
  const expiresAt = futureIso(SESSION_TTL_SECONDS);
  const ip = typeof body.ip === 'string' ? body.ip : null;
  const userAgent = sanitizeUserAgent(body.userAgent);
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
        `INSERT INTO sessions (token_hash, id, scope, created_at, expires_at, last_used_at, ip, user_agent, reauthenticated_at)
         VALUES (?, ?, 'web', ?, ?, ?, ?, ?, ?)`,
        tokenHash,
        sessionId,
        now,
        expiresAt,
        now,
        ip,
        userAgent,
        now,
      );
    });
  } catch (error) {
    if (getOwner(store)) return internalError(409, 'already_setup', 'Owner account already exists');
    throw error;
  }
  if (alreadySetup) {
    return internalError(409, 'already_setup', 'Owner account already exists');
  }
  await recordAudit(store, 'setup.owner_created', 'owner', { email }, ip);
  return internalJson({ token, expiresAt, email, ownerId });
}

export async function setDomain(
  store: AccountStore,
  body: { domain?: string; mxOk?: boolean },
): Promise<Response> {
  const domain = typeof body.domain === 'string' ? body.domain.trim().toLowerCase() : '';
  if (!domain || domain.length > 253) {
    return internalError(400, 'invalid_domain', 'Enter a valid email domain');
  }
  setMeta(store, 'domain', domain);
  setMeta(store, 'domain_mx_ok', body.mxOk === true ? '1' : '0');
  await recordAudit(store, 'setup.domain_configured', 'owner', { domain, mxOk: body.mxOk === true }, null);
  return internalJson(getAccountStateSnapshot(store));
}

export async function setVaultKey(
  store: AccountStore,
  body: { kdf?: VaultKdf; check?: VaultBlobDTO },
): Promise<Response> {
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
  await recordAudit(store, 'setup.vault_configured', 'owner', { kdf: body.kdf.name }, null);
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

export async function completeSetup(store: AccountStore): Promise<Response> {
  const state = getAccountStateSnapshot(store);
  if (!state.ownerCreated || !state.domain || !state.vaultConfigured) {
    return internalError(409, 'setup_incomplete', 'Finish the owner, domain, and vault steps first');
  }
  if (!state.completed) {
    setMeta(store, 'completed_at', nowIso());
    await recordAudit(store, 'setup.completed', 'owner', {}, null);
  }
  return internalJson(getAccountStateSnapshot(store));
}

export async function loginOwner(
  store: AccountStore,
  body: { email?: string; secret?: string; ip?: string; userAgent?: string | null },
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

  store.rateLimiter.clear(`login:${ip}`);
  const token = randomToken();
  const tokenHash = await sha256Hex(token);
  const sessionId = crypto.randomUUID();
  const now = nowIso();
  const expiresAt = futureIso(SESSION_TTL_SECONDS);
  const ua = sanitizeUserAgent(body.userAgent);
  store.db.exec(
    `INSERT INTO sessions (token_hash, id, scope, created_at, expires_at, last_used_at, ip, user_agent, reauthenticated_at)
     VALUES (?, ?, 'web', ?, ?, ?, ?, ?, ?)`,
    tokenHash,
    sessionId,
    now,
    expiresAt,
    now,
    ip,
    ua,
    now,
  );
  await recordAudit(store, 'auth.login', 'owner', {}, ip);
  await observeAccountAnomaly(store, {
    actorId: owner.id,
    eventType: 'auth.login',
    outcome: 'success',
    ip,
    userAgent: ua,
    tokenId: sessionId,
    timestampMs: Date.now(),
  });
  return internalJson({ token, expiresAt, email: owner.email, ownerId: owner.id });
}

const OWNER_AUTH_PROOF_META_KEY = 'owner_auth_proof_key_v1';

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
    await recordAudit(store, 'auth.reauth_failed', 'owner', {}, ip);
    return internalError(403, 'invalid_passphrase', 'Owner master passphrase verification failed');
  }
  store.rateLimiter.clear(rateKey);
  if (typeof body.sessionId === 'string' && body.sessionId.trim()) {
    store.db.exec(
      'UPDATE sessions SET reauthenticated_at = ? WHERE id = ?',
      nowIso(),
      body.sessionId.trim(),
    );
  }

  const credentialId = typeof body.credentialId === 'string' ? body.credentialId.trim() : '';
  if (!credentialId) {
    return internalJson({ valid: true });
  }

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
        sigHash,
        credentialId,
        expiresAt,
      );
    });
  }
  return internalJson({ valid: true, ownerAuthProof });
}

export async function consumeOwnerAuthProofResult(
  store: AccountStore,
  body: unknown,
): Promise<{ valid: boolean }> {
  if (!isOwnerAuthProofShape(body)) {
    return { valid: false };
  }
  const accountSecret = getMeta(store, OWNER_AUTH_PROOF_META_KEY);
  if (!accountSecret) {
    return { valid: false };
  }
  const sigOk = await verifyPasskeyDeleteProofWithSecret(accountSecret, body.credentialId, body);
  if (!sigOk) {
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
    if (!row || row.credential_id !== body.credentialId || Date.parse(row.expires_at) <= nowMs) {
      return false;
    }
    store.db.exec('DELETE FROM owner_auth_proofs WHERE sig_hash = ?', sigHash);
    return true;
  });
  return { valid };
}

export async function consumeOwnerAuthProof(
  store: AccountStore,
  body: unknown,
): Promise<Response> {
  return internalJson(await consumeOwnerAuthProofResult(store, body));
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
    await recordAudit(store, 'auth.password_change_failed', 'owner', {}, ip);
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
  const sessionId = crypto.randomUUID();
  const now = nowIso();
  const expiresAt = futureIso(SESSION_TTL_SECONDS);

  store.storage.transactionSync(() => {
    store.db.exec('UPDATE owner SET password_hash = ? WHERE id = ?', nextHash, owner.id);
    store.db.exec('DELETE FROM sessions');
    store.db.exec(
      `INSERT INTO sessions (token_hash, id, scope, created_at, expires_at, last_used_at, ip, user_agent, reauthenticated_at)
       VALUES (?, ?, 'web', ?, ?, ?, ?, ?, ?)`,
      tokenHash,
      sessionId,
      now,
      expiresAt,
      now,
      ip,
      sanitizeUserAgent(body.userAgent),
      now,
    );
  });

  await recordAudit(store, 'auth.password_changed', 'owner', { sessionsRotated: true }, ip);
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
  const sessionId = crypto.randomUUID();
  const now = nowIso();
  const expiresAt = futureIso(SESSION_TTL_SECONDS);
  store.db.exec(
    `INSERT INTO sessions (token_hash, id, scope, created_at, expires_at, last_used_at, ip, user_agent, reauthenticated_at)
     VALUES (?, ?, 'web', ?, ?, ?, ?, ?, ?)`,
    tokenHash,
    sessionId,
    now,
    expiresAt,
    now,
    ip,
    sanitizeUserAgent(body.userAgent),
    now,
  );
  await recordAudit(
    store,
    'auth.passkey_login',
    'owner',
    { passkeyId: body.passkeyId ?? null, label: body.label ?? null },
    ip,
  );
  return internalJson({ token, expiresAt, email: owner.email, ownerId: owner.id });
}
