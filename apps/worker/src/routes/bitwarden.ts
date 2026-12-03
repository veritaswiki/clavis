import { Hono, type Context, type MiddlewareHandler } from 'hono';
import { z } from 'zod';
import {
  BW_KDF_ARGON2ID,
  BW_KDF_PBKDF2,
  MAX_ARGON2_MEMORY_MIB,
  MAX_ARGON2_PARALLELISM,
  MAX_VAULT_KDF_ITERATIONS,
  MIN_ARGON2_MEMORY_MIB,
  MIN_ARGON2_PARALLELISM,
  isValidCipherString,
  type BitwardenKeyMaterialDTO,
  type BitwardenStatusDTO,
  type BwAttachmentDTO,
  type BwCipherDTO,
  type BwFolderDTO,
  type BwPreloginResponse,
  type BwSyncResponse,
  type BwTokenResponse,
} from '@clavis/shared';
import type { AppEnv, Env } from '../env';
import type { BwJwtClaims } from '../durable/vault';
import { getAccountStub, getRealtimeStub, getVaultStub, requestIp } from '../lib/account';
import { DOError, doJson } from '../lib/do';
import { broadcastRealtime, recordAudit, syncIdentityVaultCount } from '../lib/effects';
import { ApiError, extractBearerToken, safeJsonObject } from '../lib/http';
import { isUuid } from '../lib/ids';
import { parseJson } from '../lib/validate';
import { VaultBlobSchema } from '../lib/vault-validation';
import { requireAuth, requireWeb } from '../middleware';

const MAX_ATTACHMENT_BYTES = 10 * 1024 * 1024;

const ConfigureSchema = z.object({
  email: z.string().trim().email().max(254).optional(),
  name: z.string().trim().max(120).optional().nullable(),
  masterPasswordHash: z.string().min(16).max(512),
  key: z.string().refine(isValidCipherString, 'Encrypted symmetric key must be a valid CipherString'),
  privateKey: z
    .string()
    .refine(isValidCipherString, 'Encrypted private key must be a valid CipherString')
    .optional()
    .nullable(),
  publicKey: z.string().max(4096).optional().nullable(),
  kdf: z.union([z.literal(BW_KDF_PBKDF2), z.literal(BW_KDF_ARGON2ID)]),
  kdfIterations: z.number().int().min(1).max(MAX_VAULT_KDF_ITERATIONS),
  kdfMemory: z.number().int().min(MIN_ARGON2_MEMORY_MIB).max(MAX_ARGON2_MEMORY_MIB).optional().nullable(),
  kdfParallelism: z.number().int().min(MIN_ARGON2_PARALLELISM).max(MAX_ARGON2_PARALLELISM).optional().nullable(),
  bridgeKey: VaultBlobSchema.optional().nullable(),
});

const RotateSchema = z.object({
  mode: z.enum(['rewrap', 'rekey']).default('rewrap'),
  currentMasterPasswordHash: z.string().min(16).max(512),
  newMasterPasswordHash: z.string().min(16).max(512),
  email: z.string().trim().email().max(254).optional(),
  name: z.string().trim().max(120).optional().nullable(),
  key: z.string().refine(isValidCipherString, 'Encrypted symmetric key must be a valid CipherString'),
  privateKey: z
    .string()
    .refine(isValidCipherString, 'Encrypted private key must be a valid CipherString')
    .optional()
    .nullable(),
  publicKey: z.string().max(4096).optional().nullable(),
  kdf: z.union([z.literal(BW_KDF_PBKDF2), z.literal(BW_KDF_ARGON2ID)]),
  kdfIterations: z.number().int().min(1).max(MAX_VAULT_KDF_ITERATIONS),
  kdfMemory: z.number().int().min(MIN_ARGON2_MEMORY_MIB).max(MAX_ARGON2_MEMORY_MIB).optional().nullable(),
  kdfParallelism: z.number().int().min(MIN_ARGON2_PARALLELISM).max(MAX_ARGON2_PARALLELISM).optional().nullable(),
  bridgeKey: VaultBlobSchema.optional().nullable(),
  expectedRevision: z.number().int().min(0).optional(),
  ciphers: z.array(z.record(z.string(), z.unknown())).optional(),
  folders: z.array(z.object({ id: z.string().uuid(), name: z.string() })).optional(),
  attachments: z
    .array(
      z.object({
        id: z.string().uuid(),
        cipherId: z.string().uuid(),
        fileName: z.string(),
        key: z.string().nullable().optional(),
      }),
    )
    .optional(),
});

// ------------------------------------------------------------------ management routes (/api/v1/bitwarden)

export const bitwardenAdminRoutes = new Hono<AppEnv>();
bitwardenAdminRoutes.use('*', requireAuth, requireWeb);

bitwardenAdminRoutes.get('/status', async (c) => {
  const status = await doJson<BitwardenStatusDTO>(getVaultStub(c.env), '/status');
  return c.json(status);
});

bitwardenAdminRoutes.get('/key-material', async (c) => {
  const material = await doJson<BitwardenKeyMaterialDTO>(getVaultStub(c.env), '/key-material');
  return c.json(material);
});

bitwardenAdminRoutes.post('/configure', async (c) => {
  const body = await parseJson(c, ConfigureSchema);
  const accountState = await doJson<{ email: string | null }>(getAccountStub(c.env), '/state');
  const email = body.email ?? accountState.email;
  if (!email) {
    throw new ApiError(400, 'email_required', 'Complete owner setup or provide an email address');
  }
  const status = await doJson<BitwardenStatusDTO>(getVaultStub(c.env), '/configure', {
    method: 'POST',
    body: JSON.stringify({ ...body, email }),
  });
  await recordAudit(c.env, {
    event: 'bitwarden.configured',
    detail: { kdf: body.kdf, kdfIterations: body.kdfIterations, hasBridgeKey: Boolean(body.bridgeKey) },
    ip: requestIp(c),
  });
  return c.json(status);
});

bitwardenAdminRoutes.post('/rotate', async (c) => {
  const body = await parseJson(c, RotateSchema);
  const res = await doJson<{
    status: BitwardenStatusDTO;
    previousSecurityStamp: string;
    securityStamp: string;
  }>(getVaultStub(c.env), '/rotate', {
    method: 'POST',
    body: JSON.stringify(body),
  });
  await disconnectBitwardenSockets(c.env, `sstamp:${res.previousSecurityStamp}`, 'credentials rotated');
  await recordAudit(c.env, {
    event: 'bitwarden.credentials_rotated',
    detail: { mode: body.mode, kdf: body.kdf, kdfIterations: body.kdfIterations },
    ip: requestIp(c),
  });
  return c.json(res.status);
});

bitwardenAdminRoutes.post('/revoke-sessions', async (c) => {
  await doJson(getVaultStub(c.env), '/revoke-sessions', { method: 'POST' });
  await disconnectBitwardenSockets(c.env, 'scope:bitwarden', 'sessions revoked');
  await recordAudit(c.env, { event: 'bitwarden.sessions_revoked', detail: {}, ip: requestIp(c) });
  return c.json({ ok: true });
});

// ------------------------------------------------------------------ protocol routes (/identity/* & /api/*)

export const bitwardenIdentityRoutes = new Hono<AppEnv>();

bitwardenIdentityRoutes.post('/accounts/prelogin', (c) => handlePrelogin(c));

bitwardenIdentityRoutes.post('/connect/token', async (c) => {
  const params = await parseTokenParams(c);
  const res = await getVaultStub(c.env).fetch('https://clavis.internal/token', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({
      grantType: params.grant_type ?? params.grantType,
      username: params.username,
      password: params.password,
      refreshToken: params.refresh_token ?? params.refreshToken,
      deviceIdentifier: params.deviceIdentifier ?? params.device_identifier,
      deviceName: params.deviceName ?? params.device_name,
      ip: requestIp(c),
    }),
  });
  const payload = (await res.json().catch(() => null)) as
    | BwTokenResponse
    | { error?: { code?: string; message?: string } }
    | null;

  if (!res.ok) {
    const code = (payload && 'error' in payload && payload.error?.code) || 'invalid_grant';
    const message =
      (payload && 'error' in payload && payload.error?.message) ||
      'Invalid username or master password';
    return c.json(
      {
        error: code === 'rate_limited' ? 'too_many_requests' : 'invalid_grant',
        error_description: message,
        ErrorModel: { Message: message, Object: 'error' },
      },
      res.status as 400 | 401 | 429,
    );
  }
  c.header('Cache-Control', 'no-store');
  c.header('Pragma', 'no-cache');
  return c.json(payload as BwTokenResponse);
});

export const bitwardenApiRoutes = new Hono<AppEnv>();

bitwardenApiRoutes.post('/accounts/prelogin', (c) => handlePrelogin(c));

const requireBitwardenAuth: MiddlewareHandler<AppEnv> = async (c, next) => {
  const token = extractBearerToken(c.req.header('authorization'));
  if (!token) throw new ApiError(401, 'unauthorized', 'Bitwarden bearer token is required');
  await verifyBitwardenToken(c.env, token);
  await next();
};

for (const pattern of [
  '/accounts/revision-date',
  '/accounts/profile',
  '/sync',
  '/folders',
  '/folders/*',
  '/ciphers',
  '/ciphers/*',
]) {
  bitwardenApiRoutes.use(pattern, requireBitwardenAuth);
}

bitwardenApiRoutes.get('/accounts/revision-date', async (c) => {
  const info = await doJson<{ revision: number; revisionDateMs: number }>(
    getVaultStub(c.env),
    '/revision',
  );
  return c.json(info.revisionDateMs);
});

bitwardenApiRoutes.get('/accounts/profile', async (c) => {
  const res = await doJson<{ sync: BwSyncResponse }>(getVaultStub(c.env), '/sync');
  return c.json(res.sync.profile);
});

bitwardenApiRoutes.get('/sync', async (c) => {
  const info = await doJson<{ revision: number; revisionDateMs: number }>(
    getVaultStub(c.env),
    '/revision',
  );
  const etag = `W/"bw-sync-${info.revision}"`;
  if (c.req.header('if-none-match') === etag) {
    return c.body(null, 304, { ETag: etag, 'Cache-Control': 'private, no-cache' });
  }
  const origin = new URL(c.req.url).origin;
  const excludeDomains = c.req.query('excludeDomains') ?? 'false';
  const res = await doJson<{ sync: BwSyncResponse }>(
    getVaultStub(c.env),
    `/sync?origin=${encodeURIComponent(origin)}&excludeDomains=${encodeURIComponent(excludeDomains)}`,
  );
  c.header('ETag', etag);
  c.header('Cache-Control', 'private, no-cache');
  return c.json(res.sync);
});

// Folders
bitwardenApiRoutes.get('/folders', async (c) => {
  const data = await doJson<BwFolderDTO[]>(getVaultStub(c.env), '/folders');
  return c.json({ data, continuationToken: null, object: 'list' });
});

bitwardenApiRoutes.post('/folders', async (c) => {
  const body = await safeJsonObject(c);
  const res = await doJson<{ folder: BwFolderDTO; revision: number }>(
    getVaultStub(c.env),
    '/folders',
    { method: 'POST', body: JSON.stringify(body) },
  );
  await broadcastBwVaultChange(c.env);
  return c.json(res.folder);
});

bitwardenApiRoutes.get('/folders/:id', async (c) => {
  const folder = await doJson<BwFolderDTO>(
    getVaultStub(c.env),
    `/folders/${encodeURIComponent(c.req.param('id'))}`,
  );
  return c.json(folder);
});

bitwardenApiRoutes.put('/folders/:id', async (c) => {
  const body = await safeJsonObject(c);
  const res = await doJson<{ folder: BwFolderDTO; revision: number }>(
    getVaultStub(c.env),
    `/folders/${encodeURIComponent(c.req.param('id'))}`,
    { method: 'PUT', body: JSON.stringify(body) },
  );
  await broadcastBwVaultChange(c.env);
  return c.json(res.folder);
});

bitwardenApiRoutes.delete('/folders/:id', async (c) => {
  await doJson(getVaultStub(c.env), `/folders/${encodeURIComponent(c.req.param('id'))}`, {
    method: 'DELETE',
  });
  await broadcastBwVaultChange(c.env);
  return c.body(null, 200);
});

// Ciphers
bitwardenApiRoutes.get('/ciphers', async (c) => {
  const origin = new URL(c.req.url).origin;
  const res = await doJson<{ data: BwCipherDTO[]; revision: number }>(
    getVaultStub(c.env),
    `/ciphers?origin=${encodeURIComponent(origin)}`,
  );
  return c.json({ data: res.data, continuationToken: null, object: 'list' });
});

bitwardenApiRoutes.post('/ciphers', (c) => createCipher(c));
bitwardenApiRoutes.post('/ciphers/create', (c) => createCipher(c));

bitwardenApiRoutes.get('/ciphers/:id', async (c) => {
  const origin = new URL(c.req.url).origin;
  const cipher = await doJson<BwCipherDTO>(
    getVaultStub(c.env),
    `/ciphers/${encodeURIComponent(c.req.param('id'))}?origin=${encodeURIComponent(origin)}`,
  );
  return c.json(cipher);
});

bitwardenApiRoutes.put('/ciphers/:id', async (c) => {
  const id = c.req.param('id');
  const body = await safeJsonObject(c);
  const origin = new URL(c.req.url).origin;
  const qs = preconditionQuery(c);
  const res = await doJson<{ cipher: BwCipherDTO; revision: number }>(
    getVaultStub(c.env),
    `/ciphers/${encodeURIComponent(id)}${qs}`,
    { method: 'PUT', body: JSON.stringify({ ...body, origin }) },
  );
  await broadcastBwVaultChange(c.env, res.cipher.id);
  return c.json(res.cipher);
});

bitwardenApiRoutes.put('/ciphers/:id/delete', async (c) => {
  const id = c.req.param('id');
  const body = await safeJsonObject(c);
  const qs = preconditionQuery(c);
  const res = await doJson<{
    ok: boolean;
    revision: number;
    affectedIdentityId?: string | null;
    nativeCount?: number | null;
  }>(getVaultStub(c.env), `/ciphers/${encodeURIComponent(id)}/delete${qs}`, {
    method: 'PUT',
    body: JSON.stringify(body),
  });
  if (res.affectedIdentityId && typeof res.nativeCount === 'number') {
    await syncIdentityVaultCount(c.env, res.affectedIdentityId, res.nativeCount);
  }
  await broadcastBwVaultChange(c.env, id);
  return c.body(null, 200);
});

bitwardenApiRoutes.put('/ciphers/:id/restore', async (c) => {
  const id = c.req.param('id');
  const body = await safeJsonObject(c);
  const origin = new URL(c.req.url).origin;
  const qs = preconditionQuery(c);
  const res = await doJson<{
    cipher: BwCipherDTO;
    revision: number;
    affectedIdentityId?: string | null;
    nativeCount?: number | null;
  }>(getVaultStub(c.env), `/ciphers/${encodeURIComponent(id)}/restore${qs}`, {
    method: 'PUT',
    body: JSON.stringify({ ...body, origin }),
  });
  if (res.affectedIdentityId && typeof res.nativeCount === 'number') {
    await syncIdentityVaultCount(c.env, res.affectedIdentityId, res.nativeCount);
  }
  await broadcastBwVaultChange(c.env, id);
  return c.json(res.cipher);
});

bitwardenApiRoutes.delete('/ciphers/:id', async (c) => {
  const id = c.req.param('id');
  const body = await safeJsonObject(c);
  const qs = preconditionQuery(c);
  const result = await doJson<{
    ok: boolean;
    removedR2Keys: string[];
    affectedIdentityId?: string | null;
    nativeCount?: number | null;
  }>(getVaultStub(c.env), `/ciphers/${encodeURIComponent(id)}${qs}`, {
    method: 'DELETE',
    body: JSON.stringify(body),
  });
  for (const r2Key of result.removedR2Keys ?? []) {
    await c.env.MAIL_BUCKET.delete(r2Key).catch(() => undefined);
  }
  if (result.affectedIdentityId && typeof result.nativeCount === 'number') {
    await syncIdentityVaultCount(c.env, result.affectedIdentityId, result.nativeCount);
  }
  await broadcastBwVaultChange(c.env, id);
  return c.body(null, 200);
});

// Encrypted attachments (stored in R2)
bitwardenApiRoutes.post('/ciphers/:id/attachment', async (c) => {
  const cipherId = c.req.param('id');
  if (!isUuid(cipherId)) throw new ApiError(400, 'invalid_cipher_id', 'Cipher id must be a UUID');

  const contentType = c.req.header('content-type') ?? '';
  let fileName: string;
  let key: string | null = null;
  let bytes: ArrayBuffer;

  if (contentType.includes('multipart/form-data')) {
    const form = await c.req.formData();
    const dataField = form.get('data');
    if (!(dataField instanceof File)) {
      throw new ApiError(400, 'invalid_attachment', 'Multipart field "data" is required');
    }
    const rawKey = form.get('key');
    key = typeof rawKey === 'string' && rawKey.length > 0 ? rawKey : null;
    const rawName = form.get('fileName');
    fileName = typeof rawName === 'string' && rawName.length > 0 ? rawName : dataField.name;
    bytes = await dataField.arrayBuffer();
  } else {
    fileName = c.req.header('x-clavis-filename') ?? '';
    key = c.req.header('x-clavis-attachment-key') ?? null;
    bytes = await c.req.arrayBuffer();
  }

  if (bytes.byteLength === 0 || bytes.byteLength > MAX_ATTACHMENT_BYTES) {
    throw new ApiError(400, 'invalid_attachment_size', 'Attachment must be between 1 byte and 10 MB');
  }
  if (!isValidCipherString(fileName)) {
    throw new ApiError(400, 'invalid_filename', 'Attachment fileName must be a CipherString');
  }
  if (key && !isValidCipherString(key)) {
    throw new ApiError(400, 'invalid_key', 'Attachment key must be a CipherString');
  }

  const attachmentId = crypto.randomUUID();
  const r2Key = `bw-attachments/${cipherId}/${attachmentId}`;
  await c.env.MAIL_BUCKET.put(r2Key, bytes, {
    httpMetadata: { contentType: 'application/octet-stream' },
    customMetadata: { cipherId, attachmentId },
  });

  try {
    const origin = new URL(c.req.url).origin;
    const result = await doJson<{ attachment: BwAttachmentDTO; cipher: BwCipherDTO }>(
      getVaultStub(c.env),
      `/ciphers/${encodeURIComponent(cipherId)}/attachments`,
      {
        method: 'POST',
        body: JSON.stringify({ id: attachmentId, fileName, key, size: bytes.byteLength, r2Key, origin }),
      },
    );
    await broadcastBwVaultChange(c.env, cipherId);
    return c.json(result.cipher, 200);
  } catch (error) {
    await c.env.MAIL_BUCKET.delete(r2Key).catch(() => undefined);
    throw error;
  }
});

bitwardenApiRoutes.get('/ciphers/:id/attachment/:attachmentId', async (c) => {
  const cipherId = c.req.param('id');
  const attachmentId = c.req.param('attachmentId');
  const meta = await doJson<{ id: string; r2Key: string; size: number }>(
    getVaultStub(c.env),
    `/ciphers/${encodeURIComponent(cipherId)}/attachments/${encodeURIComponent(attachmentId)}`,
  );
  const obj = await c.env.MAIL_BUCKET.get(meta.r2Key);
  if (!obj) throw new ApiError(404, 'attachment_not_found', 'Encrypted attachment payload missing');
  return new Response(obj.body, {
    headers: {
      'Content-Type': 'application/octet-stream',
      'Cache-Control': 'no-store',
      'X-Content-Type-Options': 'nosniff',
    },
  });
});

bitwardenApiRoutes.delete('/ciphers/:id/attachment/:attachmentId', async (c) => {
  const cipherId = c.req.param('id');
  const attachmentId = c.req.param('attachmentId');
  const res = await doJson<{ ok: boolean; r2Key: string }>(
    getVaultStub(c.env),
    `/ciphers/${encodeURIComponent(cipherId)}/attachments/${encodeURIComponent(attachmentId)}`,
    { method: 'DELETE' },
  );
  await c.env.MAIL_BUCKET.delete(res.r2Key).catch(() => undefined);
  await broadcastBwVaultChange(c.env, cipherId);
  return c.body(null, 200);
});

// Scoped WebSocket + SignalR notifications hub (/notifications/hub)
export const bitwardenNotificationsRoutes = new Hono<AppEnv>();

bitwardenNotificationsRoutes.post('/hub/negotiate', async (c) => {
  const token = extractBitwardenNotificationToken(c);
  if (!token) throw new ApiError(401, 'unauthorized', 'Bitwarden access token is required');
  await verifyBitwardenToken(c.env, token);
  const connectionId = crypto.randomUUID();
  return c.json({
    negotiateVersion: 1,
    connectionId,
    connectionToken: connectionId,
    availableTransports: [{ transport: 'WebSockets', transferFormats: ['Text', 'Binary'] }],
  });
});

bitwardenNotificationsRoutes.get('/hub', async (c) => {
  const token = extractBitwardenNotificationToken(c);
  if (!token) throw new ApiError(401, 'unauthorized', 'Bitwarden access token is required');
  const claims = await verifyBitwardenToken(c.env, token);
  const upgrade = c.req.header('upgrade')?.toLowerCase();
  if (upgrade !== 'websocket') {
    throw new ApiError(426, 'upgrade_required', 'WebSocket upgrade required');
  }
  const qs = new URLSearchParams({
    scope: 'bitwarden',
    sstamp: claims.sstamp,
    exp: String(claims.exp * 1000),
  });
  if (c.req.query('id')) qs.set('protocol', 'signalr');
  return getRealtimeStub(c.env).fetch(
    new Request(`https://clavis.internal/ws?${qs.toString()}`, { headers: c.req.raw.headers }),
  );
});

// ------------------------------------------------------------------ helpers

function extractBitwardenNotificationToken(c: Context<AppEnv>): string | null {
  return c.req.query('access_token') ?? extractBearerToken(c.req.header('authorization'));
}

async function handlePrelogin(c: Context<AppEnv>): Promise<Response> {
  const body = await safeJsonObject(c);
  const res = await doJson<BwPreloginResponse>(getVaultStub(c.env), '/prelogin', {
    method: 'POST',
    body: JSON.stringify({ email: body.email }),
  });
  return c.json(res);
}

async function createCipher(c: Context<AppEnv>): Promise<Response> {
  const body = await safeJsonObject(c);
  // Bitwarden /api/ciphers/create wraps the cipher in `{ cipher: {...} }`
  const payload =
    body.cipher && typeof body.cipher === 'object' && !Array.isArray(body.cipher)
      ? (body.cipher as Record<string, unknown>)
      : body;
  const origin = new URL(c.req.url).origin;
  const res = await doJson<{ cipher: BwCipherDTO; revision: number }>(
    getVaultStub(c.env),
    '/ciphers',
    { method: 'POST', body: JSON.stringify({ ...payload, origin }) },
  );
  await broadcastBwVaultChange(c.env, res.cipher.id);
  return c.json(res.cipher);
}

async function parseTokenParams(c: Context<AppEnv>): Promise<Record<string, string>> {
  const contentType = c.req.header('content-type') ?? '';
  if (contentType.includes('application/x-www-form-urlencoded')) {
    const text = new TextDecoder().decode(await c.req.arrayBuffer());
    const params = new URLSearchParams(text);
    const out: Record<string, string> = {};
    for (const [k, v] of params.entries()) out[k] = v;
    return out;
  }
  const body = await safeJsonObject(c);
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(body)) {
    if (typeof v === 'string') out[k] = v;
  }
  return out;
}

async function verifyBitwardenToken(env: Env, token: string): Promise<BwJwtClaims> {
  try {
    const result = await doJson<{ valid: boolean; claims?: BwJwtClaims }>(
      getVaultStub(env),
      '/verify-token',
      { method: 'POST', body: JSON.stringify({ token }) },
    );
    if (!result.valid || !result.claims) {
      throw new ApiError(401, 'unauthorized', 'Bitwarden token is invalid or expired');
    }
    return result.claims;
  } catch (error) {
    if (error instanceof ApiError) throw error;
    if (error instanceof DOError) {
      throw new ApiError(error.status, error.code, error.message);
    }
    throw new ApiError(401, 'unauthorized', 'Bitwarden token validation failed');
  }
}

function preconditionQuery(c: Context<AppEnv>): string {
  const params = new URLSearchParams();
  const baseRevision = c.req.query('baseRevision');
  const lastKnownRevisionDate =
    c.req.query('lastKnownRevisionDate') ?? c.req.header('x-last-known-revision-date');
  const ifMatch = c.req.header('if-match');
  if (baseRevision) {
    params.set('baseRevision', baseRevision);
  } else if (ifMatch) {
    const cleaned = ifMatch.replace(/^W\//i, '').replace(/^"|"$/g, '').trim();
    if (/^\d+$/.test(cleaned)) {
      params.set('baseRevision', cleaned);
    } else if (cleaned && !lastKnownRevisionDate) {
      params.set('lastKnownRevisionDate', cleaned);
    }
  }
  if (lastKnownRevisionDate) params.set('lastKnownRevisionDate', lastKnownRevisionDate);
  const str = params.toString();
  return str ? `?${str}` : '';
}

async function disconnectBitwardenSockets(env: Env, tag: string, reason: string): Promise<void> {
  try {
    await doJson(getRealtimeStub(env), '/disconnect', {
      method: 'POST',
      body: JSON.stringify({ tag, reason }),
    });
  } catch {
    // Best-effort socket teardown.
  }
}

async function broadcastBwVaultChange(env: Env, itemId?: string): Promise<void> {
  try {
    const info = await doJson<{ revision: number }>(getVaultStub(env), '/revision');
    await broadcastRealtime(env, {
      type: 'vault.changed',
      revision: info.revision,
      scope: 'bitwarden',
      itemId,
    });
  } catch {
    // Best-effort realtime notification.
  }
}
