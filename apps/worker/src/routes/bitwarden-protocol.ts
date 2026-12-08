import { Hono, type Context, type MiddlewareHandler } from 'hono';
import {
  isValidCipherString,
  type BwAttachmentDTO,
  type BwCipherDTO,
  type BwFolderDTO,
  type BwPreloginResponse,
  type BwSyncResponse,
  type BwTokenResponse,
} from '@clavis/shared';
import type { AppEnv } from '../env';
import { getRealtimeStub, getVaultStub, requestIp } from '../lib/account';
import {
  broadcastBwVaultChange,
  extractBitwardenNotificationToken,
  preconditionQuery,
  verifyBitwardenToken,
} from '../lib/bitwarden-http';
import { DOError, doRpc, doRpcJson, doUpgrade } from '../lib/do';
import { syncIdentityVaultCount } from '../lib/effects';
import { ApiError, extractBearerToken, safeJsonObject } from '../lib/http';
import { isUuid } from '../lib/ids';
import { deleteR2KeysBatch } from '../lib/mail-ops';
import { bwAttachmentR2Key } from '../lib/r2-keys';
import { parseOAuthFormOrJson, readBoundedRequestBytes } from '../lib/validate';

const MAX_ATTACHMENT_BYTES = 10 * 1024 * 1024;
const MAX_MULTIPART_OVERHEAD_BYTES = 256 * 1024;

export const bitwardenIdentityRoutes = new Hono<AppEnv>();

bitwardenIdentityRoutes.post('/accounts/prelogin', (c) => handlePrelogin(c));

bitwardenIdentityRoutes.post('/connect/token', async (c) => {
  const params = await parseOAuthFormOrJson(c);
  try {
    const payload = await doRpcJson<BwTokenResponse>('vault.bwIssueToken', () =>
      getVaultStub(c.env).bwIssueTokenRpc(
        JSON.stringify({
          grantType: params.grant_type ?? params.grantType,
          username: params.username,
          password: params.password,
          refreshToken: params.refresh_token ?? params.refreshToken,
          deviceIdentifier: params.deviceIdentifier ?? params.device_identifier,
          deviceName: params.deviceName ?? params.device_name,
          ip: requestIp(c),
        }),
      ),
    );
    c.header('Cache-Control', 'no-store');
    c.header('Pragma', 'no-cache');
    return c.json(payload);
  } catch (error) {
    if (error instanceof DOError) {
      const message = error.message || 'Invalid username or master password';
      return c.json(
        {
          error: error.code === 'rate_limited' ? 'too_many_requests' : 'invalid_grant',
          error_description: message,
          ErrorModel: { Message: message, Object: 'error' },
        },
        error.status as 400 | 401 | 429,
      );
    }
    throw error;
  }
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
  const info = await doRpc('vault.getRevision', () => getVaultStub(c.env).getRevisionRpc());
  if (!info) throw new DOError(404, 'vault_not_configured', 'Vault not configured');
  return c.json(info.revisionDateMs);
});

bitwardenApiRoutes.get('/accounts/profile', async (c) => {
  const res = await doRpcJson<{ sync: BwSyncResponse }>('vault.bwSync', () => getVaultStub(c.env).bwSyncRpc());
  return c.json(res.sync.profile);
});

bitwardenApiRoutes.get('/sync', async (c) => {
  const info = await doRpc('vault.getRevision', () => getVaultStub(c.env).getRevisionRpc());
  if (!info) throw new DOError(404, 'vault_not_configured', 'Vault not configured');
  const etag = `W/"bw-sync-${info.revision}"`;
  if (c.req.header('if-none-match') === etag) {
    return c.body(null, 304, { ETag: etag, 'Cache-Control': 'private, no-cache' });
  }
  const origin = new URL(c.req.url).origin;
  const excludeDomains = c.req.query('excludeDomains') ?? 'false';
  const res = await doRpcJson<{ sync: BwSyncResponse }>('vault.bwSync', () =>
    getVaultStub(c.env).bwSyncRpc(
      `origin=${encodeURIComponent(origin)}&excludeDomains=${encodeURIComponent(excludeDomains)}`,
    ),
  );
  c.header('ETag', etag);
  c.header('Cache-Control', 'private, no-cache');
  return c.json(res.sync);
});

bitwardenApiRoutes.get('/folders', async (c) => {
  const data = await doRpcJson<BwFolderDTO[]>('vault.bwListFolders', () => getVaultStub(c.env).bwListFoldersRpc());
  return c.json({ data, continuationToken: null, object: 'list' });
});

bitwardenApiRoutes.post('/folders', async (c) => {
  const body = await safeJsonObject(c);
  const res = await doRpcJson<{ folder: BwFolderDTO; revision: number }>(
    'vault.bwCreateFolder',
    () => getVaultStub(c.env).bwCreateFolderRpc(JSON.stringify(body)),
  );
  await broadcastBwVaultChange(c.env);
  return c.json(res.folder);
});

bitwardenApiRoutes.get('/folders/:id', async (c) => {
  const folder = await doRpcJson<BwFolderDTO>('vault.bwGetFolder', () =>
    getVaultStub(c.env).bwGetFolderRpc(c.req.param('id')),
  );
  return c.json(folder);
});

bitwardenApiRoutes.put('/folders/:id', async (c) => {
  const body = await safeJsonObject(c);
  const res = await doRpcJson<{ folder: BwFolderDTO; revision: number }>(
    'vault.bwUpdateFolder',
    () => getVaultStub(c.env).bwUpdateFolderRpc(c.req.param('id'), JSON.stringify(body)),
  );
  await broadcastBwVaultChange(c.env);
  return c.json(res.folder);
});

bitwardenApiRoutes.delete('/folders/:id', async (c) => {
  await doRpcJson('vault.bwDeleteFolder', () => getVaultStub(c.env).bwDeleteFolderRpc(c.req.param('id')));
  await broadcastBwVaultChange(c.env);
  return c.body(null, 200);
});

bitwardenApiRoutes.get('/ciphers', async (c) => {
  const origin = new URL(c.req.url).origin;
  const res = await doRpcJson<{ data: BwCipherDTO[]; revision: number }>(
    'vault.bwListCiphers',
    () => getVaultStub(c.env).bwListCiphersRpc(origin),
  );
  return c.json({ data: res.data, continuationToken: null, object: 'list' });
});

bitwardenApiRoutes.post('/ciphers', (c) => createCipher(c));
bitwardenApiRoutes.post('/ciphers/create', (c) => createCipher(c));

bitwardenApiRoutes.get('/ciphers/:id', async (c) => {
  const origin = new URL(c.req.url).origin;
  const cipher = await doRpcJson<BwCipherDTO>('vault.bwGetCipher', () =>
    getVaultStub(c.env).bwGetCipherRpc(c.req.param('id'), origin),
  );
  return c.json(cipher);
});

bitwardenApiRoutes.put('/ciphers/:id', async (c) => {
  const id = c.req.param('id');
  const body = await safeJsonObject(c);
  const origin = new URL(c.req.url).origin;
  const qs = preconditionQuery(c);
  const res = await doRpcJson<{ cipher: BwCipherDTO; revision: number }>(
    'vault.bwUpdateCipher',
    () => getVaultStub(c.env).bwUpdateCipherRpc(id, qs, JSON.stringify({ ...body, origin })),
  );
  await broadcastBwVaultChange(c.env, res.cipher.id);
  return c.json(res.cipher);
});

bitwardenApiRoutes.put('/ciphers/:id/delete', async (c) => {
  const id = c.req.param('id');
  const body = await safeJsonObject(c);
  const qs = preconditionQuery(c);
  const res = await doRpcJson<{
    ok: boolean;
    revision: number;
    affectedIdentityId?: string | null;
    nativeCount?: number | null;
  }>('vault.bwSoftDeleteCipher', () =>
    getVaultStub(c.env).bwSoftDeleteCipherRpc(id, qs, JSON.stringify(body)),
  );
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
  const res = await doRpcJson<{
    cipher: BwCipherDTO;
    revision: number;
    affectedIdentityId?: string | null;
    nativeCount?: number | null;
  }>('vault.bwRestoreCipher', () =>
    getVaultStub(c.env).bwRestoreCipherRpc(id, qs, JSON.stringify({ ...body, origin })),
  );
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
  const result = await doRpcJson<{
    ok: boolean;
    removedR2Keys: string[];
    affectedIdentityId?: string | null;
    nativeCount?: number | null;
  }>('vault.bwHardDeleteCipher', () =>
    getVaultStub(c.env).bwHardDeleteCipherRpc(id, qs, JSON.stringify(body)),
  );
  if (c.env.MAIL_BUCKET && (result.removedR2Keys?.length ?? 0) > 0) {
    await deleteR2KeysBatch(c.env.MAIL_BUCKET, result.removedR2Keys!);
  }
  if (result.affectedIdentityId && typeof result.nativeCount === 'number') {
    await syncIdentityVaultCount(c.env, result.affectedIdentityId, result.nativeCount);
  }
  await broadcastBwVaultChange(c.env, id);
  return c.body(null, 200);
});

bitwardenApiRoutes.post('/ciphers/:id/attachment', async (c) => {
  const bucket = c.env.MAIL_BUCKET;
  if (!bucket) {
    throw new ApiError(
      503,
      'r2_not_configured',
      'Encrypted vault attachments require an R2 bucket (MAIL_BUCKET binding). Deploy with --r2-bucket or add r2_buckets to wrangler.jsonc.',
    );
  }
  const cipherId = c.req.param('id');
  if (!isUuid(cipherId)) throw new ApiError(400, 'invalid_cipher_id', 'Cipher id must be a UUID');

  const contentType = c.req.header('content-type') ?? '';
  let fileName: string;
  let key: string | null = null;
  let bytes: ArrayBuffer;

  if (contentType.includes('multipart/form-data')) {
    const contentLengthHeader = c.req.header('content-length');
    if (contentLengthHeader !== undefined) {
      const parsedLength = Number(contentLengthHeader.trim());
      if (
        Number.isFinite(parsedLength) &&
        Number.isInteger(parsedLength) &&
        parsedLength > MAX_ATTACHMENT_BYTES + MAX_MULTIPART_OVERHEAD_BYTES
      ) {
        await c.req.raw.body?.cancel().catch(() => undefined);
        throw new ApiError(400, 'invalid_attachment_size', 'Attachment must be between 1 byte and 10 MB');
      }
    }
    const form = await c.req.formData();
    const dataField = form.get('data');
    if (!(dataField instanceof File)) {
      throw new ApiError(400, 'invalid_attachment', 'Multipart field "data" is required');
    }
    if (dataField.size === 0 || dataField.size > MAX_ATTACHMENT_BYTES) {
      throw new ApiError(400, 'invalid_attachment_size', 'Attachment must be between 1 byte and 10 MB');
    }
    const rawKey = form.get('key');
    key = typeof rawKey === 'string' && rawKey.length > 0 ? rawKey : null;
    const rawName = form.get('fileName');
    fileName = typeof rawName === 'string' && rawName.length > 0 ? rawName : dataField.name;
    bytes = await dataField.arrayBuffer();
  } else {
    fileName = c.req.header('x-clavis-filename') ?? '';
    key = c.req.header('x-clavis-attachment-key') ?? null;
    const { bytes: rawBytes, exceeded } = await readBoundedRequestBytes(c.req.raw, MAX_ATTACHMENT_BYTES);
    if (exceeded || rawBytes.byteLength === 0) {
      throw new ApiError(400, 'invalid_attachment_size', 'Attachment must be between 1 byte and 10 MB');
    }
    bytes = rawBytes.buffer as ArrayBuffer;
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
  const r2Key = bwAttachmentR2Key(cipherId, attachmentId);
  await bucket.put(r2Key, bytes, {
    httpMetadata: { contentType: 'application/octet-stream' },
    customMetadata: { cipherId, attachmentId },
  });

  try {
    const origin = new URL(c.req.url).origin;
    const result = await doRpcJson<{ attachment: BwAttachmentDTO; cipher: BwCipherDTO }>(
      'vault.bwAddAttachment',
      () =>
        getVaultStub(c.env).bwAddAttachmentRpc(
          cipherId,
          JSON.stringify({ id: attachmentId, fileName, key, size: bytes.byteLength, r2Key, origin }),
        ),
    );
    await broadcastBwVaultChange(c.env, cipherId);
    return c.json(result.cipher, 200);
  } catch (error) {
    await bucket.delete(r2Key).catch(() => undefined);
    throw error;
  }
});

bitwardenApiRoutes.get('/ciphers/:id/attachment/:attachmentId', async (c) => {
  const bucket = c.env.MAIL_BUCKET;
  if (!bucket) {
    throw new ApiError(
      503,
      'r2_not_configured',
      'Encrypted vault attachments require an R2 bucket (MAIL_BUCKET binding). Deploy with --r2-bucket or add r2_buckets to wrangler.jsonc.',
    );
  }
  const cipherId = c.req.param('id');
  const attachmentId = c.req.param('attachmentId');
  if (!isUuid(cipherId)) throw new ApiError(400, 'invalid_cipher_id', 'Cipher id must be a UUID');
  if (!isUuid(attachmentId)) {
    throw new ApiError(400, 'invalid_attachment_id', 'Attachment id must be a UUID');
  }
  const meta = await doRpcJson<{ id: string; r2Key: string; size: number }>(
    'vault.bwGetAttachment',
    () => getVaultStub(c.env).bwGetAttachmentRpc(cipherId, attachmentId),
  );
  const obj = await bucket.get(meta.r2Key);
  if (!obj) throw new ApiError(404, 'attachment_not_found', 'Encrypted attachment payload missing');
  return new Response(obj.body, {
    headers: {
      'Content-Type': 'application/octet-stream',
      'Content-Length': String(obj.size),
      'Cache-Control': 'no-store',
      'X-Content-Type-Options': 'nosniff',
    },
  });
});

bitwardenApiRoutes.delete('/ciphers/:id/attachment/:attachmentId', async (c) => {
  const cipherId = c.req.param('id');
  const attachmentId = c.req.param('attachmentId');
  if (!isUuid(cipherId)) throw new ApiError(400, 'invalid_cipher_id', 'Cipher id must be a UUID');
  if (!isUuid(attachmentId)) {
    throw new ApiError(400, 'invalid_attachment_id', 'Attachment id must be a UUID');
  }
  const res = await doRpcJson<{ ok: boolean; r2Key: string }>(
    'vault.bwDeleteAttachment',
    () => getVaultStub(c.env).bwDeleteAttachmentRpc(cipherId, attachmentId),
  );
  if (c.env.MAIL_BUCKET) {
    await c.env.MAIL_BUCKET.delete(res.r2Key).catch(() => undefined);
  }
  await broadcastBwVaultChange(c.env, cipherId);
  return c.body(null, 200);
});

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
  return doUpgrade(getRealtimeStub(c.env), `/ws?${qs.toString()}`, c.req.raw.headers);
});

async function handlePrelogin(c: Context<AppEnv>): Promise<Response> {
  const body = await safeJsonObject(c);
  const res = await doRpcJson<BwPreloginResponse>('vault.bwPrelogin', () =>
    getVaultStub(c.env).bwPreloginRpc(JSON.stringify({ email: body.email })),
  );
  return c.json(res);
}

async function createCipher(c: Context<AppEnv>): Promise<Response> {
  const body = await safeJsonObject(c);
  const payload =
    body.cipher && typeof body.cipher === 'object' && !Array.isArray(body.cipher)
      ? (body.cipher as Record<string, unknown>)
      : body;
  const origin = new URL(c.req.url).origin;
  const res = await doRpcJson<{ cipher: BwCipherDTO; revision: number }>(
    'vault.bwCreateCipher',
    () => getVaultStub(c.env).bwCreateCipherRpc(JSON.stringify({ ...payload, origin })),
  );
  await broadcastBwVaultChange(c.env, res.cipher.id);
  return c.json(res.cipher);
}
