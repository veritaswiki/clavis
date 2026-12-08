import { Hono } from 'hono';
import {
  MAX_RAW_EMAIL_BYTES,
  type MailAttachmentDTO,
  type MailDetailDTO,
} from '@clavis/shared';
import type { AppEnv } from '../env';
import {
  buildContentDisposition,
  isInlinePreviewableMime,
  parseAttachmentsFromRawEmail,
} from '../email/attachments';
import { getIdentityStub, requestIp, requireIdentity } from '../lib/account';
import { DOError, doRpc } from '../lib/do';
import { ApiError, safeJsonObject } from '../lib/http';
import { isUuid } from '../lib/ids';
import { deleteIdentityMail, setIdentityMailArchived } from '../lib/mail-ops';
import { mailR2Keys } from '../lib/r2-keys';
import { requireAuth, requireWeb } from '../middleware';

const MAX_HTML_BODY_BYTES = 5 * 1024 * 1024;
const MAX_ATTACHMENT_INDEX = 256;

const mail = new Hono<AppEnv>();

mail.use('*', requireAuth);

mail.get('/', async (c) => {
  const identityId = requireIdentityId(c);
  await requireIdentity(c, identityId);
  const limit = c.req.query('limit');
  const cursor = c.req.query('cursor');
  const view = c.req.query('view');
  const page = await doRpc('identity.listMail', () =>
    getIdentityStub(c.env, identityId).listMailRpc({
      limit: limit ?? null,
      cursor: cursor ?? null,
      view: view === 'inbox' || view === 'archived' || view === 'all' ? view : null,
    }),
  );
  return c.json(page);
});

mail.get('/latest-otp', async (c) => {
  const identityId = requireIdentityId(c);
  await requireIdentity(c, identityId);
  const message = await doRpc('identity.latestOtp', () =>
    getIdentityStub(c.env, identityId).latestOtpRpc(),
  );
  return c.json({ message });
});

mail.get('/:id/body', async (c) => {
  const identityId = requireIdentityId(c);
  await requireIdentity(c, identityId);
  const detail = await getMailDetail(c.env, identityId, c.req.param('id'));
  const images = c.req.query('images') === '1' || c.req.query('images') === 'true';
  if (!detail.hasHtml || !c.env.MAIL_BUCKET) {
    return c.json({ html: null, text: detail.textBody, imagesBlocked: !images });
  }
  const key = images && detail.imagesKey ? detail.imagesKey : detail.htmlKey;
  if (!key) return c.json({ html: null, text: detail.textBody, imagesBlocked: !images });
  const object = await c.env.MAIL_BUCKET.get(key);
  if (!object) throw new ApiError(404, 'mail_body_missing', 'The stored message body is unavailable');
  if (object.size > MAX_HTML_BODY_BYTES) {
    await object.body?.cancel?.().catch(() => undefined);
    throw new ApiError(413, 'mail_body_too_large', 'Stored message body exceeds size limit');
  }
  return c.json({
    html: await object.text(),
    text: detail.textBody,
    imagesBlocked: !images || !detail.imagesKey,
  });
});

mail.get('/:id/raw', async (c) => {
  const identityId = requireIdentityId(c);
  await requireIdentity(c, identityId);
  if (!c.env.MAIL_BUCKET) {
    throw new ApiError(
      503,
      'r2_not_configured',
      'Raw email archival requires an R2 bucket (MAIL_BUCKET binding). Deploy with --r2-bucket or add r2_buckets to wrangler.jsonc.',
    );
  }
  const detail = await getMailDetail(c.env, identityId, c.req.param('id'));
  const object = await c.env.MAIL_BUCKET.get(detail.r2Key);
  if (!object) throw new ApiError(404, 'mail_raw_missing', 'The raw message is unavailable');
  return new Response(object.body, {
    headers: {
      'Content-Type': 'message/rfc822',
      'Content-Length': String(object.size),
      'Content-Disposition': `attachment; filename="clavis-${detail.id}.eml"`,
      'X-Content-Type-Options': 'nosniff',
      'Cache-Control': 'no-store',
    },
  });
});

mail.get('/:id/attachments/:index', async (c) => {
  const identityId = requireIdentityId(c);
  await requireIdentity(c, identityId);
  if (!c.env.MAIL_BUCKET) {
    throw new ApiError(
      503,
      'r2_not_configured',
      'Email attachment downloads require an R2 bucket (MAIL_BUCKET binding). Deploy with --r2-bucket or add r2_buckets to wrangler.jsonc.',
    );
  }
  const rawIndex = c.req.param('index');
  const index = /^\d+$/.test(rawIndex) ? Number(rawIndex) : Number.NaN;
  if (!Number.isSafeInteger(index) || index > MAX_ATTACHMENT_INDEX) {
    throw new ApiError(400, 'invalid_attachment_index', 'Attachment index must be a non-negative integer');
  }
  const detail = await getMailDetail(c.env, identityId, c.req.param('id'));
  const object = await c.env.MAIL_BUCKET.get(detail.r2Key);
  if (!object) throw new ApiError(404, 'mail_raw_missing', 'The raw message is unavailable');
  if (object.size > MAX_RAW_EMAIL_BYTES) {
    await object.body?.cancel?.().catch(() => undefined);
    throw new ApiError(413, 'mail_raw_too_large', 'Stored raw message exceeds size limit');
  }

  const parsed = await parseAttachmentsFromRawEmail(await object.arrayBuffer());
  const found = parsed[index];
  if (!found) {
    throw new ApiError(404, 'attachment_not_found', 'Attachment not found');
  }

  const wantsInline = c.req.query('inline') === '1' || c.req.query('inline') === 'true';
  const safeInline = wantsInline && isInlinePreviewableMime(found.meta.mimeType);
  const contentType = safeInline
    ? found.meta.mimeType === 'text/plain'
      ? 'text/plain; charset=utf-8'
      : found.meta.mimeType
    : 'application/octet-stream';

  return new Response(found.content as unknown as BodyInit, {
    headers: {
      'Content-Type': contentType,
      'Content-Length': String(found.content.byteLength),
      'Content-Disposition': buildContentDisposition(
        safeInline ? 'inline' : 'attachment',
        found.meta.filename,
      ),
      'X-Content-Type-Options': 'nosniff',
      'Content-Security-Policy': "default-src 'none'; sandbox",
      'Cache-Control': 'no-store',
    },
  });
});

mail.get('/:id', async (c) => {
  const identityId = requireIdentityId(c);
  await requireIdentity(c, identityId);
  const {
    htmlKey: _htmlKey,
    imagesKey: _imagesKey,
    r2Key,
    attachmentsIndexed,
    ...detail
  } = await getMailDetail(c.env, identityId, c.req.param('id'));

  let attachments: MailAttachmentDTO[] = detail.attachments ?? [];
  if (!attachmentsIndexed && attachments.length === 0 && c.env.MAIL_BUCKET) {
    const object = await c.env.MAIL_BUCKET.get(r2Key);
    if (object) {
      if (object.size > MAX_RAW_EMAIL_BYTES) {
        await object.body?.cancel?.().catch(() => undefined);
      } else {
        const parsed = await parseAttachmentsFromRawEmail(await object.arrayBuffer());
        attachments = parsed.map((item) => item.meta);
      }
    }
  }

  return c.json({
    ...detail,
    attachments,
    attachmentCount: attachments.length,
  });
});

mail.post('/:id/read', async (c) => {
  const identityId = requireIdentityId(c);
  await requireIdentity(c, identityId);
  const messageId = requireMessageId(c.req.param('id'));
  const result = await doRpc('identity.markRead', () =>
    getIdentityStub(c.env, identityId).markReadRpc(messageId),
  );
  if (!result.ok || !result.message) {
    throw new DOError(
      result.status ?? 404,
      result.code ?? 'mail_not_found',
      result.error ?? 'Message not found',
    );
  }
  return c.json(result.message);
});

mail.post('/:id/archive', async (c) => {
  const identityId = requireIdentityId(c);
  await requireIdentity(c, identityId);
  const messageId = requireMessageId(c.req.param('id'));
  const raw = (await safeJsonObject(c)) as { archived?: unknown };
  const archived = raw.archived === false ? false : true;
  const auth = c.get('auth');
  const summary = await setIdentityMailArchived(c.env, {
    identityId,
    messageId,
    archived,
    actor: auth.scope === 'extension' ? `extension:${auth.tokenId}` : 'owner',
    ip: requestIp(c),
  });
  return c.json(summary);
});

mail.delete('/:id', requireWeb, async (c) => {
  const identityId = requireIdentityId(c);
  await requireIdentity(c, identityId);
  const messageId = requireMessageId(c.req.param('id'));
  const deleted = await deleteIdentityMail(c.env, {
    identityId,
    messageId,
    actor: 'owner',
    ip: requestIp(c),
  });
  return c.json(deleted);
});

function requireIdentityId(c: Parameters<typeof requireIdentity>[0]): string {
  const identityId = c.req.query('identityId');
  if (!identityId) throw new ApiError(400, 'identity_required', 'identityId query parameter is required');
  return identityId;
}

function requireMessageId(messageId: string): string {
  if (!isUuid(messageId)) {
    throw new ApiError(400, 'invalid_message_id', 'Message id is invalid');
  }
  return messageId;
}

async function getMailDetail(
  env: AppEnv['Bindings'],
  identityId: string,
  messageId: string,
): Promise<
  MailDetailDTO & {
    htmlKey: string | null;
    imagesKey: string | null;
    r2Key: string;
    attachmentsIndexed: boolean;
  }
> {
  const validId = requireMessageId(messageId);
  const res = await doRpc('identity.getMail', () =>
    getIdentityStub(env, identityId).getMailRpc(validId),
  );
  if (!res.ok || !res.detail) {
    throw new DOError(
      res.status ?? 404,
      res.code ?? 'mail_not_found',
      res.error ?? 'Message not found',
    );
  }
  const detail = res.detail;
  const keys = mailR2Keys(identityId, validId);
  return {
    ...detail,
    attachmentsIndexed: detail.attachmentsIndexed !== false,
    htmlKey: detail.hasHtml ? keys.html : null,
    imagesKey: detail.hasHtml ? keys.imagesHtml : null,
    r2Key: keys.raw,
  };
}

export default mail;
