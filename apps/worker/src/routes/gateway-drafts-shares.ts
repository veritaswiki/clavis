import { Hono } from 'hono';
import type {
  MailDraftDTO,
  SecretShareDTO,
  SecretSharePublicDTO,
} from '@clavis/shared';
import type { AppEnv } from '../env';
import { getAccountStub, getGatewayStub } from '../lib/account';
import { DOError, doDelete, doJson, doPatch, doPost, doRpc } from '../lib/do';
import {
  createMailDraftSchema,
  createShareSchema,
  sendMailDraftSchema,
  updateMailDraftSchema,
} from '../lib/gateway-schemas';
import { buildDraftEml, sendMailDraft } from '../lib/mail-send';
import { parseJson, parseOptionalJson } from '../lib/validate';
import { requireAuth, requireWeb } from '../middleware';

/**
 * Human E2E Encrypted Shares & AI/Owner Mail Drafts (CRUD, `.eml` export, zero-plaintext send).
 */
export const gatewayDraftsSharesRoutes = new Hono<AppEnv>();

// Human E2E Encrypted Shares (owner management)
gatewayDraftsSharesRoutes.get('/shares', requireAuth, requireWeb, async (c) => {
  const data = await doJson<{ items: SecretShareDTO[] }>(getGatewayStub(c.env), '/shares');
  return c.json(data);
});

gatewayDraftsSharesRoutes.post('/shares', requireAuth, requireWeb, async (c) => {
  const body = await parseJson(c, createShareSchema);
  const created = await doPost<SecretShareDTO>(getGatewayStub(c.env), '/shares', body);
  return c.json(created, 201);
});

gatewayDraftsSharesRoutes.delete('/shares/:id', requireAuth, requireWeb, async (c) => {
  await doDelete(getGatewayStub(c.env), `/shares/${encodeURIComponent(c.req.param('id'))}`);
  return c.json({ ok: true });
});

// Mail Drafts (AI-authored via mail.draft + Owner Console management & zero-plaintext sending)
gatewayDraftsSharesRoutes.get('/mail-drafts', requireAuth, requireWeb, async (c) => {
  const status = c.req.query('status');
  const q = status ? `?status=${encodeURIComponent(status)}` : '';
  const data = await doJson<{ items: MailDraftDTO[] }>(getGatewayStub(c.env), `/mail-drafts${q}`);
  return c.json(data);
});

gatewayDraftsSharesRoutes.post('/mail-drafts', requireAuth, requireWeb, async (c) => {
  const body = await parseJson(c, createMailDraftSchema);
  const identity = await doRpc('account.getIdentity', () =>
    getAccountStub(c.env).getIdentityRpc(body.identityId),
  );
  if (!identity) throw new DOError(404, 'identity_not_found', 'Identity not found');
  const created = await doPost<MailDraftDTO>(getGatewayStub(c.env), '/mail-drafts', {
    ...body,
    agentId: 'owner-console',
  });
  return c.json(created, 201);
});

gatewayDraftsSharesRoutes.patch('/mail-drafts/:id', requireAuth, requireWeb, async (c) => {
  const body = await parseJson(c, updateMailDraftSchema);
  if (body.identityId) {
    const identity = await doRpc('account.getIdentity', () =>
      getAccountStub(c.env).getIdentityRpc(body.identityId!),
    );
    if (!identity) throw new DOError(404, 'identity_not_found', 'Identity not found');
  }
  const updated = await doPatch<MailDraftDTO>(
    getGatewayStub(c.env),
    `/mail-drafts/${encodeURIComponent(c.req.param('id'))}`,
    body,
  );
  return c.json(updated);
});

gatewayDraftsSharesRoutes.delete('/mail-drafts/:id', requireAuth, requireWeb, async (c) => {
  await doDelete(getGatewayStub(c.env), `/mail-drafts/${encodeURIComponent(c.req.param('id'))}`);
  return c.json({ ok: true });
});

gatewayDraftsSharesRoutes.get('/mail-drafts/:id/eml', requireAuth, requireWeb, async (c) => {
  const draft = await doJson<MailDraftDTO>(
    getGatewayStub(c.env),
    `/mail-drafts/${encodeURIComponent(c.req.param('id'))}`,
  );
  const identity = await doRpc('account.getIdentity', () =>
    getAccountStub(c.env).getIdentityRpc(draft.identityId),
  );
  if (!identity) throw new DOError(404, 'identity_not_found', 'Identity not found');
  const eml = buildDraftEml(identity.alias, draft);
  return new Response(eml, {
    headers: {
      'Content-Type': 'message/rfc822; charset=utf-8',
      'Content-Disposition': `attachment; filename="clavis-draft-${draft.id}.eml"`,
      'Cache-Control': 'no-store',
    },
  });
});

gatewayDraftsSharesRoutes.post('/mail-drafts/:id/send', requireAuth, requireWeb, async (c) => {
  const body = await parseOptionalJson(c, sendMailDraftSchema, {
    fallbackMessage: 'Invalid send request',
  });
  const out = await sendMailDraft(c.env, {
    draftId: c.req.param('id'),
    credentialId: body.credentialId,
    markSentManually: body.markSentManually,
  });
  if (!out.ok) {
    return c.json(
      {
        ok: false,
        error: out.error,
        ...(out.errorCode ? { errorCode: out.errorCode } : {}),
        draft: out.draft,
        provider: out.provider,
        ...(out.fallbackFrom ? { fallbackFrom: out.fallbackFrom, fallbackReason: out.fallbackReason } : {}),
      },
      out.status as 400,
    );
  }
  return c.json({
    ok: true,
    draft: out.draft,
    provider: out.provider,
    ...(out.messageId ? { messageId: out.messageId } : {}),
    ...(out.fallbackFrom ? { fallbackFrom: out.fallbackFrom, fallbackReason: out.fallbackReason } : {}),
  });
});

// Public E2E Share Claim route (recipient never sends decryption key to server)
export const publicShareRoutes = new Hono<AppEnv>();

publicShareRoutes.post('/:id/claim', async (c) => {
  const claimed = await doPost<SecretSharePublicDTO>(
    getGatewayStub(c.env),
    `/shares/${encodeURIComponent(c.req.param('id'))}/claim`,
  );
  return c.json(claimed);
});
