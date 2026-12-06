import { Hono } from 'hono';
import type { SecretSharePublicDTO } from '@clavis/shared';
import type { AppEnv } from '../env';
import { getAccountStub, getGatewayStub } from '../lib/account';
import { DOError, doRpc } from '../lib/do';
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
  const data = await doRpc('gateway.listShares', () => getGatewayStub(c.env).listSharesRpc());
  return c.json(data);
});

gatewayDraftsSharesRoutes.post('/shares', requireAuth, requireWeb, async (c) => {
  const body = await parseJson(c, createShareSchema);
  const res = await doRpc('gateway.createShare', () =>
    getGatewayStub(c.env).createShareRpc({
      label: body.label,
      cryptoVersion: body.cryptoVersion,
      envelope: body.envelope,
      senderPublicKeyJwkJson: body.senderPublicKeyJwk ? JSON.stringify(body.senderPublicKeyJwk) : null,
      burnAfterReading: body.burnAfterReading,
      maxViews: body.maxViews,
      expiresInHours: body.expiresInHours,
    }),
  );
  if (!res.ok || !res.share) {
    throw new DOError(res.status ?? 400, res.code ?? 'invalid_share', res.error ?? 'Invalid secret share payload');
  }
  return c.json(res.share, 201);
});

gatewayDraftsSharesRoutes.delete('/shares/:id', requireAuth, requireWeb, async (c) => {
  const shareId = c.req.param('id');
  await doRpc('gateway.revokeShare', () => getGatewayStub(c.env).revokeShareRpc(shareId));
  return c.json({ ok: true });
});

// Mail Drafts (AI-authored via mail.draft + Owner Console management & zero-plaintext sending)
gatewayDraftsSharesRoutes.get('/mail-drafts', requireAuth, requireWeb, async (c) => {
  const status = c.req.query('status') ?? null;
  const data = await doRpc('gateway.listMailDrafts', () =>
    getGatewayStub(c.env).listMailDraftsRpc(status),
  );
  return c.json(data);
});

gatewayDraftsSharesRoutes.post('/mail-drafts', requireAuth, requireWeb, async (c) => {
  const body = await parseJson(c, createMailDraftSchema);
  const identity = await doRpc('account.getIdentity', () =>
    getAccountStub(c.env).getIdentityRpc(body.identityId),
  );
  if (!identity) throw new DOError(404, 'identity_not_found', 'Identity not found');
  const res = await doRpc('gateway.createMailDraft', () =>
    getGatewayStub(c.env).createMailDraftRpc({
      ...body,
      agentId: 'owner-console',
    }),
  );
  if (!res.ok || !res.draft) {
    throw new DOError(res.status ?? 400, res.code ?? 'invalid_draft', res.error ?? 'Failed to create mail draft');
  }
  return c.json(res.draft, 201);
});

gatewayDraftsSharesRoutes.patch('/mail-drafts/:id', requireAuth, requireWeb, async (c) => {
  const body = await parseJson(c, updateMailDraftSchema);
  if (body.identityId) {
    const identity = await doRpc('account.getIdentity', () =>
      getAccountStub(c.env).getIdentityRpc(body.identityId!),
    );
    if (!identity) throw new DOError(404, 'identity_not_found', 'Identity not found');
  }
  const draftId = c.req.param('id');
  const res = await doRpc('gateway.updateMailDraft', () =>
    getGatewayStub(c.env).updateMailDraftRpc(draftId, body),
  );
  if (!res.ok || !res.draft) {
    throw new DOError(res.status ?? 404, res.code ?? 'draft_not_found', res.error ?? 'Mail draft not found');
  }
  return c.json(res.draft);
});

gatewayDraftsSharesRoutes.delete('/mail-drafts/:id', requireAuth, requireWeb, async (c) => {
  const draftId = c.req.param('id');
  const res = await doRpc('gateway.deleteMailDraft', () =>
    getGatewayStub(c.env).deleteMailDraftRpc(draftId),
  );
  if (!res.ok) {
    throw new DOError(res.status ?? 404, res.code ?? 'draft_not_found', res.error ?? 'Mail draft not found');
  }
  return c.json({ ok: true });
});

gatewayDraftsSharesRoutes.get('/mail-drafts/:id/eml', requireAuth, requireWeb, async (c) => {
  const draftId = c.req.param('id');
  const draftRes = await doRpc('gateway.getMailDraft', () =>
    getGatewayStub(c.env).getMailDraftRpc(draftId),
  );
  if (!draftRes.ok || !draftRes.draft) {
    throw new DOError(draftRes.status ?? 404, draftRes.code ?? 'draft_not_found', draftRes.error ?? 'Mail draft not found');
  }
  const draft = draftRes.draft;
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
  const shareId = c.req.param('id');
  const res = await doRpc('gateway.claimShare', () =>
    getGatewayStub(c.env).claimShareRpc(shareId),
  );
  if (!res.ok) {
    throw new DOError(
      res.status ?? 404,
      res.code ?? 'share_not_found',
      res.error ?? 'Encrypted share not found',
    );
  }
  const claimed: SecretSharePublicDTO = {
    id: res.id!,
    label: res.label!,
    cryptoVersion: res.cryptoVersion!,
    envelope: res.envelope!,
    senderPublicKeyJwk: res.senderPublicKeyJwkJson
      ? (JSON.parse(res.senderPublicKeyJwkJson) as JsonWebKey)
      : null,
    burnAfterReading: Boolean(res.burnAfterReading),
    remainingViews: res.remainingViews ?? 0,
    expiresAt: res.expiresAt!,
  };
  return c.json(claimed);
});
