import { beforeEach, describe, expect, it } from 'vitest';
import type { MailDraftDTO, SecretShareDTO } from '@clavis/shared';
import { getAccountStub, getGatewayStub, getIdentityStub } from '../src/lib/account';
import { createIdentity, env, readJson, resetState, seedOwner } from './helpers';

describe('Wave 3D DO RPC zero-out coverage (identities, domain-settings, shares, mail-drafts)', () => {
  beforeEach(async () => {
    await resetState();
  });

  it('AccountDO & IdentityDO: updateIdentityRpc enforces transitions and matches PATCH fetch()', async () => {
    const { cookie } = await seedOwner({ domain: 'example.com' });
    const account = getAccountStub(env);
    const uninitId = crypto.randomUUID();

    // Missing / blank fail-closed
    expect(await account.updateIdentityRpc('', { label: 'X' })).toEqual({
      ok: false,
      status: 404,
      code: 'identity_not_found',
      error: 'Identity not found',
    });
    expect(await getIdentityStub(env, uninitId).updateIdentityRpc({ status: 'paused' })).toEqual({
      ok: false,
      status: 404,
      code: 'identity_not_found',
      error: 'Identity is not initialized',
    });

    const created = await createIdentity(cookie, 'https://github.com', 'GitHub');
    const idStub = getIdentityStub(env, created.id);

    // Invalid status & blank label fail closed with 400
    expect(
      await account.updateIdentityRpc(created.id, {
        status: 'bogus' as unknown as 'active',
      }),
    ).toMatchObject({ ok: false, status: 400, code: 'invalid_status' });
    expect(await account.updateIdentityRpc(created.id, { label: '   ' })).toMatchObject({
      ok: false,
      status: 400,
      code: 'invalid_label',
    });
    expect(
      await idStub.updateIdentityRpc({ status: 'bogus' as unknown as 'active' }),
    ).toMatchObject({ ok: false, status: 400, code: 'invalid_status' });

    // Valid transition active -> paused -> revoked, then revoked -> active fails closed with 409
    const pausedAcc = await account.updateIdentityRpc(created.id, {
      status: 'paused',
      label: 'GitHub Paused',
      actor: 'owner',
    });
    const pausedLocal = await idStub.updateIdentityRpc({
      status: 'paused',
      label: 'GitHub Paused',
    });
    expect(pausedAcc.ok).toBe(true);
    expect(pausedLocal.ok).toBe(true);
    expect(pausedAcc.identity?.status).toBe('paused');
    expect(pausedLocal.identity?.status).toBe('paused');

    expect((await account.updateIdentityRpc(created.id, { status: 'revoked' })).ok).toBe(true);
    expect((await idStub.updateIdentityRpc({ status: 'revoked' })).ok).toBe(true);

    expect(await account.updateIdentityRpc(created.id, { status: 'active' })).toMatchObject({
      ok: false,
      status: 409,
      code: 'invalid_transition',
    });
    expect(await idStub.updateIdentityRpc({ status: 'active' })).toMatchObject({
      ok: false,
      status: 409,
      code: 'invalid_transition',
    });
    expect(
      (
        await idStub.fetch('https://do/identity', {
          method: 'PATCH',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ status: 'active' }),
        })
      ).status,
    ).toBe(409);
  });

  it('AccountDO: getCustomDomainStateRpc and setCustomDomainStateRpc match /settings/domain and fail closed', async () => {
    await seedOwner({ domain: 'example.com' });
    const account = getAccountStub(env);

    const initRpc = await account.getCustomDomainStateRpc();
    const initFetch = await readJson<typeof initRpc>(await account.fetch('https://do/settings/domain'));
    expect(initRpc).toEqual(initFetch);
    expect(initRpc.customDomain).toBeNull();

    // Invalid hostname fails closed with 400 matching PUT /settings/domain
    const badRpc = await account.setCustomDomainStateRpc({ customDomain: 'not a valid domain!' });
    expect(badRpc.ok).toBe(false);
    expect(badRpc.status).toBe(400);
    expect(badRpc.code).toBe('invalid_custom_domain');
    expect(
      (
        await account.fetch('https://do/settings/domain', {
          method: 'PUT',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ customDomain: 'not a valid domain!' }),
        })
      ).status,
    ).toBe(400);

    // Valid custom domain update & clear parity
    const setRes = await account.setCustomDomainStateRpc({
      customDomain: 'vault.example.com',
      ip: '127.0.0.1',
    });
    expect(setRes.ok).toBe(true);
    expect(setRes.state?.customDomain).toBe('vault.example.com');
    expect(await account.getCustomDomainStateRpc()).toEqual(
      await readJson<typeof initRpc>(await account.fetch('https://do/settings/domain')),
    );

    const clearRes = await account.setCustomDomainStateRpc({
      customDomain: null,
      envDomain: 'env.example.com',
      ip: '127.0.0.1',
    });
    expect(clearRes.ok).toBe(true);
    expect(clearRes.state?.customDomain).toBeNull();
    expect(clearRes.state?.customDomainClearedEnv).toBe('env.example.com');
  });

  it('GatewayDO: secret share RPCs enforce burn-after-reading, revocation, and fetch() parity', async () => {
    const gateway = getGatewayStub(env);

    // Invalid payload / missing id fail closed
    expect(
      await gateway.createShareRpc({
        label: '',
        cryptoVersion: 'clv1:share-aes256gcm',
        envelope: '',
      }),
    ).toMatchObject({ ok: false, status: 400, code: 'invalid_share' });
    expect(await gateway.revokeShareRpc('')).toEqual({ ok: false });
    expect(await gateway.claimShareRpc(crypto.randomUUID())).toMatchObject({
      ok: false,
      status: 404,
      code: 'share_not_found',
    });

    // Burn-after-reading share: create -> list parity -> claim once -> 410 burned on replay
    const created = await gateway.createShareRpc({
      label: 'Burn Once',
      cryptoVersion: 'clv1:share-aes256gcm',
      envelope: 'opaque-ciphertext-envelope',
      burnAfterReading: true,
      expiresInHours: 12,
    });
    expect(created.ok).toBe(true);
    const share = created.share!;

    const listRpc = await gateway.listSharesRpc();
    const listFetch = await readJson<{ items: SecretShareDTO[] }>(await gateway.fetch('https://do/shares'));
    expect(listRpc).toEqual(listFetch);
    expect(listRpc.items.map((s) => s.id)).toContain(share.id);

    const firstClaim = await gateway.claimShareRpc(share.id);
    expect(firstClaim.ok).toBe(true);
    expect(firstClaim.envelope).toBe('opaque-ciphertext-envelope');
    expect(firstClaim.remainingViews).toBe(0);

    // Replay fails closed with 410 across both RPC and fetch()
    expect(await gateway.claimShareRpc(share.id)).toMatchObject({
      ok: false,
      status: 410,
      code: 'share_burned',
    });
    expect(
      (await gateway.fetch(`https://do/shares/${encodeURIComponent(share.id)}/claim`, { method: 'POST' }))
        .status,
    ).toBe(410);

    // Revoked share fails closed with 410 share_revoked
    const second = await gateway.createShareRpc({
      label: 'To Revoke',
      cryptoVersion: 'clv1:share-aes256gcm',
      envelope: 'opaque-2',
      burnAfterReading: false,
      maxViews: 3,
    });
    expect(second.ok).toBe(true);
    expect(await gateway.revokeShareRpc(second.share!.id)).toEqual({ ok: true });
    expect(await gateway.claimShareRpc(second.share!.id)).toMatchObject({
      ok: false,
      status: 410,
      code: 'share_revoked',
    });
  });

  it('GatewayDO: mail draft RPCs cover CRUD, status transitions, fail-closed bounds, and fetch() parity', async () => {
    const gateway = getGatewayStub(env);
    const missingId = crypto.randomUUID();

    expect(
      await gateway.createMailDraftRpc({ identityId: '', toAddress: '', subject: '' }),
    ).toMatchObject({ ok: false, status: 400, code: 'invalid_draft' });
    expect(await gateway.getMailDraftRpc(missingId)).toMatchObject({
      ok: false,
      status: 404,
      code: 'draft_not_found',
    });
    expect(await gateway.updateMailDraftRpc(missingId, { subject: 'x' })).toMatchObject({
      ok: false,
      status: 404,
      code: 'draft_not_found',
    });
    expect(await gateway.deleteMailDraftRpc(missingId)).toMatchObject({
      ok: false,
      status: 404,
      code: 'draft_not_found',
    });
    expect(await gateway.recordMailDraftStatusRpc(missingId, { ok: true })).toMatchObject({
      ok: false,
      status: 404,
      code: 'draft_not_found',
    });

    const created = await gateway.createMailDraftRpc({
      agentId: 'owner-console',
      identityId: crypto.randomUUID(),
      toAddress: 'recipient@example.com',
      subject: 'Initial Subject',
      body: 'Hello draft',
    });
    expect(created.ok).toBe(true);
    const draft = created.draft!;

    // getMailDraftRpc & listMailDraftsRpc parity with fetch()
    const gotRpc = await gateway.getMailDraftRpc(draft.id);
    const gotFetch = await readJson<MailDraftDTO>(
      await gateway.fetch(`https://do/mail-drafts/${encodeURIComponent(draft.id)}`),
    );
    expect(gotRpc.ok).toBe(true);
    expect(gotRpc.draft).toEqual(gotFetch);

    const listRpc = await gateway.listMailDraftsRpc('draft');
    const listFetch = await readJson<{ items: MailDraftDTO[] }>(
      await gateway.fetch('https://do/mail-drafts?status=draft'),
    );
    expect(listRpc).toEqual(listFetch);

    // updateMailDraftRpc + recordMailDraftStatusRpc (error -> sent) + deleteMailDraftRpc
    const upd = await gateway.updateMailDraftRpc(draft.id, { subject: 'Updated Subject' });
    expect(upd.ok).toBe(true);
    expect(upd.draft?.subject).toBe('Updated Subject');

    const failStatus = await gateway.recordMailDraftStatusRpc(draft.id, {
      ok: false,
      error: 'upstream 502',
    });
    expect(failStatus.ok).toBe(true);
    expect(failStatus.draft?.status).toBe('draft');
    expect(failStatus.draft?.sendError).toBe('upstream 502');

    const sentStatus = await gateway.recordMailDraftStatusRpc(draft.id, {
      ok: true,
      sentVia: 'manual',
    });
    expect(sentStatus.ok).toBe(true);
    expect(sentStatus.draft?.status).toBe('sent');
    expect(sentStatus.draft?.sentVia).toBe('manual');
    expect((await gateway.listMailDraftsRpc('sent')).items.map((d) => d.id)).toContain(draft.id);

    expect(await gateway.deleteMailDraftRpc(draft.id)).toEqual({ ok: true });
    expect(await gateway.getMailDraftRpc(draft.id)).toMatchObject({ ok: false, status: 404 });
  });
});
