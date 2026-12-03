import { beforeEach, describe, expect, it, vi } from 'vitest';
import { SELF } from 'cloudflare:test';
import type {
  AddyAliasDTO,
  AliasKeyCreatedDTO,
  IdentityDTO,
  OtpForwardingSettingsDTO,
  SimpleLoginAliasDTO,
  VaultItemDTO,
  VaultSyncDeltaDTO,
} from '@clavis/shared';
import {
  TEST_ORIGIN,
  api,
  buildEmail,
  createIdentity,
  deliverEmail,
  readJson,
  resetState,
  seedOwner,
} from './helpers';

describe('SimpleLogin / Addy.io alias compatibility, alias_gen scope, OTP forwarding & vault delta', () => {
  beforeEach(async () => {
    await resetState();
  });

  it('mints scoped alias_gen keys, generates aliases via SimpleLogin and Addy.io APIs, and blocks access to mail/vault', async () => {
    const { cookie } = await seedOwner({ domain: 'mail.example.com' });

    // Mint an alias_gen key from web console
    const keyRes = await api('/api/v1/alias-keys', {
      method: 'POST',
      cookie,
      body: { label: 'iPhone Bitwarden', expiresInDays: 90 },
    });
    expect(keyRes.status).toBe(201);
    const aliasKey = await readJson<AliasKeyCreatedDTO>(keyRes);
    expect(aliasKey.token.startsWith('clv_ag_')).toBe(true);
    expect(aliasKey.scope).toBe('alias_gen');

    // SimpleLogin compatible endpoint: POST /api/alias/random/new
    const slRes = await SELF.fetch(
      `${TEST_ORIGIN}/api/alias/random/new?hostname=linear.app`,
      {
        method: 'POST',
        headers: {
          authentication: aliasKey.token,
          'content-type': 'application/json',
        },
        body: JSON.stringify({ note: 'Linear workspace' }),
      },
    );
    expect(slRes.status).toBe(201);
    const slAlias = await readJson<SimpleLoginAliasDTO>(slRes);
    expect(slAlias.email.endsWith('@mail.example.com')).toBe(true);
    expect(slAlias.enabled).toBe(true);

    // Addy.io compatible endpoint: POST /api/v1/aliases
    const addyRes = await SELF.fetch(`${TEST_ORIGIN}/api/v1/aliases`, {
      method: 'POST',
      headers: {
        authorization: `Bearer ${aliasKey.token}`,
        'content-type': 'application/json',
      },
      body: JSON.stringify({ domain: 'mail.example.com', description: 'vercel.com account' }),
    });
    expect(addyRes.status).toBe(201);
    const addyPayload = await readJson<{ data: AddyAliasDTO }>(addyRes);
    expect(addyPayload.data.email.endsWith('@mail.example.com')).toBe(true);
    expect(addyPayload.data.active).toBe(true);

    // SimpleLogin list aliases works
    const listRes = await SELF.fetch(`${TEST_ORIGIN}/api/v2/aliases`, {
      method: 'GET',
      headers: { authentication: aliasKey.token },
    });
    expect(listRes.status).toBe(200);
    const listBody = await readJson<{ aliases: SimpleLoginAliasDTO[] }>(listRes);
    expect(listBody.aliases).toHaveLength(2);

    // Security invariant: alias_gen key CANNOT read Clavis identities, mail, vault, or Bitwarden sync
    expect(
      (await api('/api/v1/identities', { bearer: aliasKey.token, origin: null })).status,
    ).toBe(401);
    expect(
      (await api(`/api/v1/mail?identityId=${slAlias.id}`, { bearer: aliasKey.token, origin: null }))
        .status,
    ).toBe(401);
    expect(
      (await api(`/api/v1/vault?identityId=${slAlias.id}`, { bearer: aliasKey.token, origin: null }))
        .status,
    ).toBe(401);
    expect((await api('/api/sync', { bearer: aliasKey.token, origin: null })).status).toBe(401);

    // Revoking the alias_gen key immediately rejects further alias generation
    const revokeRes = await api(`/api/v1/alias-keys/${aliasKey.id}`, {
      method: 'DELETE',
      cookie,
    });
    expect(revokeRes.status).toBe(200);

    const afterRevoke = await SELF.fetch(`${TEST_ORIGIN}/api/alias/random/new`, {
      method: 'POST',
      headers: { authentication: aliasKey.token },
    });
    expect(afterRevoke.status).toBe(401);
  });

  it('supports opt-in OTP forwarding (default OFF) and forwards only verified/dkim high-confidence OTP emails', async () => {
    const { cookie } = await seedOwner({ domain: 'example.com' });
    const identity = await createIdentity(cookie, 'https://github.com', 'GitHub');

    // Default is OFF
    const initialRes = await api('/api/v1/settings/otp-forwarding', { cookie });
    expect(initialRes.status).toBe(200);
    expect(await readJson<OtpForwardingSettingsDTO>(initialRes)).toEqual({
      enabled: false,
      destination: null,
    });

    // Enable OTP forwarding
    const enableRes = await api('/api/v1/settings/otp-forwarding', {
      method: 'PUT',
      cookie,
      body: { enabled: true, destination: 'ios-autofill@icloud.com' },
    });
    expect(enableRes.status).toBe(200);

    // Verified OTP email -> forwarded
    const forwardSpy = vi.fn(async () => undefined);
    const verifiedOtpMsg = Object.assign(
      buildEmail({
        to: identity.alias,
        from: 'noreply@github.com',
        subject: 'Your GitHub verification code is 739201',
        text: 'Enter verification code 739201 to finish signing in.',
      }),
      { forward: forwardSpy },
    );
    await deliverEmail(verifiedOtpMsg);
    expect(forwardSpy).toHaveBeenCalledTimes(1);
    expect(forwardSpy).toHaveBeenCalledWith('ios-autofill@icloud.com');

    // Non-OTP newsletter -> NOT forwarded
    const forwardSpy2 = vi.fn(async () => undefined);
    const newsletterMsg = Object.assign(
      buildEmail({
        to: identity.alias,
        from: 'news@github.com',
        subject: 'Monthly changelog',
        text: 'Here are our product updates for December.',
      }),
      { forward: forwardSpy2 },
    );
    await deliverEmail(newsletterMsg);
    expect(forwardSpy2).not.toHaveBeenCalled();

    // Untrusted/spoofed OTP email (no Cloudflare Auth-Results) -> NOT forwarded
    const forwardSpy3 = vi.fn(async () => undefined);
    const untrustedOtpMsg = Object.assign(
      buildEmail({
        to: identity.alias,
        from: 'noreply@github.com',
        subject: 'Your verification code is 999888',
        text: 'Your code is 999888',
        authenticationResults: null,
      }),
      { forward: forwardSpy3 },
    );
    await deliverEmail(untrustedOtpMsg);
    expect(forwardSpy3).not.toHaveBeenCalled();

    // Unaligned sender domain (evil.com even with SPF/DKIM/DMARC pass) -> NOT forwarded
    const forwardSpy4 = vi.fn(async () => undefined);
    const unalignedOtpMsg = Object.assign(
      buildEmail({
        to: identity.alias,
        from: 'phish@evil.com',
        subject: 'Your verification code is 111222',
        text: 'Enter code 111222 to verify',
      }),
      { forward: forwardSpy4 },
    );
    await deliverEmail(unalignedOtpMsg);
    expect(forwardSpy4).not.toHaveBeenCalled();

    // Partial auth (DKIM pass, SPF fail) -> NOT forwarded
    const forwardSpy5 = vi.fn(async () => undefined);
    const partialAuthOtpMsg = Object.assign(
      buildEmail({
        to: identity.alias,
        from: 'noreply@github.com',
        subject: 'Your GitHub verification code is 333444',
        text: 'Enter code 333444',
        authenticationResults: 'mx.cloudflare.net; spf=fail; dkim=pass; dmarc=fail',
      }),
      { forward: forwardSpy5 },
    );
    await deliverEmail(partialAuthOtpMsg);
    expect(forwardSpy5).not.toHaveBeenCalled();
  });

  it('tracks vault item revisions, enforces optimistic concurrency, serves ETag 304 and incremental /vault/delta with tombstones', async () => {
    const { cookie } = await seedOwner({ domain: 'example.com', vault: true });
    const identity = await createIdentity(cookie, 'https://linear.app', 'Linear');
    const itemId = crypto.randomUUID();
    const blob1 = {
      v: 1,
      alg: 'AES-256-GCM',
      iv: 'AAAAAAAAAAAAAAAA',
      ciphertext: 'AAAAAAAAAAAAAAAAAAAAAAAA',
      aadVersion: 2,
    };
    const blob2 = {
      v: 1,
      alg: 'AES-256-GCM',
      iv: 'BBBBBBBBBBBBBBBB',
      ciphertext: 'BBBBBBBBBBBBBBBBBBBBBBBB',
      aadVersion: 2,
    };

    // Create item -> revision 1
    const createRes = await api('/api/v1/vault', {
      method: 'POST',
      cookie,
      body: { identityId: identity.id, id: itemId, kind: 'password', blob: blob1 },
    });
    expect(createRes.status).toBe(201);
    const created = await readJson<{ item: VaultItemDTO; count: number }>(createRes);
    expect(created.item.revision).toBe(1);
    expect(created.item.blob.aadVersion).toBe(2);

    // List returns ETag; conditional request returns 304
    const list1 = await api(`/api/v1/vault?identityId=${identity.id}`, { cookie });
    expect(list1.status).toBe(200);
    const etag = list1.headers.get('etag');
    expect(etag).toBeTruthy();

    const list304 = await api(`/api/v1/vault?identityId=${identity.id}`, {
      cookie,
      headers: { 'if-none-match': etag! },
    });
    expect(list304.status).toBe(304);

    // Update with wrong baseRevision -> 409 revision_conflict
    const conflict = await api(`/api/v1/vault/${itemId}`, {
      method: 'PATCH',
      cookie,
      body: { identityId: identity.id, blob: blob2, baseRevision: 99 },
    });
    expect(conflict.status).toBe(409);

    // Update with matching baseRevision -> succeeds and increments revision
    const updatedRes = await api(`/api/v1/vault/${itemId}`, {
      method: 'PATCH',
      cookie,
      body: { identityId: identity.id, blob: blob2, baseRevision: created.item.revision },
    });
    expect(updatedRes.status).toBe(200);
    const updated = await readJson<{ item: VaultItemDTO }>(updatedRes);
    expect(updated.item.revision).toBeGreaterThan(created.item.revision);

    // Delta since rev 1 returns updated item
    const delta1Res = await api(
      `/api/v1/vault/delta?identityId=${identity.id}&since=${created.item.revision}`,
      { cookie },
    );
    expect(delta1Res.status).toBe(200);
    const delta1 = await readJson<VaultSyncDeltaDTO>(delta1Res);
    expect(delta1.items.map((i) => i.id)).toEqual([itemId]);
    expect(delta1.deletedIds).toEqual([]);

    // Delete without baseRevision is rejected fail-closed with 409
    const noRevDel = await api(`/api/v1/vault/${itemId}?identityId=${identity.id}`, {
      method: 'DELETE',
      cookie,
    });
    expect(noRevDel.status).toBe(409);

    // Delete with matching baseRevision records tombstone in delta
    const delRes = await api(
      `/api/v1/vault/${itemId}?identityId=${identity.id}&baseRevision=${updated.item.revision}`,
      {
        method: 'DELETE',
        cookie,
      },
    );
    expect(delRes.status).toBe(200);

    const delta2Res = await api(
      `/api/v1/vault/delta?identityId=${identity.id}&since=${updated.item.revision}`,
      { cookie },
    );
    expect(delta2Res.status).toBe(200);
    const delta2 = await readJson<VaultSyncDeltaDTO>(delta2Res);
    expect(delta2.items).toEqual([]);
    expect(delta2.deletedIds).toEqual([itemId]);
  });

  it('registers and removes Web Push subscriptions', async () => {
    const { cookie } = await seedOwner();
    const saveRes = await api('/api/v1/settings/push/subscriptions', {
      method: 'POST',
      cookie,
      body: {
        endpoint: 'https://web.push.apple.com/QABCD1234567890',
        keys: {
          p256dh: 'BNcRdreALRFXTkOOUHK1EtK2wtaz5Ry4YfYCA_0QTpQtUbVlUls0VJXg7A8u-Ts1XbjhazAkj7I99e8QcYP7DkM',
          auth: 'tBHItJI5svbpez7KI4CCXg',
        },
      },
    });
    expect(saveRes.status).toBe(201);
    const saved = await readJson<{ id: string; endpointHost: string }>(saveRes);
    expect(saved.endpointHost).toBe('web.push.apple.com');

    const listRes = await api('/api/v1/settings/push/subscriptions', { cookie });
    expect(listRes.status).toBe(200);
    const listed = await readJson<{ items: Array<{ id: string }> }>(listRes);
    expect(listed.items).toHaveLength(1);

    const delRes = await api(`/api/v1/settings/push/subscriptions/${saved.id}`, {
      method: 'DELETE',
      cookie,
    });
    expect(delRes.status).toBe(200);
  });
});
