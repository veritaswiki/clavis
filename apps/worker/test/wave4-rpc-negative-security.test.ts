import { beforeEach, describe, expect, it } from 'vitest';
import type { InboundMailRecord } from '../src/email/types';
import {
  getAccountStub,
  getGatewayStub,
  getIdentityStub,
  getRealtimeStub,
  getVaultStub,
} from '../src/lib/account';
import { api, createIdentity, env, resetState, seedOwner } from './helpers';

function makeInboundMail(
  identityId: string,
  overrides: Partial<InboundMailRecord> = {},
): InboundMailRecord {
  const id = overrides.id ?? crypto.randomUUID();
  return {
    id,
    identityId,
    messageIdHash: overrides.messageIdHash ?? `msg-hash-${id}`,
    rfcMessageId: `<${id}@github.com>`,
    fromName: 'Sender',
    fromAddress: 'noreply@github.com',
    replyTo: null,
    toAddress: 'alias@example.com',
    subject: 'Security Notice',
    receivedAt: new Date().toISOString(),
    auth: {
      present: true,
      trusted: true,
      authservId: 'mx.cloudflare.net',
      spf: 'pass',
      spfDomain: 'github.com',
      dkim: 'pass',
      dkimDomain: 'github.com',
      dmarc: 'pass',
      dmarcDomain: 'github.com',
      untrustedHeaderCount: 0,
      raw: null,
    },
    trust: 'verified',
    senderAlignment: 'aligned',
    otpCode: '123456',
    otpConfidence: 95,
    links: [],
    attachments: [],
    r2Key: `mail/${identityId}/${id}.eml`,
    imagesKey: null,
    size: 128,
    snippet: 'Code 123456',
    hasHtml: false,
    textBody: 'Your code is 123456',
    ...overrides,
  };
}

describe('Wave 4 DO RPC negative security, replay, malformed payload, and cross-boundary contracts', () => {
  beforeEach(async () => {
    await resetState();
  });

  it('enforces unauthorized tenant/session, token, and revocation boundaries fail-closed across DOs', async () => {
    const { cookie } = await seedOwner({ domain: 'example.com' });
    const account = getAccountStub(env);
    const gateway = getGatewayStub(env);
    const vault = getVaultStub(env);
    const realtime = getRealtimeStub(env);

    // 1. AccountDO.validateSessionRpc: empty, forged, null, and revoked sessions fail closed
    expect(await account.validateSessionRpc('')).toMatchObject({ valid: false });
    expect(await account.validateSessionRpc('forged-session-token-000')).toMatchObject({
      valid: false,
    });
    expect(await account.validateSessionRpc(null as unknown as string)).toMatchObject({
      valid: false,
    });

    const sessionToken = cookie.split('=').slice(1).join('=');
    expect(await account.validateSessionRpc(sessionToken)).toMatchObject({ valid: true });

    const logoutRes = await api('/api/v1/auth/logout', { method: 'POST', cookie });
    expect(logoutRes.status).toBe(200);
    expect(await account.validateSessionRpc(sessionToken)).toMatchObject({ valid: false });

    // 2. AccountDO.validateAliasKeyRpc: forged and revoked alias keys fail closed
    expect(await account.validateAliasKeyRpc('')).toMatchObject({ valid: false });
    expect(await account.validateAliasKeyRpc('clv_ag_forged_key')).toMatchObject({ valid: false });
    const createdKey = await account.createAliasKeyRpc({ label: 'Wave4 Temp Key' });
    expect(await account.validateAliasKeyRpc(createdKey.token)).toMatchObject({ valid: true });
    expect(await account.revokeAliasKeyRpc(createdKey.id)).toMatchObject({ ok: true });
    expect(await account.validateAliasKeyRpc(createdKey.token)).toMatchObject({ valid: false });

    // 3. GatewayDO.authenticateTokenRpc: empty, forged, and non-string tokens fail closed
    expect(await gateway.authenticateTokenRpc('')).toMatchObject({ valid: false });
    expect(await gateway.authenticateTokenRpc('clv_agent_forged_token')).toMatchObject({
      valid: false,
    });
    expect(await gateway.authenticateTokenRpc(null as unknown as string)).toMatchObject({
      valid: false,
    });

    // 4. VaultDO.verifyTokenRpc: forged/empty tokens fail closed, revokeBitwardenSessionsRpc succeeds
    expect(await vault.verifyTokenRpc('')).toMatchObject({ valid: false });
    expect(await vault.verifyTokenRpc('forged.jwt.token')).toMatchObject({ valid: false });
    expect(await vault.verifyTokenRpc(null as unknown as string)).toMatchObject({ valid: false });
    expect(await vault.revokeBitwardenSessionsRpc()).toMatchObject({ ok: true });

    // 5. RealtimeDO.disconnectTagRpc: blank/non-string tags fail closed
    expect(await realtime.disconnectTagRpc('')).toEqual({ ok: false, closed: 0 });
    expect(await realtime.disconnectTagRpc('   ')).toEqual({ ok: false, closed: 0 });
    expect(await realtime.disconnectTagRpc(null as unknown as string)).toEqual({
      ok: false,
      closed: 0,
    });
  });

  it('enforces single-use replay protection, burn-after-reading, and idempotency fingerprint-poisoning immunity', async () => {
    const { cookie } = await seedOwner({ domain: 'example.com' });
    const account = getAccountStub(env);
    const gateway = getGatewayStub(env);

    // 1. AccountDO realtime ticket: single-use consumption (replay MUST fail closed)
    const { ticket } = await account.createRealtimeTicketRpc();
    expect(await account.consumeRealtimeTicketRpc(ticket)).toEqual({ ok: true });
    expect(await account.consumeRealtimeTicketRpc(ticket)).toEqual({ ok: false });
    expect(await account.consumeRealtimeTicketRpc('forged-ticket')).toEqual({ ok: false });
    expect(await account.consumeRealtimeTicketRpc('')).toEqual({ ok: false });

    // 2. AccountDO owner auth proof: malformed/forged proofs fail closed without throwing
    expect(await account.consumeOwnerAuthProofRpc(null as never)).toEqual({ valid: false });
    expect(
      await account.consumeOwnerAuthProofRpc({
        credentialId: 'cred-1',
        expiresAt: new Date(Date.now() + 60_000).toISOString(),
        jti: 'forged-jti',
        sig: 'forged-sig',
      }),
    ).toEqual({ valid: false });

    // 3. AccountDO idempotency store: in_flight, replay, fingerprint mismatch, AND cross-fingerprint complete poisoning regression
    expect(await account.beginIdempotencyRpc({ key: '', fingerprint: 'fp-a' })).toMatchObject({
      ok: false,
    });
    expect(await account.beginIdempotencyRpc(null as never)).toMatchObject({ ok: false });

    const acq = await account.beginIdempotencyRpc({ key: 'idem-w4-1', fingerprint: 'fp-a' });
    expect(acq).toEqual({ ok: true, state: 'acquired' });
    expect(await account.beginIdempotencyRpc({ key: 'idem-w4-1', fingerprint: 'fp-a' })).toEqual({
      ok: true,
      state: 'in_flight',
    });

    // Regression (Bug #2): mismatched fingerprint MUST NOT overwrite or complete an in_flight key owned by fp-a
    expect(
      await account.completeIdempotencyRpc({
        key: 'idem-w4-1',
        fingerprint: 'fp-evil',
        responseStatus: 200,
        responseBody: '{"poisoned":true}',
      }),
    ).toEqual({ ok: false });

    // Original owner completes cleanly
    expect(
      await account.completeIdempotencyRpc({
        key: 'idem-w4-1',
        fingerprint: 'fp-a',
        responseStatus: 201,
        responseBody: '{"id":"legit"}',
      }),
    ).toEqual({ ok: true });

    // Regression (Bug #2): mismatched fingerprint MUST NOT poison an already-completed key either
    expect(
      await account.completeIdempotencyRpc({
        key: 'idem-w4-1',
        fingerprint: 'fp-evil',
        responseStatus: 200,
        responseBody: '{"poisoned":true}',
      }),
    ).toEqual({ ok: false });

    // Same fingerprint replays intact original body; different fingerprint gets fingerprint_mismatch
    expect(
      await account.beginIdempotencyRpc({ key: 'idem-w4-1', fingerprint: 'fp-a' }),
    ).toMatchObject({
      ok: true,
      state: 'replay',
      responseStatus: 201,
      responseBody: '{"id":"legit"}',
    });
    expect(await account.beginIdempotencyRpc({ key: 'idem-w4-1', fingerprint: 'fp-b' })).toEqual({
      ok: true,
      state: 'fingerprint_mismatch',
    });

    // Abort rejects blank keys fail-closed and cleans up in_flight keys
    expect(await account.abortIdempotencyRpc('')).toEqual({ ok: false });
    expect(
      await account.beginIdempotencyRpc({ key: 'idem-w4-abort', fingerprint: 'fp-x' }),
    ).toEqual({
      ok: true,
      state: 'acquired',
    });
    expect(await account.abortIdempotencyRpc('idem-w4-abort')).toEqual({ ok: true });
    expect(
      await account.beginIdempotencyRpc({ key: 'idem-w4-abort', fingerprint: 'fp-y' }),
    ).toEqual({
      ok: true,
      state: 'acquired',
    });

    // 4. GatewayDO burn-after-reading share: claim once succeeds, replay returns 410 share_burned; revoked returns 410 share_revoked
    const shareRes = await gateway.createShareRpc({
      label: 'One-Time Secret',
      cryptoVersion: 'clv2:pq-hybrid-mlkem768',
      envelope: 'ciphertext-blob-once',
      burnAfterReading: true,
    });
    expect(shareRes.ok).toBe(true);
    const shareId = shareRes.share!.id;
    const firstClaim = await gateway.claimShareRpc(shareId);
    expect(firstClaim).toMatchObject({
      ok: true,
      envelope: 'ciphertext-blob-once',
      remainingViews: 0,
    });
    const replayClaim = await gateway.claimShareRpc(shareId);
    expect(replayClaim).toMatchObject({ ok: false, status: 410, code: 'share_burned' });

    const revShare = await gateway.createShareRpc({
      label: 'Revoked Secret',
      cryptoVersion: 'clv1:share-aes256gcm',
      envelope: 'ciphertext-revoked',
      burnAfterReading: false,
      maxViews: 5,
    });
    expect(await gateway.revokeShareRpc(revShare.share!.id)).toEqual({ ok: true });
    expect(await gateway.claimShareRpc(revShare.share!.id)).toMatchObject({
      ok: false,
      status: 410,
      code: 'share_revoked',
    });

    // 5. IdentityDO.insertMailRpc: duplicate messageIdHash replay deduplicates idempotently
    const identity = await createIdentity(cookie, 'https://github.com', 'Replay Mail Alias');
    const idStub = getIdentityStub(env, identity.id);
    const msg = makeInboundMail(identity.id, { messageIdHash: 'dup-hash-w4' });
    const firstInsert = await idStub.insertMailRpc(msg);
    expect(firstInsert).toMatchObject({ ok: true, duplicate: false });
    const replayInsert = await idStub.insertMailRpc({ ...msg, id: crypto.randomUUID() });
    expect(replayInsert).toMatchObject({ ok: true, duplicate: true });
    const listAfter = await idStub.listMailRpc();
    expect(listAfter.items).toHaveLength(1);
  });

  it('fails closed on malformed/non-object payloads across all 5 DOs without unhandled isolate exceptions', async () => {
    const { cookie } = await seedOwner({ domain: 'example.com' });
    const account = getAccountStub(env);
    const gateway = getGatewayStub(env);
    const vault = getVaultStub(env);
    const realtime = getRealtimeStub(env);
    const identity = await createIdentity(cookie, 'https://stripe.com', 'Malformed Test');
    const idStub = getIdentityStub(env, identity.id);

    // 1. VaultDO regression (Bug #1): non-object JSON payloads fail closed cleanly
    for (const badJson of ['null', '[]', '123', '"string"', '{broken', null as unknown as string]) {
      expect(await vault.configureBitwardenRpc(badJson)).toMatchObject({
        ok: false,
        status: 400,
        code: 'invalid_json',
      });
      expect(await vault.rotateBitwardenRpc(badJson)).toMatchObject({
        ok: false,
        status: 400,
        code: 'invalid_json',
      });
    }

    // 2. AccountDO malformed payloads
    expect(await account.setFeatureFlagsRpc(null as never)).toMatchObject({
      ok: false,
      status: 400,
    });
    expect(
      await account.setCustomDomainStateRpc({ customDomain: 'https://evil.test/../../x' }),
    ).toMatchObject({
      ok: false,
      status: 400,
    });
    expect(await account.setMailRetentionRpc({ retentionDays: -1 })).toMatchObject({
      ok: false,
      status: 400,
    });
    expect(await account.setMailRetentionRpc({ retentionDays: 99999 })).toMatchObject({
      ok: false,
      status: 400,
    });
    expect(await account.setMailRetentionRpc({ retentionDays: 1.5 })).toMatchObject({
      ok: false,
      status: 400,
    });
    expect(
      await account.savePushSubscriptionRpc({
        endpoint: 'http://127.0.0.1/ssrf',
        p256dh: 'bad',
        auth: 'bad',
      }),
    ).toMatchObject({ ok: false, status: 400 });
    expect(
      await account.updateIdentityRpc('nonexistent-id', { status: 'bogus' as never }),
    ).toMatchObject({
      ok: false,
    });
    expect(await account.resolveAliasRpc('', '')).toMatchObject({ identity: null });
    expect(await account.recordAuditRpc(null as never)).toMatchObject({ ok: false });

    // 3. GatewayDO malformed payloads
    expect(await gateway.authorizeAndUnwrapRpc(null as never)).toMatchObject({
      authorized: false,
      status: 400,
    });
    expect(await gateway.ownerUnwrapRpc(null as never)).toMatchObject({
      authorized: false,
      status: 404,
      code: 'credential_not_found',
    });
    expect(await gateway.ownerUnwrapRpc({ credentialId: 'nonexistent-cred' })).toMatchObject({
      authorized: false,
      status: 404,
      code: 'credential_not_found',
    });
    expect(
      await gateway.createShareRpc({
        label: '',
        cryptoVersion: 'clv99:bogus' as never,
        envelope: '',
      }),
    ).toMatchObject({ ok: false, status: 400, code: 'invalid_share' });
    expect(await gateway.createMailDraftRpc(null as never)).toMatchObject({
      ok: false,
      status: 400,
    });
    expect(await gateway.updateMailDraftRpc('missing-draft', null as never)).toMatchObject({
      ok: false,
      status: 404,
    });
    expect(await gateway.deleteMailDraftRpc('')).toMatchObject({ ok: false, status: 404 });
    expect(await gateway.recordExecutionRpc(null as never)).toMatchObject({ ok: false });

    // 4. IdentityDO malformed & incomplete payloads (Bug #3 regression: missing NOT NULL columns fail closed 400)
    expect(await idStub.insertMailRpc(null as never)).toMatchObject({
      ok: false,
      status: 400,
      code: 'invalid_mail',
    });
    expect(
      await idStub.insertMailRpc({
        id: crypto.randomUUID(),
        identityId: identity.id,
        messageIdHash: 'incomplete-mail-hash',
        auth: {
          present: true,
          trusted: true,
          authservId: null,
          spf: 'pass',
          spfDomain: null,
          dkim: 'pass',
          dkimDomain: null,
          dmarc: 'pass',
          dmarcDomain: null,
          untrustedHeaderCount: 0,
          raw: null,
        },
      } as unknown as InboundMailRecord),
    ).toMatchObject({ ok: false, status: 400, code: 'invalid_mail' });
    expect(await idStub.updateIdentityRpc({ status: 'bogus' as never })).toMatchObject({
      ok: false,
      status: 400,
      code: 'invalid_status',
    });
    expect(await idStub.getMailRpc('nonexistent-mail-id')).toMatchObject({
      ok: false,
      status: 404,
    });
    expect(await idStub.markReadRpc('nonexistent-mail-id')).toMatchObject({
      ok: false,
      status: 404,
    });

    // 5. RealtimeDO malformed payloads
    expect(await realtime.broadcastRpc(null as never)).toEqual({
      ok: false,
      websockets: 0,
      sse: 0,
    });
    expect(await realtime.broadcastRpc({ type: '   ' } as never)).toEqual({
      ok: false,
      websockets: 0,
      sse: 0,
    });
  });

  it('enforces cross-identity mail isolation, terminal alias revocation, and narrow-scope gateway refusal', async () => {
    const { cookie } = await seedOwner({ domain: 'example.com' });
    const identityA = await createIdentity(cookie, 'https://alpha.example', 'Alpha');
    const identityB = await createIdentity(cookie, 'https://beta.example', 'Beta');
    const stubA = getIdentityStub(env, identityA.id);
    const stubB = getIdentityStub(env, identityB.id);

    // 1. Cross-identity injection: inserting a message tagged for B into A MUST fail closed
    const spoofedForA = makeInboundMail(identityB.id, { subject: 'Cross-Tenant Spoof' });
    expect(await stubA.insertMailRpc(spoofedForA)).toMatchObject({ ok: false, status: 400 });
    expect((await stubA.listMailRpc()).items).toHaveLength(0);

    // 2. Mail stored in B is completely inaccessible from A
    const legitForB = makeInboundMail(identityB.id, { subject: 'Beta Private OTP' });
    expect(await stubB.insertMailRpc(legitForB)).toMatchObject({ ok: true, duplicate: false });
    expect(await stubA.getMailRpc(legitForB.id)).toMatchObject({ ok: false, status: 404 });
    expect(await stubA.markReadRpc(legitForB.id)).toMatchObject({ ok: false, status: 404 });
    expect(await stubB.getMailRpc(legitForB.id)).toMatchObject({ ok: true });

    // 3. Terminal alias revocation cannot be resurrected via updateIdentityRpc
    expect(await stubA.updateIdentityRpc({ status: 'revoked' })).toMatchObject({ ok: true });
    expect(await stubA.updateIdentityRpc({ status: 'active' })).toMatchObject({
      ok: false,
      status: 409,
      code: 'invalid_transition',
    });
    expect(await stubA.updateIdentityRpc({ status: 'paused' })).toMatchObject({
      ok: false,
      status: 409,
      code: 'invalid_transition',
    });

    // 4. GatewayDO narrow-scope / unauthorized capability refusal never leaks secret material
    const gateway = getGatewayStub(env);
    const refusal = await gateway.authorizeAndUnwrapRpc({
      principal: {
        kind: 'capability',
        id: 'untrusted-cap',
        name: 'Untrusted Capability',
        status: 'connected',
        defaultTier: 'off',
        expiresAt: new Date(Date.now() + 60_000).toISOString(),
        killedAt: null,
        credentialIds: [],
        allowedTools: ['mail.list'],
      },
      toolName: 'http.request',
      credentialId: 'missing-or-unowned-cred',
      httpMethod: 'POST',
      targetUrl: 'https://api.example.com/admin',
      actionSummary: 'Attempt unauthorized POST',
    });
    expect(refusal.authorized).toBe(false);
    expect(refusal.secretValue).toBeUndefined();
  });
});
