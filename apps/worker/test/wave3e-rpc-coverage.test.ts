import { beforeEach, describe, expect, it } from 'vitest';
import {
  BW_KDF_ARGON2ID,
  bytesToBase64Url,
  type AuditLedgerChainStatusDTO,
  type BitwardenKeyMaterialDTO,
  type BitwardenStatusDTO,
  type MailRetentionSettingsDTO,
  type PushSubscriptionSummaryDTO,
} from '@clavis/shared';
import { getAccountStub, getGatewayStub, getVaultStub } from '../src/lib/account';
import { TEST_EMAIL, env, readJson, resetState, seedOwner } from './helpers';

const BW_KEY =
  '2.AAAAAAAAAAAAAAAAAAAAAA==|BBBBBBBBBBBBBBBBBBBBBB==|CCCCCCCCCCCCCCCCCCCCCC==';
const BW_HASH = 'dGVzdC1tYXN0ZXItcGFzc3dvcmQtaGFzaC12YWx1ZQ==';

function makeValidPushKeys(): { p256dh: string; auth: string } {
  const p256 = new Uint8Array(65);
  p256[0] = 0x04;
  p256[1] = 0x11;
  p256[64] = 0x22;
  const auth = new Uint8Array(16).fill(0x33);
  return { p256dh: bytesToBase64Url(p256), auth: bytesToBase64Url(auth) };
}

describe('Wave 3E DO RPC zero-out coverage (security, webpush, alias-compat, bitwarden-admin)', () => {
  beforeEach(async () => {
    await resetState();
  });

  it('AccountDO & GatewayDO: security summary, feature flags, audit verify, and checkpoint signing match fetch()', async () => {
    await seedOwner({ domain: 'example.com' });
    const account = getAccountStub(env);
    const gateway = getGatewayStub(env);

    // Security summaries parity
    const accSecRpc = await account.getSecuritySummaryRpc();
    const accSecFetch = await readJson<typeof accSecRpc>(
      await account.fetch('https://do/security/summary'),
    );
    expect(accSecRpc).toEqual(accSecFetch);
    expect(accSecRpc.activeSessions).toBeGreaterThanOrEqual(1);

    const gwSecRpc = await gateway.getSecuritySummaryRpc();
    const gwSecFetch = await readJson<typeof gwSecRpc>(
      await gateway.fetch('https://do/security/summary'),
    );
    expect(gwSecRpc).toEqual(gwSecFetch);

    // Feature flags fail-closed & update parity
    expect(
      await account.setFeatureFlagsRpc(
        null as unknown as Parameters<typeof account.setFeatureFlagsRpc>[0],
      ),
    ).toMatchObject({ ok: false, status: 400, code: 'invalid_flags' });

    const setFlags = await account.setFeatureFlagsRpc({
      overrides: { chaos_fault_injection: false },
      replace: true,
    });
    expect(setFlags.ok).toBe(true);
    expect(await account.getFeatureFlagsRpc()).toEqual(
      await readJson<{ overrides: Record<string, unknown> }>(await account.fetch('https://do/flags')),
    );

    // Audit ledger verification parity (AccountDO & GatewayDO)
    const accLedgerRpc = await account.verifyAuditLedgerRpc();
    const accLedgerFetch = await readJson<AuditLedgerChainStatusDTO>(
      await account.fetch('https://do/audit/verify'),
    );
    expect(accLedgerRpc).toEqual(accLedgerFetch);
    expect(accLedgerRpc.ok).toBe(true);

    const gwLedgerRpc = await gateway.verifyAuditLedgerRpc();
    const gwLedgerFetch = await readJson<AuditLedgerChainStatusDTO>(
      await gateway.fetch('https://do/audit/verify'),
    );
    expect(gwLedgerRpc).toEqual(gwLedgerFetch);
    expect(gwLedgerRpc.ok).toBe(true);

    // signAuditCheckpointRpc fail-closed on malformed payload + valid signing
    expect(
      await account.signAuditCheckpointRpc(
        null as unknown as Parameters<typeof account.signAuditCheckpointRpc>[0],
      ),
    ).toMatchObject({ ok: false, status: 400, code: 'invalid_checkpoint' });

    const signed = await account.signAuditCheckpointRpc({
      issuedAt: '2026-06-03T12:00:00.000Z',
      accountHeadSeq: accLedgerRpc.headSeq,
      accountHeadHash: accLedgerRpc.headHash,
      accountChainedEntries: accLedgerRpc.chainedEntries,
      gatewayHeadSeq: gwLedgerRpc.headSeq,
      gatewayHeadHash: gwLedgerRpc.headHash,
      gatewayChainedEntries: gwLedgerRpc.chainedEntries,
    });
    expect(signed.ok).toBe(true);
    expect(signed.verified).toBe(true);
    expect(signed.signature).toBeTruthy();
    expect(signed.publicKey).toBeTruthy();
  });

  it('AccountDO: VAPID, push subscriptions, alias keys, OTP forwarding, and mail retention RPCs fail closed and match fetch()', async () => {
    await seedOwner({ domain: 'example.com' });
    const account = getAccountStub(env);

    // VAPID auto-provisioning parity
    const vapidPubRpc = await account.getVapidPublicRpc('https://clavis.test');
    const vapidIntRpc = await account.getVapidInternalRpc('https://clavis.test');
    expect(vapidPubRpc.publicKey).toBe(vapidIntRpc.publicKey);
    expect(vapidIntRpc.privateKey.length).toBeGreaterThan(20);
    const vapidPubFetch = await readJson<typeof vapidPubRpc>(
      await account.fetch('https://do/push/vapid?origin=https%3A%2F%2Fclavis.test'),
    );
    expect(vapidPubRpc).toEqual(vapidPubFetch);

    // Push subscription fail-closed + save/list/delivery/delete parity
    expect(
      await account.savePushSubscriptionRpc({
        endpoint: 'http://127.0.0.1/push',
        p256dh: 'bad',
        auth: 'bad',
      }),
    ).toMatchObject({ ok: false, status: 400, code: 'invalid_subscription' });

    const keys = makeValidPushKeys();
    const saved = await account.savePushSubscriptionRpc({
      endpoint: 'https://fcm.googleapis.com/fcm/send/rpc-test-sub-1',
      p256dh: keys.p256dh,
      auth: keys.auth,
      userAgent: 'Wave3E-UA',
    });
    expect(saved.ok).toBe(true);
    const subId = saved.subscription!.id;

    expect(await account.listPushSubscriptionsRpc()).toEqual(
      await readJson<PushSubscriptionSummaryDTO[]>(
        await account.fetch('https://do/push/subscriptions'),
      ),
    );
    expect((await account.listPushSubscriptionsInternalRpc()).map((s) => s.id)).toContain(subId);

    expect(await account.recordPushDeliveryRpc('', { ok: true })).toEqual({ ok: false });
    expect(await account.recordPushDeliveryRpc(subId, { ok: true })).toEqual({ ok: true });
    expect((await account.listPushSubscriptionsRpc())[0].deliveryVerified).toBe(true);

    expect(await account.deletePushSubscriptionRpc('')).toEqual({ ok: false });
    expect(await account.deletePushSubscriptionRpc(subId)).toEqual({ ok: true });
    expect(await account.listPushSubscriptionsRpc()).toEqual([]);

    // Alias keys fail-closed + create/list/validate/revoke parity
    expect(await account.validateAliasKeyRpc('')).toEqual({ valid: false });
    expect(await account.validateAliasKeyRpc('not_prefix_tok')).toEqual({ valid: false });
    expect(await account.revokeAliasKeyRpc('')).toMatchObject({ ok: false, status: 400 });

    const createdKey = await account.createAliasKeyRpc({ label: 'Mobile Key', expiresInDays: 7 });
    expect(createdKey.token.startsWith('clv_ag_')).toBe(true);
    expect((await account.listAliasKeysRpc()).map((k) => k.id)).toContain(createdKey.id);
    expect(await account.validateAliasKeyRpc(createdKey.token)).toEqual({
      valid: true,
      id: createdKey.id,
      label: 'Mobile Key',
      scope: 'alias_gen',
    });
    expect(await account.revokeAliasKeyRpc(createdKey.id)).toEqual({ ok: true });
    expect(await account.validateAliasKeyRpc(createdKey.token)).toEqual({ valid: false });

    // OTP forwarding & mail retention fail-closed bounds
    expect(await account.setOtpForwardingRpc({ enabled: true, destination: 'bad-email' })).toMatchObject({
      ok: false,
      status: 400,
      code: 'invalid_destination',
    });
    expect(
      await account.setOtpForwardingRpc({ enabled: true, destination: 'otp@example.com' }),
    ).toEqual({
      ok: true,
      settings: { enabled: true, destination: 'otp@example.com' },
    });

    expect(await account.setMailRetentionRpc({ retentionDays: -1 })).toMatchObject({
      ok: false,
      status: 400,
      code: 'invalid_retention_days',
    });
    expect(await account.setMailRetentionRpc({ retentionDays: 4000 })).toMatchObject({
      ok: false,
      status: 400,
      code: 'invalid_retention_days',
    });
    expect(await account.setMailRetentionRpc({ retentionDays: 30, ip: '127.0.0.1' })).toMatchObject({
      ok: true,
      settings: { retentionDays: 30 },
    });
    expect(await account.getMailRetentionRpc()).toEqual(
      await readJson<MailRetentionSettingsDTO>(
        await account.fetch('https://do/settings/mail-retention'),
      ),
    );
  });

  it('VaultDO: native key and Bitwarden admin RPCs fail closed and match fetch()', async () => {
    const vault = getVaultStub(env);

    // Unconfigured fail-closed checks
    expect(await vault.getNativeKeyRpc()).toMatchObject({
      ok: false,
      status: 404,
      code: 'vault_key_missing',
    });
    expect(await vault.getBitwardenKeyMaterialRpc()).toMatchObject({
      ok: false,
      status: 404,
      code: 'vault_not_configured',
    });
    expect(await vault.configureBitwardenRpc('{bad-json')).toMatchObject({
      ok: false,
      status: 400,
      code: 'invalid_json',
    });
    expect(await vault.rotateBitwardenRpc('{bad-json')).toMatchObject({
      ok: false,
      status: 400,
      code: 'invalid_json',
    });

    const preStatusRpc = await vault.getBitwardenStatusRpc();
    const preStatusFetch = await readJson<BitwardenStatusDTO>(await vault.fetch('https://do/status'));
    expect(preStatusRpc).toEqual(preStatusFetch);
    expect(preStatusRpc.configured).toBe(false);

    // Configure Bitwarden vault via RPC and check status + key-material parity
    const cfgRes = await vault.configureBitwardenRpc(
      JSON.stringify({
        email: TEST_EMAIL,
        name: 'Owner',
        masterPasswordHash: BW_HASH,
        key: BW_KEY,
        kdf: BW_KDF_ARGON2ID,
        kdfIterations: 3,
        kdfMemory: 64,
        kdfParallelism: 4,
      }),
    );
    expect(cfgRes.ok).toBe(true);
    expect(cfgRes.vaultStatus?.configured).toBe(true);

    const kmRpc = await vault.getBitwardenKeyMaterialRpc();
    const kmFetch = await readJson<BitwardenKeyMaterialDTO>(
      await vault.fetch('https://do/key-material'),
    );
    expect(kmRpc.ok).toBe(true);
    expect(kmRpc.material).toEqual(kmFetch);

    // Wrong current masterPasswordHash fails closed on rotateBitwardenRpc
    const badRotate = await vault.rotateBitwardenRpc(
      JSON.stringify({
        mode: 'rewrap',
        currentMasterPasswordHash: 'wrong-master-password-hash-value',
        newMasterPasswordHash: BW_HASH,
        key: BW_KEY,
        kdf: BW_KDF_ARGON2ID,
        kdfIterations: 3,
        kdfMemory: 64,
        kdfParallelism: 4,
      }),
    );
    expect(badRotate.ok).toBe(false);
    expect(badRotate.status).toBe(401);

    // Revoke Bitwarden sessions cleanly
    expect(await vault.revokeBitwardenSessionsRpc()).toEqual({ ok: true });
  });
});
