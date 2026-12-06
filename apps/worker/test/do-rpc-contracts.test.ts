import { SELF, runInDurableObject } from 'cloudflare:test';
import { beforeEach, describe, expect, expectTypeOf, it } from 'vitest';
import {
  BW_KDF_ARGON2ID,
  type AgentConnectionCreatedDTO,
  type AuditEntryDTO,
  type BwTokenResponse,
  type CustodyAuditEntryDTO,
  type IdentityDTO,
  type MailSummaryDTO,
  type ServiceCredentialDTO,
} from '@clavis/shared';
import type {
  AccountDORpc,
  GatewayDORpc,
  IdentityDORpc,
  RealtimeDORpc,
  VaultDORpc,
} from '../src/durable/rpc-contracts';
import type { InboundMailRecord } from '../src/email/types';
import {
  getAccountStub,
  getGatewayStub,
  getIdentityStub,
  getRealtimeStub,
  getVaultStub,
} from '../src/lib/account';
import { DOError, doRpc } from '../src/lib/do';
import { DoSql } from '../src/lib/do-sql';
import { futureIso, sha256Hex } from '../src/lib/ids';
import { signPasskeyDeleteProofWithSecret } from '../src/lib/owner-auth-proof';
import {
  TEST_EMAIL,
  TEST_ORIGIN,
  api,
  createIdentity,
  env,
  readJson,
  resetState,
  seedOwner,
} from './helpers';

const BW_CIPHER_KEY =
  '2.AAAAAAAAAAAAAAAAAAAAAA==|BBBBBBBBBBBBBBBBBBBBBB==|CCCCCCCCCCCCCCCCCCCCCC==';
const BW_MASTER_HASH = 'dGVzdC1tYXN0ZXItcGFzc3dvcmQtaGFzaC12YWx1ZQ==';

function sessionTokenFromCookie(cookie: string): string {
  const eq = cookie.indexOf('=');
  expect(eq).toBeGreaterThan(0);
  return cookie.slice(eq + 1);
}

function makeInboundRecord(identityId: string, alias: string, overrides: Partial<InboundMailRecord> = {}): InboundMailRecord {
  return {
    id: crypto.randomUUID(),
    identityId,
    messageIdHash: `hash-${crypto.randomUUID()}`,
    rfcMessageId: `<${crypto.randomUUID()}@github.com>`,
    fromAddress: 'noreply@github.com',
    fromName: 'GitHub',
    replyTo: null,
    toAddress: alias,
    subject: 'Your verification code',
    receivedAt: '2026-06-01T12:00:00.000Z',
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
    otpCode: '482913',
    otpConfidence: 0.98,
    links: [],
    attachments: [],
    r2Key: `mail/${identityId}/raw.eml`,
    imagesKey: null,
    size: 512,
    snippet: 'Your verification code is 482913',
    hasHtml: false,
    textBody: 'Your verification code is 482913',
    ...overrides,
  };
}

describe('Durable Object strongly-typed RPC contracts (Pack 1 Finding #4)', () => {
  beforeEach(async () => {
    await resetState();
  });

  it('binds all 5 DO namespaces to strongly-typed RPC interfaces and enforces doRpc timeouts', async () => {
    expectTypeOf(env.ACCOUNT).toEqualTypeOf<DurableObjectNamespace<AccountDORpc>>();
    expectTypeOf(env.IDENTITY).toEqualTypeOf<DurableObjectNamespace<IdentityDORpc>>();
    expectTypeOf(env.REALTIME).toEqualTypeOf<DurableObjectNamespace<RealtimeDORpc>>();
    expectTypeOf(env.VAULT).toEqualTypeOf<DurableObjectNamespace<VaultDORpc>>();
    expectTypeOf(env.GATEWAY).toEqualTypeOf<DurableObjectNamespace<GatewayDORpc>>();

    expectTypeOf(getAccountStub(env)).toEqualTypeOf<DurableObjectStub<AccountDORpc>>();
    expectTypeOf(getIdentityStub(env, 'id-1')).toEqualTypeOf<DurableObjectStub<IdentityDORpc>>();
    expectTypeOf(getRealtimeStub(env)).toEqualTypeOf<DurableObjectStub<RealtimeDORpc>>();
    expectTypeOf(getVaultStub(env)).toEqualTypeOf<DurableObjectStub<VaultDORpc>>();
    expectTypeOf(getGatewayStub(env)).toEqualTypeOf<DurableObjectStub<GatewayDORpc>>();

    await expect(doRpc('test.ok', async () => 'rpc-ok')).resolves.toBe('rpc-ok');

    let caught: unknown;
    try {
      await doRpc(
        'test.timeout',
        () => new Promise<string>(() => {}),
        15,
      );
    } catch (err) {
      caught = err;
    }
    expect(caught).toBeInstanceOf(DOError);
    expect((caught as DOError).status).toBe(504);
    expect((caught as DOError).code).toBe('do_timeout');
  });

  it('AccountDO: getAccountStateRpc, validateSessionRpc, getIdentityRpc, resolveAliasRpc match fetch() and fail closed', async () => {
    const account = getAccountStub(env);

    // Pre-setup parity
    const preRpc = await account.getAccountStateRpc();
    const preFetch = await readJson<typeof preRpc>(await account.fetch('https://do/state'));
    expect(preRpc).toEqual(preFetch);
    expect(preRpc.ownerCreated).toBe(false);

    const { cookie } = await seedOwner({ domain: 'example.com' });
    const token = sessionTokenFromCookie(cookie);
    const created = await createIdentity(cookie, 'https://github.com', 'GitHub');

    // Post-setup state parity
    const postRpc = await account.getAccountStateRpc();
    const postFetch = await readJson<typeof postRpc>(await account.fetch('https://do/state'));
    expect(postRpc).toEqual(postFetch);
    expect(postRpc.ownerCreated).toBe(true);
    expect(postRpc.domain).toBe('example.com');

    // validateSessionRpc fail-closed boundaries
    expect(await account.validateSessionRpc('')).toEqual({ valid: false });
    expect(await account.validateSessionRpc('x'.repeat(257))).toEqual({ valid: false });
    expect(await account.validateSessionRpc('unknown-token')).toEqual({ valid: false });
    expect(await account.validateSessionRpc(null as unknown as string)).toEqual({ valid: false });

    // validateSessionRpc parity with POST /sessions/validate
    const sessRpc = await account.validateSessionRpc(token);
    const sessFetch = await readJson<typeof sessRpc>(
      await account.fetch('https://do/sessions/validate', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ token }),
      }),
    );
    expect(sessRpc).toEqual(sessFetch);
    expect(sessRpc.valid).toBe(true);
    expect(sessRpc.kind).toBe('web');

    // getIdentityRpc fail-closed & parity
    expect(await account.getIdentityRpc('')).toBeNull();
    expect(await account.getIdentityRpc('   ')).toBeNull();
    expect(await account.getIdentityRpc(crypto.randomUUID())).toBeNull();
    expect(await account.getIdentityRpc(null as unknown as string)).toBeNull();

    const idRpc = await account.getIdentityRpc(created.id);
    const idFetch = await readJson<IdentityDTO>(
      await account.fetch(`https://do/identities/${encodeURIComponent(created.id)}`),
    );
    expect(idRpc).toEqual(idFetch);

    // resolveAliasRpc fail-closed & parity (including case normalization)
    expect(await account.resolveAliasRpc('', 'example.com')).toEqual({ identity: null });
    expect(await account.resolveAliasRpc('ghost', '')).toEqual({ identity: null });
    expect(
      await account.resolveAliasRpc(null as unknown as string, undefined as unknown as string),
    ).toEqual({ identity: null });

    const localPart = created.alias.split('@')[0];
    const resRpc = await account.resolveAliasRpc(` ${localPart.toUpperCase()} `, ' EXAMPLE.COM ');
    const resFetch = await readJson<{ identity: IdentityDTO | null }>(
      await account.fetch('https://do/identities/resolve', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ localPart: localPart.toUpperCase(), domain: 'EXAMPLE.COM' }),
      }),
    );
    expect(resRpc).toEqual(resFetch);
    expect(resRpc.identity?.id).toBe(created.id);
  });

  it('AccountDO: recordAuditRpc, recordMailStatsRpc, and consumeOwnerAuthProofRpc enforce fail-closed semantics', async () => {
    const { cookie } = await seedOwner({ domain: 'example.com' });
    const created = await createIdentity(cookie, 'https://linear.app', 'Linear');
    const account = getAccountStub(env);

    // recordAuditRpc fail-closed & persistence
    expect(await account.recordAuditRpc({ event: '   ' })).toEqual({ ok: false });
    expect(await account.recordAuditRpc(null as unknown as { event: string })).toEqual({
      ok: false,
    });
    const badFetchAudit = await account.fetch('https://do/audit', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ event: '   ' }),
    });
    expect(badFetchAudit.status).toBe(400);

    expect(
      await account.recordAuditRpc({
        event: 'rpc.audit_test',
        actor: 'tester',
        detail: { source: 'rpc' },
        ip: '127.0.0.1',
      }),
    ).toEqual({ ok: true });
    const auditEntries = await readJson<AuditEntryDTO[]>(await account.fetch('https://do/audit'));
    expect(auditEntries.some((e) => e.event === 'rpc.audit_test' && e.actor === 'tester')).toBe(true);

    // recordMailStatsRpc fail-closed & parity
    expect(await account.recordMailStatsRpc('')).toEqual({ ok: false });
    expect(await account.recordMailStatsRpc(null as unknown as string)).toEqual({ ok: false });

    const ts1 = '2026-06-01T10:00:00.000Z';
    const ts2 = '2026-06-01T11:00:00.000Z';
    expect(await account.recordMailStatsRpc(created.id, ts1)).toEqual({ ok: true });
    const fetchStats = await account.fetch(
      `https://do/identities/${encodeURIComponent(created.id)}/mail-stats`,
      {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ receivedAt: ts2 }),
      },
    );
    expect(fetchStats.status).toBe(200);
    const updatedIdentity = await account.getIdentityRpc(created.id);
    expect(updatedIdentity?.messageCount).toBe(2);
    expect(updatedIdentity?.lastReceivedAt).toBe(ts2);

    // consumeOwnerAuthProofRpc fail-closed & single-use replay protection
    const badProof = {
      credentialId: 'cred-1',
      expiresAt: '2030-01-01T00:00:00.000Z',
      jti: 'bad-jti',
      sig: 'not-a-valid-sig',
    };
    expect(await account.consumeOwnerAuthProofRpc(badProof)).toEqual({ valid: false });
    expect(await account.consumeOwnerAuthProofRpc(null as unknown as typeof badProof)).toEqual({
      valid: false,
    });

    const expiresAt = futureIso(120);
    const proofSecret = 'account-rpc-test-proof-secret-material-0123456789';
    const ownerAuthProof = await signPasskeyDeleteProofWithSecret(
      proofSecret,
      'cred-rpc-1',
      expiresAt,
    );
    const sigHash = await sha256Hex(ownerAuthProof.sig);
    await runInDurableObject(account, async (_instance, state) => {
      const db = new DoSql(state.storage.sql);
      db.setMeta('meta', 'owner_auth_proof_key_v1', proofSecret);
      db.exec(
        'INSERT INTO owner_auth_proofs (sig_hash, credential_id, expires_at) VALUES (?, ?, ?)',
        sigHash,
        'cred-rpc-1',
        expiresAt,
      );
    });

    // Tampered credentialId fails closed without consuming the proof
    expect(
      await account.consumeOwnerAuthProofRpc({ ...ownerAuthProof, credentialId: 'wrong-cred' }),
    ).toEqual({ valid: false });
    expect(await account.consumeOwnerAuthProofRpc(ownerAuthProof)).toEqual({ valid: true });
    // Replay must fail closed across both RPC and fetch()
    expect(await account.consumeOwnerAuthProofRpc(ownerAuthProof)).toEqual({ valid: false });
    const replayFetch = await readJson<{ valid: boolean }>(
      await account.fetch('https://do/owner/consume-auth-proof', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify(ownerAuthProof),
      }),
    );
    expect(replayFetch).toEqual({ valid: false });
  });

  it('GatewayDO: authenticateTokenRpc, authorizeAndUnwrapRpc, and recordExecutionRpc match fetch() and fail closed', async () => {
    const { cookie } = await seedOwner();
    const gateway = getGatewayStub(env);

    const credRes = await api('/api/v1/gateway/credentials', {
      method: 'POST',
      cookie,
      body: {
        service: 'OpenAI',
        groupName: 'llm',
        label: 'OpenAI RPC Test',
        ownerMode: 'shared',
        allowedDomains: ['api.openai.com'],
        allowedMethods: ['GET'],
        authInjection: { mode: 'bearer', envVarName: 'OPENAI_API_KEY' },
        probeUrl: 'https://api.openai.com/v1/models',
        secretValue: 'rpc-unit-test-secret-material-9876543210',
      },
    });
    expect(credRes.status).toBe(201);
    const cred = await readJson<ServiceCredentialDTO>(credRes);

    const agentRes = await api('/api/v1/gateway/agents', {
      method: 'POST',
      cookie,
      body: { name: 'RPC Test Agent', clientType: 'mcp', expiresInDays: 7, defaultTier: 'read' },
    });
    expect(agentRes.status).toBe(201);
    const agent = await readJson<AgentConnectionCreatedDTO>(agentRes);

    // authenticateTokenRpc fail-closed boundaries
    expect(await gateway.authenticateTokenRpc('')).toEqual({ valid: false });
    expect(await gateway.authenticateTokenRpc('a'.repeat(513))).toEqual({ valid: false });
    expect(await gateway.authenticateTokenRpc('clv_ag_nonexistent')).toEqual({ valid: false });
    expect(await gateway.authenticateTokenRpc(null as unknown as string)).toEqual({ valid: false });

    const firstAuth = await gateway.authenticateTokenRpc(agent.token);
    expect(firstAuth.valid).toBe(true);
    expect(firstAuth.principal?.id).toBe(agent.id);

    const authRpc = await gateway.authenticateTokenRpc(agent.token);
    const authFetch = await readJson<typeof authRpc>(
      await gateway.fetch('https://do/agents/authenticate', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ token: agent.token }),
      }),
    );
    expect(authRpc).toEqual(authFetch);
    expect(authRpc.valid).toBe(true);
    expect(authRpc.principal?.status).toBe('connected');

    // authorizeAndUnwrapRpc fail-closed on malformed input
    const badAuthz = await gateway.authorizeAndUnwrapRpc(
      null as unknown as Parameters<GatewayDORpc['authorizeAndUnwrapRpc']>[0],
    );
    expect(badAuthz).toEqual({
      authorized: false,
      outcome: 'refused',
      status: 400,
      refusalReason: 'Invalid authorization request',
    });

    const authzInput = {
      principal: authRpc.principal!,
      credentialId: cred.id,
      service: 'OpenAI',
      connectorFamily: 'api' as const,
      toolName: 'credential.probe',
      httpMethod: 'GET',
      targetUrl: 'https://api.openai.com/v1/models',
      allowLocalhostHttp: false,
      actionSummary: 'RPC parity probe',
      targetHost: 'api.openai.com',
      needSecret: true,
    };
    const authzRpc = await gateway.authorizeAndUnwrapRpc(authzInput);
    const authzFetch = await readJson<typeof authzRpc>(
      await gateway.fetch('https://do/authorize', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify(authzInput),
      }),
    );
    expect(authzRpc.authorized).toBe(true);
    expect(authzFetch.authorized).toBe(true);
    expect(authzRpc.secretValue).toBe('rpc-unit-test-secret-material-9876543210');
    expect(authzRpc.secretValue).toBe(authzFetch.secretValue);
    expect(authzRpc.targetHost).toBe(authzFetch.targetHost);

    // recordExecutionRpc fail-closed on malformed input (both RPC & fetch)
    expect(
      await gateway.recordExecutionRpc(
        null as unknown as Parameters<GatewayDORpc['recordExecutionRpc']>[0],
      ),
    ).toEqual({
      ok: false,
      auditId: '',
      stoppedForToday: false,
      error: 'Invalid execution record input',
    });
    expect(
      await gateway.recordExecutionRpc({
        outcome: 'worked',
        principal: { id: '', name: 'Owner Console' },
        credentialId: null,
        quotaCredKey: 'k',
        service: 's',
        toolName: 'mail.send',
        actionSummary: 'bad',
        targetHost: null,
        httpMethod: null,
        httpStatus: 200,
        costEstimateUsd: 0,
        latencyMs: 1,
      }),
    ).toEqual({
      ok: false,
      auditId: '',
      stoppedForToday: false,
      error: 'Invalid execution record input',
    });
    expect(
      (
        await gateway.fetch('https://do/record-execution', {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ outcome: 'worked', principal: { id: '' } }),
        })
      ).status,
    ).toBe(400);

    const execRpc = await gateway.recordExecutionRpc({
      outcome: 'worked',
      refusalReason: null,
      principal: { id: 'owner-console', name: 'Owner Console' },
      credentialId: cred.id,
      quotaCredKey: cred.id,
      service: cred.service,
      toolName: 'credential.probe',
      actionSummary: 'RPC execution record',
      targetHost: 'api.openai.com',
      httpMethod: 'GET',
      httpStatus: 200,
      costEstimateUsd: 0,
      latencyMs: 12,
    });
    expect(execRpc.ok).toBe(true);
    expect(execRpc.auditId).toBeTruthy();
    expect(execRpc.stoppedForToday).toBe(false);

    const gwAudit = await readJson<{ items: CustodyAuditEntryDTO[] }>(
      await gateway.fetch('https://do/audit'),
    );
    expect(gwAudit.items.some((entry) => entry.id === execRpc.auditId)).toBe(true);
  });

  it('VaultDO: verifyTokenRpc and getRevisionRpc match fetch() and fail closed', async () => {
    const vault = getVaultStub(env);

    // Unconfigured fail-closed parity
    expect(await vault.getRevisionRpc()).toBeNull();
    expect((await vault.fetch('https://do/revision')).status).toBe(404);
    expect(await vault.verifyTokenRpc('any-token')).toEqual({ valid: false });

    const { cookie } = await seedOwner();
    const cfgRes = await api('/api/v1/bitwarden/configure', {
      method: 'POST',
      cookie,
      body: {
        email: TEST_EMAIL,
        name: 'Clavis Owner',
        masterPasswordHash: BW_MASTER_HASH,
        key: BW_CIPHER_KEY,
        kdf: BW_KDF_ARGON2ID,
        kdfIterations: 3,
        kdfMemory: 64,
        kdfParallelism: 4,
      },
    });
    expect(cfgRes.status).toBe(200);

    // getRevisionRpc parity with GET /revision
    const revRpc = await vault.getRevisionRpc();
    const revFetch = await readJson<NonNullable<typeof revRpc>>(
      await vault.fetch('https://do/revision'),
    );
    expect(revRpc).toEqual(revFetch);
    expect(revRpc?.revision).toBeGreaterThanOrEqual(1);

    // Issue real Bitwarden JWT
    const tokenRes = await SELF.fetch(`${TEST_ORIGIN}/identity/connect/token`, {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        grant_type: 'password',
        username: TEST_EMAIL,
        password: BW_MASTER_HASH,
        deviceIdentifier: 'rpc-test-device',
        deviceName: 'RPC Test Device',
      }).toString(),
    });
    expect(tokenRes.status).toBe(200);
    const bwTokens = await readJson<BwTokenResponse>(tokenRes);

    // verifyTokenRpc fail-closed boundaries
    expect(await vault.verifyTokenRpc('')).toEqual({ valid: false });
    expect(await vault.verifyTokenRpc('x'.repeat(4097))).toEqual({ valid: false });
    expect(await vault.verifyTokenRpc('not.a.jwt')).toEqual({ valid: false });
    expect(await vault.verifyTokenRpc(null as unknown as string)).toEqual({ valid: false });

    // verifyTokenRpc parity with POST /verify-token
    const verifyRpc = await vault.verifyTokenRpc(bwTokens.access_token);
    const verifyFetch = await readJson<typeof verifyRpc>(
      await vault.fetch('https://do/verify-token', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ token: bwTokens.access_token }),
      }),
    );
    expect(verifyRpc).toEqual(verifyFetch);
    expect(verifyRpc.valid).toBe(true);
    expect(verifyRpc.claims?.email).toBe(TEST_EMAIL);
  });

  it('RealtimeDO: broadcastRpc and disconnectTagRpc match fetch() and fail closed', async () => {
    const realtime = getRealtimeStub(env);

    // broadcastRpc fail-closed on invalid event
    expect(
      await realtime.broadcastRpc(null as unknown as Parameters<RealtimeDORpc['broadcastRpc']>[0]),
    ).toEqual({ ok: false, websockets: 0, sse: 0 });
    expect(
      await realtime.broadcastRpc({
        type: '   ',
      } as unknown as Parameters<RealtimeDORpc['broadcastRpc']>[0]),
    ).toEqual({ ok: false, websockets: 0, sse: 0 });

    const validEvent = { type: 'vault.changed' as const, revision: 3, scope: 'clavis' as const };
    const bcastRpc = await realtime.broadcastRpc(validEvent);
    const bcastFetch = await readJson<typeof bcastRpc>(
      await realtime.fetch('https://do/broadcast', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ event: validEvent }),
      }),
    );
    expect(bcastRpc).toEqual(bcastFetch);
    expect(bcastRpc).toEqual({ ok: true, websockets: 0, sse: 0 });

    // disconnectTagRpc fail-closed & parity
    expect(await realtime.disconnectTagRpc('')).toEqual({ ok: false, closed: 0 });
    expect(await realtime.disconnectTagRpc('   ')).toEqual({ ok: false, closed: 0 });
    expect(await realtime.disconnectTagRpc(null as unknown as string)).toEqual({
      ok: false,
      closed: 0,
    });

    const discRpc = await realtime.disconnectTagRpc('scope:bitwarden', 'rpc test');
    const discFetch = await readJson<typeof discRpc>(
      await realtime.fetch('https://do/disconnect', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ tag: 'scope:bitwarden', reason: 'rpc test' }),
      }),
    );
    expect(discRpc).toEqual(discFetch);
    expect(discRpc).toEqual({ ok: true, closed: 0 });
  });

  it('IdentityDO: insertMailRpc and latestOtpRpc match fetch() and fail closed across boundaries', async () => {
    const uninitId = crypto.randomUUID();
    const uninitStub = getIdentityStub(env, uninitId);

    // Uninitialized IdentityDO fails closed with 404 parity
    const uninitMsg = makeInboundRecord(uninitId, 'ghost@example.com');
    const uninitRpc = await uninitStub.insertMailRpc(uninitMsg);
    expect(uninitRpc).toEqual({
      ok: false,
      status: 404,
      code: 'identity_not_found',
      error: 'Identity is not initialized',
    });
    expect(
      (
        await uninitStub.fetch('https://do/mail', {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ message: uninitMsg }),
        })
      ).status,
    ).toBe(404);

    // Provision a real identity
    const { cookie } = await seedOwner({ domain: 'example.com' });
    const created = await createIdentity(cookie, 'https://github.com', 'GitHub');
    const idStub = getIdentityStub(env, created.id);

    // latestOtpRpc returns null when empty (matches GET /mail/latest-otp)
    expect(await idStub.latestOtpRpc()).toBeNull();
    expect(await readJson<MailSummaryDTO | null>(await idStub.fetch('https://do/mail/latest-otp'))).toBeNull();

    // Malformed / mismatched identityId fails closed with 400
    expect(await idStub.insertMailRpc(null as unknown as InboundMailRecord)).toEqual({
      ok: false,
      status: 400,
      code: 'invalid_mail',
      error: 'Mail record is incomplete',
    });
    const wrongOwnerMsg = makeInboundRecord(crypto.randomUUID(), created.alias);
    expect(await idStub.insertMailRpc(wrongOwnerMsg)).toEqual({
      ok: false,
      status: 400,
      code: 'invalid_mail',
      error: 'Mail record is incomplete',
    });

    // Valid insert + duplicate detection parity
    const msg = makeInboundRecord(created.id, created.alias, { otpCode: '619204' });
    const first = await idStub.insertMailRpc(msg);
    expect(first.ok).toBe(true);
    expect(first.duplicate).toBe(false);
    expect(first.message?.id).toBe(msg.id);
    expect(first.identity?.messageCount).toBe(1);

    const dupRpc = await idStub.insertMailRpc(msg);
    const dupFetchRes = await idStub.fetch('https://do/mail', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ message: msg }),
    });
    expect(dupFetchRes.status).toBe(200);
    const dupFetch = await readJson<{ duplicate: boolean; message: MailSummaryDTO }>(dupFetchRes);
    expect(dupRpc.ok).toBe(true);
    expect(dupRpc.duplicate).toBe(true);
    expect(dupRpc.message).toEqual(dupFetch.message);

    // latestOtpRpc parity with GET /mail/latest-otp
    const otpRpc = await idStub.latestOtpRpc();
    const otpFetch = await readJson<MailSummaryDTO | null>(
      await idStub.fetch('https://do/mail/latest-otp'),
    );
    expect(otpRpc).toEqual(otpFetch);
    expect(otpRpc?.otp?.code).toBe('619204');

    // Inactive alias fails closed with 409 parity
    const pauseRes = await idStub.fetch('https://do/identity', {
      method: 'PATCH',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ status: 'paused' }),
    });
    expect(pauseRes.status).toBe(200);

    const msgWhilePaused = makeInboundRecord(created.id, created.alias);
    expect(await idStub.insertMailRpc(msgWhilePaused)).toEqual({
      ok: false,
      status: 409,
      code: 'alias_inactive',
      error: 'Alias is not active',
    });
    expect(
      (
        await idStub.fetch('https://do/mail', {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ message: msgWhilePaused }),
        })
      ).status,
    ).toBe(409);
  });
});
