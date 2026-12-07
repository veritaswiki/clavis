import { runInDurableObject } from 'cloudflare:test';
import { beforeEach, describe, expect, it } from 'vitest';
import {
  CAPABILITY_API_TOOLS,
  type CapabilityTokenCreatedDTO,
  type ServiceCredentialDTO,
  type ToolQuotaDTO,
  type ToolUsageDTO,
  type VaultBlobDTO,
} from '@clavis/shared';
import { GatewayAccessStore } from '../src/durable/gateway/agents-access';
import { GatewayCredentialStore } from '../src/durable/gateway/credentials';
import { QuotasAuditStore } from '../src/durable/gateway/quotas-audit';
import { initGatewaySchema } from '../src/durable/gateway/schema';
import { SecretBox } from '../src/durable/gateway/secret-box';
import { todayUtc } from '../src/durable/gateway/types';
import {
  createVaultItem,
  deleteVaultItem,
  type IdentityRow,
  type IdentityStore,
} from '../src/durable/identity/vault';
import { DoSql } from '../src/lib/do-sql';
import { nowIso, sha256Hex } from '../src/lib/ids';
import type { TransactionStorage } from '../src/lib/kek-wrap';
import { env, readJson, resetState } from './helpers';

function makeSyntheticSecret(tag: string): string {
  return `synthetic-${tag}-${crypto.randomUUID()}`;
}

function makeTrackingStorage(storage: DurableObjectStorage): {
  tracked: TransactionStorage;
  getTxCount: () => number;
} {
  let txCount = 0;
  return {
    tracked: {
      transactionSync<T>(closure: () => T): T {
        txCount += 1;
        return storage.transactionSync(closure);
      },
    },
    getTxCount: () => txCount,
  };
}

describe('wave2 DO atomicity, quota indexing, and capability hardening', () => {
  beforeEach(async () => {
    await resetState();
  });

  it('GatewayCredentialStore.deleteCredential wraps all 6 cascade deletes in transactionSync and rolls back on mid-cascade failure', async () => {
    const gateway = env.GATEWAY.get(env.GATEWAY.idFromName('owner'));
    await runInDurableObject(gateway, async (_instance, state) => {
      const sql = new DoSql(state.storage.sql);
      initGatewaySchema(sql);
      const secrets = new SecretBox(sql, env, state.storage);
      const { tracked, getTxCount } = makeTrackingStorage(state.storage);
      const store = new GatewayCredentialStore(sql, secrets, tracked);

      const createRes = await store.createCredential({
        service: 'stripe',
        groupName: 'billing',
        label: 'Billing Key',
        allowedDomains: ['api.stripe.com'],
        secretValue: makeSyntheticSecret('cred'),
      });
      expect(createRes.status).toBe(201);
      const created = await readJson<ServiceCredentialDTO>(createRes);
      const credId = created.id;
      const now = nowIso();
      const today = todayUtc();

      sql.exec(
        `INSERT INTO permission_rules (id, agent_id, target_kind, target_pattern, connector_family, tier, allow_jit_lease, max_lease_ttl_seconds, updated_at)
         VALUES (?, 'agent-1', 'credential', ?, 'api', 'read', 0, 900, ?)`,
        crypto.randomUUID(),
        credId,
        now,
      );
      sql.exec(
        `INSERT INTO tool_quotas (id, credential_id, tool_name, daily_call_limit, daily_cost_limit_usd, updated_at)
         VALUES (?, ?, 'http_get', 100, 10, ?)`,
        crypto.randomUUID(),
        credId,
        now,
      );
      sql.exec(
        `INSERT INTO tool_usage (date_utc, credential_id, tool_name, calls_used, cost_used_usd, stopped_at)
         VALUES (?, ?, 'http_get', 3, 0.5, NULL)`,
        today,
        credId,
      );
      sql.exec(
        `INSERT INTO trust_windows (id, agent_id, credential_id, scope, created_at, expires_at)
         VALUES (?, 'agent-1', ?, 'read_only', ?, '2099-01-01T00:00:00.000Z')`,
        crypto.randomUUID(),
        credId,
        now,
      );
      sql.exec(
        `INSERT INTO approval_requests (id, agent_id, agent_name, credential_id, service, tool_name, scope_summary, challenge, status, created_at, expires_at)
         VALUES (?, 'agent-1', 'Agent 1', ?, 'stripe', 'http_get', 'GET /v1/charges', 'chal-1', 'pending', ?, '2099-01-01T00:00:00.000Z')`,
        crypto.randomUUID(),
        credId,
        now,
      );

      const originalExec = sql.exec.bind(sql);
      let failMidCascade = true;
      sql.exec = ((query: string, ...bindings: unknown[]) => {
        if (failMidCascade && query.includes('DELETE FROM approval_requests')) {
          throw new Error('simulated mid-cascade sqlite failure');
        }
        return originalExec(query, ...(bindings as Parameters<typeof originalExec> extends [string, ...infer R] ? R : never));
      }) as typeof sql.exec;

      expect(() => store.deleteCredential(credId)).toThrow('simulated mid-cascade sqlite failure');
      expect(getTxCount()).toBe(1);

      expect(sql.one<{ c: number }>("SELECT COUNT(*) AS c FROM permission_rules WHERE target_pattern = ?", credId)?.c).toBe(1);
      expect(sql.one<{ c: number }>('SELECT COUNT(*) AS c FROM tool_quotas WHERE credential_id = ?', credId)?.c).toBe(1);
      expect(sql.one<{ c: number }>('SELECT COUNT(*) AS c FROM tool_usage WHERE credential_id = ?', credId)?.c).toBe(1);
      expect(sql.one<{ c: number }>('SELECT COUNT(*) AS c FROM trust_windows WHERE credential_id = ?', credId)?.c).toBe(1);
      expect(sql.one<{ c: number }>('SELECT COUNT(*) AS c FROM approval_requests WHERE credential_id = ?', credId)?.c).toBe(1);
      expect(sql.one<{ c: number }>('SELECT COUNT(*) AS c FROM service_credentials WHERE id = ?', credId)?.c).toBe(1);

      failMidCascade = false;
      const delRes = store.deleteCredential(credId);
      expect(delRes.status).toBe(200);
      expect(getTxCount()).toBe(2);

      expect(sql.one<{ c: number }>("SELECT COUNT(*) AS c FROM permission_rules WHERE target_pattern = ?", credId)?.c).toBe(0);
      expect(sql.one<{ c: number }>('SELECT COUNT(*) AS c FROM tool_quotas WHERE credential_id = ?', credId)?.c).toBe(0);
      expect(sql.one<{ c: number }>('SELECT COUNT(*) AS c FROM tool_usage WHERE credential_id = ?', credId)?.c).toBe(0);
      expect(sql.one<{ c: number }>('SELECT COUNT(*) AS c FROM trust_windows WHERE credential_id = ?', credId)?.c).toBe(0);
      expect(sql.one<{ c: number }>('SELECT COUNT(*) AS c FROM approval_requests WHERE credential_id = ?', credId)?.c).toBe(0);
      expect(sql.one<{ c: number }>('SELECT COUNT(*) AS c FROM service_credentials WHERE id = ?', credId)?.c).toBe(0);
    });
  });

  it('GatewayCredentialStore.updateCredential normalizes whitespace-only groupName to default', async () => {
    const gateway = env.GATEWAY.get(env.GATEWAY.idFromName('owner'));
    await runInDurableObject(gateway, async (_instance, state) => {
      const sql = new DoSql(state.storage.sql);
      initGatewaySchema(sql);
      const secrets = new SecretBox(sql, env, state.storage);
      const store = new GatewayCredentialStore(sql, secrets, state.storage);

      const createRes = await store.createCredential({
        service: 'github',
        groupName: 'eng',
        label: 'GitHub Token',
        allowedDomains: ['api.github.com'],
        secretValue: makeSyntheticSecret('gh'),
      });
      const created = await readJson<ServiceCredentialDTO>(createRes);
      expect(created.groupName).toBe('eng');

      const updateRes = await store.updateCredential(created.id, { groupName: '   \t  ' });
      expect(updateRes.status).toBe(200);
      const updated = await readJson<ServiceCredentialDTO>(updateRes);
      expect(updated.groupName).toBe('default');
    });
  });

  it('GatewayAccessStore executes deleteAgent, toggleAgentKill, and revokeCapability inside transactionSync and preserves original revoked_at', async () => {
    const gateway = env.GATEWAY.get(env.GATEWAY.idFromName('owner'));
    await runInDurableObject(gateway, async (_instance, state) => {
      const sql = new DoSql(state.storage.sql);
      initGatewaySchema(sql);
      const secrets = new SecretBox(sql, env, state.storage);
      const credStore = new GatewayCredentialStore(sql, secrets, state.storage);
      const { tracked, getTxCount } = makeTrackingStorage(state.storage);
      const access = new GatewayAccessStore(sql, tracked);

      const credRes = await credStore.createCredential({
        service: 'openai',
        label: 'Shared Key',
        allowedDomains: ['api.openai.com'],
        secretValue: makeSyntheticSecret('oa'),
      });
      const cred = await readJson<ServiceCredentialDTO>(credRes);

      const agentRes = await access.createAgent({ name: 'Worker Bot' });
      const agent = await readJson<{ id: string }>(agentRes);
      const now = nowIso();

      sql.exec(
        `INSERT INTO permission_rules (id, agent_id, target_kind, target_pattern, connector_family, tier, allow_jit_lease, max_lease_ttl_seconds, updated_at)
         VALUES (?, ?, 'credential', ?, 'api', 'read', 0, 900, ?)`,
        crypto.randomUUID(),
        agent.id,
        cred.id,
        now,
      );
      sql.exec(
        `INSERT INTO trust_windows (id, agent_id, credential_id, scope, created_at, expires_at)
         VALUES (?, ?, ?, 'read_only', ?, '2099-01-01T00:00:00.000Z')`,
        crypto.randomUUID(),
        agent.id,
        cred.id,
        now,
      );
      const agentApprovalId = crypto.randomUUID();
      sql.exec(
        `INSERT INTO approval_requests (id, agent_id, agent_name, credential_id, service, tool_name, scope_summary, challenge, status, created_at, expires_at)
         VALUES (?, ?, 'Worker Bot', ?, 'openai', 'http_get', 'GET /v1/models', 'chal-a', 'pending', ?, '2099-01-01T00:00:00.000Z')`,
        agentApprovalId,
        agent.id,
        cred.id,
        now,
      );

      const killRes = access.toggleAgentKill(agent.id, { killed: true });
      expect(killRes.status).toBe(200);
      expect(getTxCount()).toBe(1);
      const killBody = await readJson<{ killedAt: string | null; revokedApprovalIds: string[] }>(killRes);
      expect(killBody.killedAt).toBeTruthy();
      expect(killBody.revokedApprovalIds).toEqual([agentApprovalId]);
      expect(sql.one<{ c: number }>('SELECT COUNT(*) AS c FROM trust_windows WHERE agent_id = ?', agent.id)?.c).toBe(0);
      expect(sql.one<{ status: string }>('SELECT status FROM approval_requests WHERE id = ?', agentApprovalId)?.status).toBe('refused');

      const delAgentRes = access.deleteAgent(agent.id);
      expect(delAgentRes.status).toBe(200);
      expect(getTxCount()).toBe(2);
      expect(sql.one<{ c: number }>('SELECT COUNT(*) AS c FROM permission_rules WHERE agent_id = ?', agent.id)?.c).toBe(0);
      expect(sql.one<{ c: number }>('SELECT COUNT(*) AS c FROM approval_requests WHERE agent_id = ?', agent.id)?.c).toBe(0);
      expect(sql.one<{ c: number }>('SELECT COUNT(*) AS c FROM agent_connections WHERE id = ?', agent.id)?.c).toBe(0);

      const capRes = await access.createCapability({
        label: 'External Cap',
        credentialIds: [cred.id],
        allowedTools: [CAPABILITY_API_TOOLS[0]!],
      });
      expect(capRes.status).toBe(201);
      const cap = await readJson<CapabilityTokenCreatedDTO>(capRes);

      const originalRevokedAt = '2026-01-01T00:00:00.000Z';
      sql.exec('UPDATE capability_tokens SET revoked_at = ? WHERE id = ?', originalRevokedAt, cap.id);
      const capApprovalId = crypto.randomUUID();
      sql.exec(
        `INSERT INTO trust_windows (id, agent_id, credential_id, scope, created_at, expires_at)
         VALUES (?, ?, ?, 'read_only', ?, '2099-01-01T00:00:00.000Z')`,
        crypto.randomUUID(),
        cap.id,
        cred.id,
        now,
      );
      sql.exec(
        `INSERT INTO approval_requests (id, agent_id, agent_name, credential_id, service, tool_name, scope_summary, challenge, status, created_at, expires_at)
         VALUES (?, ?, 'Capability: External Cap', ?, 'openai', 'http_get', 'GET /v1/models', 'chal-c', 'pending', ?, '2099-01-01T00:00:00.000Z')`,
        capApprovalId,
        cap.id,
        cred.id,
        now,
      );

      const revRes = access.revokeCapability(cap.id);
      expect(revRes.status).toBe(200);
      expect(getTxCount()).toBe(3);
      const revBody = await readJson<{ ok: boolean; revokedApprovalIds: string[] }>(revRes);
      expect(revBody.revokedApprovalIds).toEqual([capApprovalId]);
      const storedRevokedAt = sql.one<{ revoked_at: string | null }>(
        'SELECT revoked_at FROM capability_tokens WHERE id = ?',
        cap.id,
      )?.revoked_at;
      expect(storedRevokedAt).toBe(originalRevokedAt);
    });
  });

  it('GatewayAccessStore fails closed on malformed capability JSON without updating last_used_at and bounds/deduplicates createCapability credentialIds', async () => {
    const gateway = env.GATEWAY.get(env.GATEWAY.idFromName('owner'));
    await runInDurableObject(gateway, async (_instance, state) => {
      const sql = new DoSql(state.storage.sql);
      initGatewaySchema(sql);
      const secrets = new SecretBox(sql, env, state.storage);
      const credStore = new GatewayCredentialStore(sql, secrets, state.storage);
      const access = new GatewayAccessStore(sql, state.storage);

      const credRes = await credStore.createCredential({
        service: 'linear',
        label: 'Linear Key',
        allowedDomains: ['api.linear.app'],
        secretValue: makeSyntheticSecret('lin'),
      });
      const cred = await readJson<ServiceCredentialDTO>(credRes);

      const dedupRes = await access.createCapability({
        label: 'Dedup Cap',
        credentialIds: [cred.id, `  ${cred.id}  `, cred.id],
        allowedTools: [CAPABILITY_API_TOOLS[0]!],
      });
      expect(dedupRes.status).toBe(201);
      const dedupCap = await readJson<CapabilityTokenCreatedDTO>(dedupRes);
      expect(dedupCap.credentialIds).toEqual([cred.id]);

      const tooManyIds = Array.from({ length: 101 }, (_, idx) => `cred-${idx}`);
      const overLimitRes = await access.createCapability({
        label: 'Over Limit Cap',
        credentialIds: tooManyIds,
        allowedTools: [CAPABILITY_API_TOOLS[0]!],
      });
      expect(overLimitRes.status).toBe(400);
      const overLimitErr = await readJson<{ error: { code: string } }>(overLimitRes);
      expect(overLimitErr.error.code).toBe('invalid_capability_credentials');

      const blankRes = await access.createCapability({
        label: 'Blank Cred Cap',
        credentialIds: ['   '],
        allowedTools: [CAPABILITY_API_TOOLS[0]!],
      });
      expect(blankRes.status).toBe(400);
      const blankErr = await readJson<{ error: { code: string } }>(blankRes);
      expect(blankErr.error.code).toBe('invalid_capability_credentials');

      const badJsonToken = makeSyntheticSecret('cap-bad-json');
      const badJsonHash = await sha256Hex(badJsonToken);
      const badJsonId = crypto.randomUUID();
      sql.exec(
        `INSERT INTO capability_tokens (
          id, label, token_hash, token_prefix, credential_ids_json, allowed_tools_json,
          tier, daily_call_limit, usage_date_utc, calls_today, expires_at, revoked_at, last_used_at, created_at
        ) VALUES (?, 'Corrupt JSON', ?, 'clv_cap_bad', '{broken', '["api_fetch"]', 'read', 100, NULL, 0, '2099-01-01T00:00:00.000Z', NULL, NULL, ?)`,
        badJsonId,
        badJsonHash,
        nowIso(),
      );

      const badJsonAuth = await access.authenticateTokenResult(badJsonToken);
      expect(badJsonAuth).toEqual({ valid: false });
      expect(
        sql.one<{ last_used_at: string | null }>(
          'SELECT last_used_at FROM capability_tokens WHERE id = ?',
          badJsonId,
        )?.last_used_at,
      ).toBeNull();

      const badTypeToken = makeSyntheticSecret('cap-bad-type');
      const badTypeHash = await sha256Hex(badTypeToken);
      const badTypeId = crypto.randomUUID();
      sql.exec(
        `INSERT INTO capability_tokens (
          id, label, token_hash, token_prefix, credential_ids_json, allowed_tools_json,
          tier, daily_call_limit, usage_date_utc, calls_today, expires_at, revoked_at, last_used_at, created_at
        ) VALUES (?, 'Wrong Type', ?, 'clv_cap_typ', '["cred-1"]', '[123]', 'read', 100, NULL, 0, '2099-01-01T00:00:00.000Z', NULL, NULL, ?)`,
        badTypeId,
        badTypeHash,
        nowIso(),
      );

      const badTypeAuth = await access.authenticateTokenResult(badTypeToken);
      expect(badTypeAuth).toEqual({ valid: false });
      expect(
        sql.one<{ last_used_at: string | null }>(
          'SELECT last_used_at FROM capability_tokens WHERE id = ?',
          badTypeId,
        )?.last_used_at,
      ).toBeNull();
    });
  });

  it('QuotasAuditStore.listQuotas performs exact 2 SQL reads with exact > wildcard > default precedence and upsertQuota rejects non-finite cost limits', async () => {
    const gateway = env.GATEWAY.get(env.GATEWAY.idFromName('owner'));
    await runInDurableObject(gateway, async (_instance, state) => {
      const sql = new DoSql(state.storage.sql);
      initGatewaySchema(sql);
      const store = new QuotasAuditStore(sql);

      const infRes = store.upsertQuota({
        credentialId: 'cred-inf',
        toolName: 'api_fetch',
        dailyCallLimit: 50,
        dailyCostLimitUsd: Number.POSITIVE_INFINITY,
      });
      const infDto = await readJson<ToolQuotaDTO>(infRes);
      expect(infDto.dailyCostLimitUsd).toBeNull();

      const nanRes = store.upsertQuota({
        credentialId: 'cred-nan',
        toolName: 'api_fetch',
        dailyCallLimit: 50,
        dailyCostLimitUsd: Number.NaN,
      });
      const nanDto = await readJson<ToolQuotaDTO>(nanRes);
      expect(nanDto.dailyCostLimitUsd).toBeNull();

      const validRes = store.upsertQuota({
        credentialId: 'cred-exact',
        toolName: 'custom_tool',
        dailyCallLimit: 25,
        dailyCostLimitUsd: 12.5,
      });
      const validDto = await readJson<ToolQuotaDTO>(validRes);
      expect(validDto.dailyCostLimitUsd).toBe(12.5);

      store.upsertQuota({
        credentialId: '*',
        toolName: 'custom_tool',
        dailyCallLimit: 80,
        dailyCostLimitUsd: 40,
      });

      const today = todayUtc();
      sql.exec(
        `INSERT INTO tool_usage (date_utc, credential_id, tool_name, calls_used, cost_used_usd, stopped_at)
         VALUES (?, 'cred-exact', 'custom_tool', 10, 2.5, NULL)`,
        today,
      );
      sql.exec(
        `INSERT INTO tool_usage (date_utc, credential_id, tool_name, calls_used, cost_used_usd, stopped_at)
         VALUES (?, 'cred-wild', 'custom_tool', 15, 5, NULL)`,
        today,
      );
      sql.exec(
        `INSERT INTO tool_usage (date_utc, credential_id, tool_name, calls_used, cost_used_usd, stopped_at)
         VALUES (?, 'cred-default', 'unlisted_tool', 4, 0, NULL)`,
        today,
      );

      let readCount = 0;
      const origAll = sql.all.bind(sql);
      const origOne = sql.one.bind(sql);
      sql.all = (<T>(query: string, ...bindings: Parameters<typeof origAll> extends [string, ...infer R] ? R : never): T[] => {
        readCount += 1;
        return origAll<T>(query, ...bindings);
      }) as typeof sql.all;
      sql.one = (<T>(query: string, ...bindings: Parameters<typeof origOne> extends [string, ...infer R] ? R : never): T | null => {
        readCount += 1;
        return origOne<T>(query, ...bindings);
      }) as typeof sql.one;

      const listRes = store.listQuotas();
      expect(listRes.status).toBe(200);
      expect(readCount).toBe(2);

      const body = await readJson<{ quotas: ToolQuotaDTO[]; usage: ToolUsageDTO[] }>(listRes);
      const byKey = new Map(body.usage.map((u) => [`${u.credentialId}::${u.toolName}`, u]));

      expect(byKey.get('cred-exact::custom_tool')).toMatchObject({
        callsUsed: 10,
        dailyCallLimit: 25,
        dailyCostLimitUsd: 12.5,
      });
      expect(byKey.get('cred-wild::custom_tool')).toMatchObject({
        callsUsed: 15,
        dailyCallLimit: 80,
        dailyCostLimitUsd: 40,
      });
      expect(byKey.get('cred-default::unlisted_tool')).toMatchObject({
        callsUsed: 4,
        dailyCallLimit: 500,
        dailyCostLimitUsd: null,
      });
    });
  });

  it('IdentityDO createVaultItem and deleteVaultItem wrap vault_items and vault_tombstones writes inside storage.transactionSync', async () => {
    const gateway = env.GATEWAY.get(env.GATEWAY.idFromName('owner'));
    await runInDurableObject(gateway, async (_instance, state) => {
      const db = new DoSql(state.storage.sql);
      db.exec(
        `CREATE TABLE IF NOT EXISTS vault_items (
          id TEXT PRIMARY KEY,
          kind TEXT NOT NULL,
          blob_json TEXT NOT NULL,
          revision INTEGER NOT NULL DEFAULT 1,
          created_at TEXT NOT NULL,
          updated_at TEXT NOT NULL
        )`,
      );
      db.exec(
        `CREATE TABLE IF NOT EXISTS vault_tombstones (
          id TEXT PRIMARY KEY,
          revision INTEGER NOT NULL,
          deleted_at TEXT NOT NULL
        )`,
      );

      let txCount = 0;
      const wrappedStorage = {
        transactionSync<T>(closure: () => T): T {
          txCount += 1;
          return state.storage.transactionSync(closure);
        },
      } as unknown as DurableObjectStorage;

      const identityId = crypto.randomUUID();
      const now = nowIso();
      const identityRow: IdentityRow = {
        id: identityId,
        label: 'Test Identity',
        site: 'example.com',
        origin: 'https://example.com',
        registrable_domain: 'example.com',
        alias: 'alias@example.com',
        status: 'active',
        created_at: now,
        updated_at: now,
        message_count: 0,
        last_received_at: null,
      };

      const store: IdentityStore = {
        db,
        storage: wrappedStorage,
        identityRow: () => identityRow,
        toIdentity: () => ({
          id: identityRow.id,
          label: identityRow.label,
          site: identityRow.site,
          origin: identityRow.origin,
          registrableDomain: identityRow.registrable_domain,
          alias: identityRow.alias,
          status: identityRow.status,
          createdAt: identityRow.created_at,
          updatedAt: identityRow.updated_at,
          messageCount: 0,
          lastReceivedAt: null,
          vaultItemCount: 0,
        }),
        vaultCount: () => db.all<{ count: number }>('SELECT COUNT(*) AS count FROM vault_items')[0]?.count ?? 0,
      };

      const itemId = crypto.randomUUID();
      db.exec(
        'INSERT INTO vault_tombstones (id, revision, deleted_at) VALUES (?, 1, ?)',
        itemId,
        now,
      );

      const blob: VaultBlobDTO = {
        v: 1,
        alg: 'AES-256-GCM',
        iv: 'AAAAAAAAAAAAAAAA',
        ciphertext: 'AAAAAAAAAAAAAAAAAAAAAAAA',
      };

      const createRes = createVaultItem(store, {
        id: itemId,
        kind: 'password',
        blob,
        revision: 2,
      });
      expect(createRes.status).toBe(201);
      expect(txCount).toBe(1);
      expect(db.all<{ id: string }>('SELECT id FROM vault_items WHERE id = ?', itemId)).toHaveLength(1);
      expect(db.all<{ id: string }>('SELECT id FROM vault_tombstones WHERE id = ?', itemId)).toHaveLength(0);

      const delRes = deleteVaultItem(store, itemId, new URL('https://do/vault/' + itemId + '?revision=3'));
      expect(delRes.status).toBe(200);
      expect(txCount).toBe(2);
      expect(db.all<{ id: string }>('SELECT id FROM vault_items WHERE id = ?', itemId)).toHaveLength(0);
      const tombstone = db.one<{ id: string; revision: number }>(
        'SELECT id, revision FROM vault_tombstones WHERE id = ?',
        itemId,
      );
      expect(tombstone).toEqual({ id: itemId, revision: 3 });
    });
  });
});
