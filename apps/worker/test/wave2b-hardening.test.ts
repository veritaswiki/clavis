import { runInDurableObject } from 'cloudflare:test';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { SecretBox } from '../src/durable/gateway/secret-box';
import { DoSql } from '../src/lib/do-sql';
import { MANAGED_PREFIX, WRAPPED_V2_PREFIX } from '../src/lib/kek-wrap';
import { deleteR2KeysBatch } from '../src/lib/mail-ops';
import { env, resetState } from './helpers';

describe('Wave 2B Pack-1 security hardening', () => {
  describe('SecretBox production GATEWAY_KEK fail-closed policy', () => {
    beforeEach(async () => {
      await resetState();
    });

    it('fails closed in production unless GATEWAY_KEK or ALLOW_MANAGED_KEK=true is configured, and transparently upgrades managed keys', async () => {
      const gateway = env.GATEWAY.get(env.GATEWAY.idFromName('owner'));
      await runInDurableObject(gateway, async (_instance, state) => {
        const sql = new DoSql(state.storage.sql);
        sql.exec(`
          CREATE TABLE IF NOT EXISTS gateway_meta (
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL
          );
        `);

        const prodFailClosedEnv = {
          ...env,
          ENVIRONMENT: 'production',
          GATEWAY_KEK: undefined,
          ALLOW_MANAGED_KEK: undefined,
        };
        const failClosedBox = new SecretBox(sql, prodFailClosedEnv, state.storage);

        await expect(
          failClosedBox.encryptSecret('cred-1', 'openai', 'sk-secret-value'),
        ).rejects.toThrow(/GATEWAY_KEK/i);
        expect(sql.getMeta('gateway_meta', 'gateway_wrap_key_v1') ?? null).toBeNull();
        expect(sql.getMeta('gateway_meta', 'gateway_kek_v1') ?? null).toBeNull();

        const prodManagedEnv = {
          ...env,
          ENVIRONMENT: 'production',
          GATEWAY_KEK: undefined,
          ALLOW_MANAGED_KEK: 'true',
        };
        const managedBox = new SecretBox(sql, prodManagedEnv, state.storage);
        const encrypted = await managedBox.encryptSecret('cred-1', 'openai', 'sk-secret-value');
        const credRow = {
          id: 'cred-1',
          service: 'openai',
          secret_ciphertext: encrypted.ciphertext,
          secret_iv: encrypted.iv,
        } as unknown as Parameters<SecretBox['decryptSecret']>[0];

        await expect(managedBox.decryptSecret(credRow)).resolves.toBe('sk-secret-value');
        expect(sql.getMeta('gateway_meta', 'gateway_kek_v1')?.startsWith(MANAGED_PREFIX)).toBe(
          true,
        );
        expect(sql.getMeta('gateway_meta', 'gateway_wrap_key_v1')).toBeTruthy();

        const lockedBox = new SecretBox(sql, prodFailClosedEnv, state.storage);
        await expect(lockedBox.decryptSecret(credRow)).rejects.toThrow(/GATEWAY_KEK/i);

        const externalEnv = {
          ...env,
          ENVIRONMENT: 'production',
          GATEWAY_KEK: 'prod-external-gateway-kek-0123456789abcdef0123456789',
          ALLOW_MANAGED_KEK: undefined,
        };
        const upgradedBox = new SecretBox(sql, externalEnv, state.storage);
        await expect(upgradedBox.decryptSecret(credRow)).resolves.toBe('sk-secret-value');
        expect(sql.getMeta('gateway_meta', 'gateway_kek_v1')?.startsWith(WRAPPED_V2_PREFIX)).toBe(
          true,
        );
        expect(sql.getMeta('gateway_meta', 'gateway_wrap_key_v1') ?? null).toBeNull();
      });
    });
  });

  describe('deleteR2KeysBatch', () => {
    it('chunks R2 deletes into batches of at most 1000 keys', async () => {
      const deleteMock = vi.fn(async (_keys: string | string[]) => undefined);
      const bucket = { delete: deleteMock } as unknown as R2Bucket;

      await expect(deleteR2KeysBatch(bucket, [])).resolves.toBe(0);
      expect(deleteMock).not.toHaveBeenCalled();

      await expect(deleteR2KeysBatch(bucket, ['k1'])).resolves.toBe(1);
      expect(deleteMock).toHaveBeenCalledTimes(1);
      expect(deleteMock).toHaveBeenCalledWith(['k1']);

      deleteMock.mockClear();
      const keys = Array.from({ length: 2050 }, (_, i) => `mail/id/${i}`);
      await expect(deleteR2KeysBatch(bucket, keys)).resolves.toBe(2050);
      expect(deleteMock).toHaveBeenCalledTimes(3);
      expect(deleteMock.mock.calls.map((call) => (call[0] as string[]).length)).toEqual([
        1000, 1000, 50,
      ]);
    });
  });
});
