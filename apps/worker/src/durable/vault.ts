import { DurableObject } from 'cloudflare:workers';
import type { BitwardenStatusDTO } from '@clavis/shared';
import type { Env } from '../env';
import {
  dispatchRpcJson,
  internalError,
  internalJson,
  parseRpcJsonObject,
  responseToRpcJson,
  type RpcJsonResult,
} from '../lib/do';
import { safeJsonRequest } from '../lib/http';
import { BwAttachmentService } from './vault/bw-attachments';
import { BwAuthService } from './vault/bw-auth';
import { BwStoreService } from './vault/bw-store';
import { BwTokenService } from './vault/bw-tokens';
import { VaultDb } from './vault/context';
import { migrateVaultSchema } from './vault/schema';
import { NativeVaultMigrations } from './vault/native-migrations';
import { NativeVaultStore } from './vault/native-store';
import type {
  BitwardenConfigureRpcResult,
  BitwardenKeyMaterialRpcResult,
  BitwardenRotateRpcResult,
  VaultDORpc,
  VaultKeyRpcResult,
  VaultRevisionRpcResult,
  VaultTokenVerifyRpcResult,
} from './rpc-contracts';

export type { BwJwtClaims } from './vault/context';

export class VaultDO extends DurableObject<Env> implements VaultDORpc {
  private readonly db: VaultDb;
  private readonly bwAuth: BwAuthService;
  private readonly bwTokens: BwTokenService;
  private readonly bwStore: BwStoreService;
  private readonly bwAttachments: BwAttachmentService;
  private readonly nativeStore: NativeVaultStore;
  private readonly nativeMigrations: NativeVaultMigrations;

  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    this.db = new VaultDb(ctx);
    this.bwAuth = new BwAuthService(this.db);
    this.bwTokens = new BwTokenService(this.db);
    this.bwStore = new BwStoreService(this.db);
    this.bwAttachments = new BwAttachmentService(this.db);
    this.nativeStore = new NativeVaultStore(this.db);
    this.nativeMigrations = new NativeVaultMigrations(this.db);
    ctx.blockConcurrencyWhile(async () => {
      migrateVaultSchema(this.db.sql);
    });
  }

  async verifyTokenRpc(token: string): Promise<VaultTokenVerifyRpcResult> {
    return this.bwTokens.verifyTokenResult(token);
  }

  async getRevisionRpc(): Promise<VaultRevisionRpcResult | null> {
    return this.bwStore.getRevisionResult();
  }

  async getNativeKeyRpc(): Promise<VaultKeyRpcResult> {
    return this.nativeMigrations.getNativeVaultKeyResult();
  }

  async getBitwardenStatusRpc(): Promise<BitwardenStatusDTO> {
    return this.bwAuth.status();
  }

  async getBitwardenKeyMaterialRpc(): Promise<BitwardenKeyMaterialRpcResult> {
    return this.bwAuth.keyMaterialResult();
  }

  async configureBitwardenRpc(payloadJson: string): Promise<BitwardenConfigureRpcResult> {
    const parsed = parseRpcJsonObject(payloadJson, 'Invalid Bitwarden configure payload');
    if (!parsed.ok) return parsed.result;
    const res = await this.bwAuth.configure(parsed.value as Parameters<BwAuthService['configure']>[0]);
    const body = (await res.json().catch(() => null)) as Record<string, unknown> | null;
    if (!res.ok) {
      const errObj = body?.error as { code?: string; message?: string } | undefined;
      return {
        ok: false,
        status: res.status,
        code: typeof errObj?.code === 'string' ? errObj.code : 'invalid_request',
        error: typeof errObj?.message === 'string' ? errObj.message : 'Bitwarden configure failed',
      };
    }
    return { ok: true, vaultStatus: body as unknown as BitwardenStatusDTO };
  }

  async rotateBitwardenRpc(payloadJson: string): Promise<BitwardenRotateRpcResult> {
    const parsed = parseRpcJsonObject(payloadJson, 'Invalid Bitwarden rotate payload');
    if (!parsed.ok) return parsed.result;
    const res = await this.bwAuth.rotateCredentials(
      parsed.value as Parameters<BwAuthService['rotateCredentials']>[0],
    );
    const body = (await res.json().catch(() => null)) as Record<string, unknown> | null;
    if (!res.ok) {
      const errObj = body?.error as { code?: string; message?: string } | undefined;
      return {
        ok: false,
        status: res.status,
        code: typeof errObj?.code === 'string' ? errObj.code : 'invalid_request',
        error: typeof errObj?.message === 'string' ? errObj.message : 'Bitwarden rotate failed',
      };
    }
    return {
      ok: true,
      vaultStatus: body?.status as BitwardenStatusDTO,
      previousSecurityStamp: String(body?.previousSecurityStamp ?? ''),
      securityStamp: String(body?.securityStamp ?? ''),
    };
  }

  async revokeBitwardenSessionsRpc(): Promise<{ ok: boolean }> {
    return this.bwAuth.revokeAllSessionsResult();
  }

  async resetLegacyMigrationRpc(identityId?: string | null): Promise<{ ok: boolean }> {
    return this.nativeMigrations.resetLegacyMigrationStateResult(identityId);
  }

  async setNativeVaultKeyRpc(payloadJson: string): Promise<RpcJsonResult> {
    return dispatchRpcJson(payloadJson, 'Invalid native vault key payload', (body) =>
      this.nativeMigrations.setNativeVaultKey(body as never),
    );
  }

  async setBridgeKeyRpc(payloadJson: string): Promise<RpcJsonResult> {
    return dispatchRpcJson(payloadJson, 'Invalid bridge key payload', (body) =>
      this.bwAuth.setBridgeKey(body as never),
    );
  }

  async getNativeVaultKeyRpc(): Promise<RpcJsonResult> {
    return responseToRpcJson(this.nativeMigrations.getNativeVaultKey());
  }

  async pendingLegacyImportsRpc(payloadJson: string): Promise<RpcJsonResult> {
    return dispatchRpcJson(payloadJson, 'Invalid legacy pending payload', (body) =>
      internalJson(this.nativeMigrations.pendingLegacyImports(body as never)),
    );
  }

  async markLegacyMigrationCompleteRpc(): Promise<RpcJsonResult> {
    return responseToRpcJson(this.nativeMigrations.markLegacyMigrationComplete());
  }

  async importLegacyVaultRpc(payloadJson: string): Promise<RpcJsonResult> {
    return dispatchRpcJson(payloadJson, 'Invalid legacy import payload', (body) =>
      this.nativeMigrations.importLegacyVault(body as never),
    );
  }

  async listNativeItemsRpc(identityId?: string | null): Promise<RpcJsonResult> {
    const url = new URL('https://do.local/native/items');
    if (identityId) url.searchParams.set('identityId', identityId);
    return responseToRpcJson(
      internalJson({
        ...this.nativeStore.listNativeItems(url),
        legacyMigrated: this.nativeMigrations.isIdentityLegacyMigrated(identityId ?? null),
      }),
    );
  }

  async deltaNativeItemsRpc(queryString: string): Promise<RpcJsonResult> {
    const url = new URL(`https://do.local/native/delta${queryString ? `?${queryString}` : ''}`);
    const identityId = url.searchParams.get('identityId');
    return responseToRpcJson(
      internalJson({
        ...this.nativeStore.deltaNativeItems(url),
        legacyMigrated: this.nativeMigrations.isIdentityLegacyMigrated(identityId),
      }),
    );
  }

  async createNativeItemRpc(payloadJson: string): Promise<RpcJsonResult> {
    return dispatchRpcJson(payloadJson, 'Invalid native item payload', (body) => {
      if (
        body.requireLegacyMigrated === true &&
        !this.nativeMigrations.isIdentityLegacyMigrated(
          typeof body.identityId === 'string' ? body.identityId : null,
        )
      ) {
        return internalError(428, 'legacy_migration_required', 'Legacy vault migration required');
      }
      return this.nativeStore.createNativeItem(body as never);
    });
  }

  async migrateNativeKdfRpc(payloadJson: string): Promise<RpcJsonResult> {
    return dispatchRpcJson(payloadJson, 'Invalid KDF migration payload', (body) => {
      if (
        body.requireLegacyMigrated === true &&
        !this.nativeMigrations.isLegacyMigrationComplete()
      ) {
        return internalError(428, 'legacy_migration_required', 'Legacy vault migration required');
      }
      return this.nativeMigrations.migrateNativeKdf(body as never);
    });
  }

  async updateNativeItemRpc(id: string, payloadJson: string): Promise<RpcJsonResult> {
    return dispatchRpcJson(payloadJson, 'Invalid native item update payload', (body) => {
      if (
        body.requireLegacyMigrated === true &&
        !this.nativeMigrations.isIdentityLegacyMigrated(
          typeof body.identityId === 'string' ? body.identityId : null,
        )
      ) {
        return internalError(428, 'legacy_migration_required', 'Legacy vault migration required');
      }
      return this.nativeStore.updateNativeItem(id, body as never);
    });
  }

  async deleteNativeItemRpc(id: string, queryString: string): Promise<RpcJsonResult> {
    const url = new URL(`https://do.local/native/items/${encodeURIComponent(id)}${queryString ? `?${queryString}` : ''}`);
    if (
      url.searchParams.get('requireLegacyMigrated') === '1' &&
      !this.nativeMigrations.isIdentityLegacyMigrated(url.searchParams.get('identityId'))
    ) {
      return responseToRpcJson(
        internalError(428, 'legacy_migration_required', 'Legacy vault migration required'),
      );
    }
    return responseToRpcJson(this.nativeStore.deleteNativeItem(id, url, {}));
  }

  async bwPreloginRpc(payloadJson: string): Promise<RpcJsonResult> {
    return dispatchRpcJson(payloadJson, 'Invalid prelogin payload', (body) =>
      this.bwTokens.prelogin(body as never),
    );
  }

  async bwIssueTokenRpc(payloadJson: string): Promise<RpcJsonResult> {
    return dispatchRpcJson(payloadJson, 'Invalid token payload', (body) =>
      this.bwTokens.issueToken(body as never),
    );
  }

  async bwSyncRpc(queryString?: string | null): Promise<RpcJsonResult> {
    const url = new URL(`https://do.local/sync${queryString ? `?${queryString}` : ''}`);
    return responseToRpcJson(this.bwStore.sync(url));
  }

  async bwListFoldersRpc(): Promise<RpcJsonResult> {
    return responseToRpcJson(internalJson(this.bwStore.listFolders()));
  }

  async bwCreateFolderRpc(payloadJson: string): Promise<RpcJsonResult> {
    return dispatchRpcJson(payloadJson, 'Invalid folder payload', (body) =>
      this.bwStore.createFolder(body as never),
    );
  }

  async bwGetFolderRpc(id: string): Promise<RpcJsonResult> {
    return responseToRpcJson(this.bwStore.getFolder(id));
  }

  async bwUpdateFolderRpc(id: string, payloadJson: string): Promise<RpcJsonResult> {
    return dispatchRpcJson(payloadJson, 'Invalid folder update payload', (body) =>
      this.bwStore.updateFolder(id, body as never),
    );
  }

  async bwDeleteFolderRpc(id: string): Promise<RpcJsonResult> {
    return responseToRpcJson(this.bwStore.deleteFolder(id));
  }

  async bwListCiphersRpc(origin: string): Promise<RpcJsonResult> {
    const url = new URL(`https://do.local/ciphers?origin=${encodeURIComponent(origin)}`);
    return responseToRpcJson(internalJson(this.bwStore.listCiphers(url)));
  }

  async bwCreateCipherRpc(payloadJson: string): Promise<RpcJsonResult> {
    return dispatchRpcJson(payloadJson, 'Invalid cipher payload', (body) =>
      this.bwStore.createCipher(body as never),
    );
  }

  async bwGetCipherRpc(id: string, origin: string): Promise<RpcJsonResult> {
    const url = new URL(`https://do.local/ciphers/${encodeURIComponent(id)}?origin=${encodeURIComponent(origin)}`);
    return responseToRpcJson(this.bwStore.getCipher(id, url));
  }

  async bwUpdateCipherRpc(id: string, queryString: string, payloadJson: string): Promise<RpcJsonResult> {
    const url = new URL(`https://do.local/ciphers/${encodeURIComponent(id)}${queryString}`);
    return dispatchRpcJson(payloadJson, 'Invalid cipher update payload', (body) =>
      this.bwStore.updateCipher(id, body as never, url),
    );
  }

  async bwSoftDeleteCipherRpc(id: string, queryString: string, payloadJson: string): Promise<RpcJsonResult> {
    const url = new URL(`https://do.local/ciphers/${encodeURIComponent(id)}/delete${queryString}`);
    return dispatchRpcJson(payloadJson, 'Invalid cipher soft-delete payload', (body) =>
      this.bwStore.softDeleteCipher(id, url, body as never),
    );
  }

  async bwRestoreCipherRpc(id: string, queryString: string, payloadJson: string): Promise<RpcJsonResult> {
    const url = new URL(`https://do.local/ciphers/${encodeURIComponent(id)}/restore${queryString}`);
    return dispatchRpcJson(payloadJson, 'Invalid cipher restore payload', (body) =>
      this.bwStore.restoreCipher(id, url, body as never),
    );
  }

  async bwHardDeleteCipherRpc(id: string, queryString: string, payloadJson: string): Promise<RpcJsonResult> {
    const url = new URL(`https://do.local/ciphers/${encodeURIComponent(id)}${queryString}`);
    return dispatchRpcJson(payloadJson, 'Invalid cipher delete payload', (body) =>
      this.bwStore.hardDeleteCipher(id, url, body as never),
    );
  }

  async bwAddAttachmentRpc(cipherId: string, payloadJson: string): Promise<RpcJsonResult> {
    return dispatchRpcJson(payloadJson, 'Invalid attachment payload', (body) =>
      this.bwAttachments.addAttachment(cipherId, body as never),
    );
  }

  async bwGetAttachmentRpc(cipherId: string, attachmentId: string): Promise<RpcJsonResult> {
    return responseToRpcJson(this.bwAttachments.getAttachment(cipherId, attachmentId));
  }

  async bwDeleteAttachmentRpc(cipherId: string, attachmentId: string): Promise<RpcJsonResult> {
    return responseToRpcJson(this.bwAttachments.deleteAttachment(cipherId, attachmentId));
  }

  override async fetch(request: Request): Promise<Response> {
    try {
      return await this.route(request);
    } catch (error) {
      console.error('VaultDO error', error instanceof Error ? error.message : error);
      return internalError(500, 'internal_error', 'Vault storage error');
    }
  }

  private async route(request: Request): Promise<Response> {
    const url = new URL(request.url);
    const path = url.pathname;
    const method = request.method;

    if (method === 'GET' && path === '/status') return internalJson(this.bwAuth.status());
    if (method === 'GET' && path === '/key-material') return this.bwAuth.keyMaterial();
    if (method === 'POST' && path === '/configure') return this.bwAuth.configure(await request.json());
    if (method === 'POST' && path === '/rotate') return this.bwAuth.rotateCredentials(await request.json());
    if (method === 'POST' && path === '/revoke-sessions') return this.bwAuth.revokeAllSessions();
    if (method === 'PUT' && path === '/bridge-key') return this.bwAuth.setBridgeKey(await request.json());

    if (method === 'GET' && path === '/native/key') return this.nativeMigrations.getNativeVaultKey();
    if (method === 'POST' && path === '/native/key') return this.nativeMigrations.setNativeVaultKey(await request.json());
    if (method === 'POST' && path === '/native/legacy-pending') {
      return internalJson(this.nativeMigrations.pendingLegacyImports(await request.json()));
    }
    if (method === 'POST' && path === '/native/legacy-complete') {
      return this.nativeMigrations.markLegacyMigrationComplete();
    }
    if (method === 'POST' && path === '/native/legacy-reset') {
      return this.nativeMigrations.resetLegacyMigrationState(await safeJsonRequest(request));
    }
    if (method === 'POST' && path === '/native/import-legacy') {
      return this.nativeMigrations.importLegacyVault(await request.json());
    }
    if (method === 'GET' && path === '/native/items') {
      const identityId = url.searchParams.get('identityId');
      return internalJson({
        ...this.nativeStore.listNativeItems(url),
        legacyMigrated: this.nativeMigrations.isIdentityLegacyMigrated(identityId),
      });
    }
    if (method === 'GET' && path === '/native/delta') {
      const identityId = url.searchParams.get('identityId');
      return internalJson({
        ...this.nativeStore.deltaNativeItems(url),
        legacyMigrated: this.nativeMigrations.isIdentityLegacyMigrated(identityId),
      });
    }
    if (method === 'POST' && path === '/native/items') {
      const body = (await request.json()) as Record<string, unknown>;
      if (
        body.requireLegacyMigrated === true &&
        !this.nativeMigrations.isIdentityLegacyMigrated(
          typeof body.identityId === 'string' ? body.identityId : null,
        )
      ) {
        return internalError(428, 'legacy_migration_required', 'Legacy vault migration required');
      }
      return this.nativeStore.createNativeItem(body);
    }
    if (method === 'POST' && path === '/native/migrate-kdf') {
      const body = (await request.json()) as Record<string, unknown>;
      if (
        body.requireLegacyMigrated === true &&
        !this.nativeMigrations.isLegacyMigrationComplete()
      ) {
        return internalError(428, 'legacy_migration_required', 'Legacy vault migration required');
      }
      return this.nativeMigrations.migrateNativeKdf(body);
    }
    const nativeItemMatch = /^\/native\/items\/([^/]+)$/.exec(path);
    if (nativeItemMatch) {
      const id = decodeURIComponent(nativeItemMatch[1]);
      if (method === 'PUT') {
        const body = (await request.json()) as Record<string, unknown>;
        if (
          body.requireLegacyMigrated === true &&
          !this.nativeMigrations.isIdentityLegacyMigrated(
            typeof body.identityId === 'string' ? body.identityId : null,
          )
        ) {
          return internalError(428, 'legacy_migration_required', 'Legacy vault migration required');
        }
        return this.nativeStore.updateNativeItem(id, body);
      }
      if (method === 'DELETE') {
        if (
          url.searchParams.get('requireLegacyMigrated') === '1' &&
          !this.nativeMigrations.isIdentityLegacyMigrated(url.searchParams.get('identityId'))
        ) {
          return internalError(428, 'legacy_migration_required', 'Legacy vault migration required');
        }
        return this.nativeStore.deleteNativeItem(id, url, await safeJsonRequest(request));
      }
    }

    if (method === 'POST' && path === '/prelogin') return this.bwTokens.prelogin(await request.json());
    if (method === 'POST' && path === '/token') return this.bwTokens.issueToken(await request.json());
    if (method === 'POST' && path === '/verify-token') return this.bwTokens.verifyToken(await request.json());

    if (method === 'GET' && path === '/sync') return this.bwStore.sync(url);
    if (method === 'GET' && path === '/revision') return this.bwStore.revisionInfo();

    if (method === 'GET' && path === '/folders') return internalJson(this.bwStore.listFolders());
    if (method === 'POST' && path === '/folders') return this.bwStore.createFolder(await request.json());
    const folderMatch = /^\/folders\/([^/]+)$/.exec(path);
    if (folderMatch) {
      const id = decodeURIComponent(folderMatch[1]);
      if (method === 'GET') return this.bwStore.getFolder(id);
      if (method === 'PUT') return this.bwStore.updateFolder(id, await request.json());
      if (method === 'DELETE') return this.bwStore.deleteFolder(id);
    }

    if (method === 'GET' && path === '/ciphers') return internalJson(this.bwStore.listCiphers(url));
    if (method === 'POST' && path === '/ciphers') return this.bwStore.createCipher(await request.json());
    const cipherAttachMatch = /^\/ciphers\/([^/]+)\/attachments(?:\/([^/]+))?$/.exec(path);
    if (cipherAttachMatch) {
      const cipherId = decodeURIComponent(cipherAttachMatch[1]);
      const attachmentId = cipherAttachMatch[2] ? decodeURIComponent(cipherAttachMatch[2]) : null;
      if (!attachmentId && method === 'POST') return this.bwAttachments.addAttachment(cipherId, await request.json());
      if (attachmentId && method === 'GET') return this.bwAttachments.getAttachment(cipherId, attachmentId);
      if (attachmentId && method === 'DELETE') return this.bwAttachments.deleteAttachment(cipherId, attachmentId);
    }
    const cipherMatch = /^\/ciphers\/([^/]+)(?:\/(delete|restore))?$/.exec(path);
    if (cipherMatch) {
      const id = decodeURIComponent(cipherMatch[1]);
      const action = cipherMatch[2] ?? null;
      if (!action && method === 'GET') return this.bwStore.getCipher(id, url);
      if (!action && method === 'PUT') return this.bwStore.updateCipher(id, await request.json(), url);
      if (!action && method === 'DELETE') return this.bwStore.hardDeleteCipher(id, url, await safeJsonRequest(request));
      if (action === 'delete' && method === 'PUT') {
        return this.bwStore.softDeleteCipher(id, url, await safeJsonRequest(request));
      }
      if (action === 'restore' && method === 'PUT') {
        return this.bwStore.restoreCipher(id, url, await safeJsonRequest(request));
      }
    }

    return internalError(404, 'not_found', 'Unknown vault operation');
  }
}
