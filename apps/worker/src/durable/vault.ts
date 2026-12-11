import { DurableObject } from 'cloudflare:workers';
import type { BitwardenStatusDTO } from '@clavis/shared';
import type { Env } from '../env';
import { dispatchRpcJson, internalError, internalJson, parseRpcJsonObject, responseToRpcJson, type RpcJsonResult } from '../lib/do';
import { BwAttachmentService } from './vault/bw-attachments';
import { BwAuthService } from './vault/bw-auth';
import { BwStoreService } from './vault/bw-store';
import { BwTokenService } from './vault/bw-tokens';
import { VaultDb } from './vault/context';
import { NativeVaultMigrations } from './vault/native-migrations';
import { NativeVaultStore } from './vault/native-store';
import { guardFullLegacy, guardIdentityLegacy, nativeItemsResponse, parseBitwardenRpcError, routeVaultRequest, type VaultServices } from './vault/router';
import { migrateVaultSchema } from './vault/schema';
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

function doUrl(path: string, queryString?: string | null): URL {
  const suffix = queryString ? (queryString.startsWith('?') ? queryString : `?${queryString}`) : '';
  return new URL(`https://do.local${path}${suffix}`);
}

export class VaultDO extends DurableObject<Env> implements VaultDORpc {
  private readonly db: VaultDb;
  private readonly services: VaultServices;

  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    this.db = new VaultDb(ctx);
    this.services = {
      bwAuth: new BwAuthService(this.db),
      bwTokens: new BwTokenService(this.db),
      bwStore: new BwStoreService(this.db),
      bwAttachments: new BwAttachmentService(this.db),
      nativeStore: new NativeVaultStore(this.db),
      nativeMigrations: new NativeVaultMigrations(this.db),
    };
    ctx.blockConcurrencyWhile(async () => {
      migrateVaultSchema(this.db.sql);
    });
  }

  private guardNativeBody(body: Record<string, unknown>): Response | null {
    return guardIdentityLegacy(this.services, body.requireLegacyMigrated === true, typeof body.identityId === 'string' ? body.identityId : null);
  }

  async verifyTokenRpc(token: string): Promise<VaultTokenVerifyRpcResult> { return this.services.bwTokens.verifyTokenResult(token); }
  async getRevisionRpc(): Promise<VaultRevisionRpcResult | null> { return this.services.bwStore.getRevisionResult(); }
  async getNativeKeyRpc(): Promise<VaultKeyRpcResult> { return this.services.nativeMigrations.getNativeVaultKeyResult(); }
  async getBitwardenStatusRpc(): Promise<BitwardenStatusDTO> { return this.services.bwAuth.status(); }
  async getBitwardenKeyMaterialRpc(): Promise<BitwardenKeyMaterialRpcResult> { return this.services.bwAuth.keyMaterialResult(); }
  async revokeBitwardenSessionsRpc(): Promise<{ ok: boolean }> { return this.services.bwAuth.revokeAllSessionsResult(); }
  async resetLegacyMigrationRpc(identityId?: string | null): Promise<{ ok: boolean }> { return this.services.nativeMigrations.resetLegacyMigrationStateResult(identityId); }
  async getNativeVaultKeyRpc(): Promise<RpcJsonResult> { return responseToRpcJson(this.services.nativeMigrations.getNativeVaultKey()); }
  async markLegacyMigrationCompleteRpc(): Promise<RpcJsonResult> { return responseToRpcJson(this.services.nativeMigrations.markLegacyMigrationComplete()); }

  async configureBitwardenRpc(payloadJson: string): Promise<BitwardenConfigureRpcResult> {
    const parsed = parseRpcJsonObject(payloadJson, 'Invalid Bitwarden configure payload');
    if (!parsed.ok) return parsed.result;
    const res = await this.services.bwAuth.configure(parsed.value as Parameters<BwAuthService['configure']>[0]);
    const body = (await res.json().catch(() => null)) as Record<string, unknown> | null;
    return res.ok ? { ok: true, vaultStatus: body as unknown as BitwardenStatusDTO } : parseBitwardenRpcError(res, body, 'Bitwarden configure failed');
  }

  async rotateBitwardenRpc(payloadJson: string): Promise<BitwardenRotateRpcResult> {
    const parsed = parseRpcJsonObject(payloadJson, 'Invalid Bitwarden rotate payload');
    if (!parsed.ok) return parsed.result;
    const res = await this.services.bwAuth.rotateCredentials(parsed.value as Parameters<BwAuthService['rotateCredentials']>[0]);
    const body = (await res.json().catch(() => null)) as Record<string, unknown> | null;
    if (!res.ok) return parseBitwardenRpcError(res, body, 'Bitwarden rotate failed');
    return { ok: true, vaultStatus: body?.status as BitwardenStatusDTO, previousSecurityStamp: String(body?.previousSecurityStamp ?? ''), securityStamp: String(body?.securityStamp ?? '') };
  }

  async setNativeVaultKeyRpc(payloadJson: string): Promise<RpcJsonResult> {
    return dispatchRpcJson(payloadJson, 'Invalid native vault key payload', (b) => this.services.nativeMigrations.setNativeVaultKey(b as never));
  }
  async setBridgeKeyRpc(payloadJson: string): Promise<RpcJsonResult> {
    return dispatchRpcJson(payloadJson, 'Invalid bridge key payload', (b) => this.services.bwAuth.setBridgeKey(b as never));
  }
  async pendingLegacyImportsRpc(payloadJson: string): Promise<RpcJsonResult> {
    return dispatchRpcJson(payloadJson, 'Invalid legacy pending payload', (b) => internalJson(this.services.nativeMigrations.pendingLegacyImports(b as never)));
  }
  async importLegacyVaultRpc(payloadJson: string): Promise<RpcJsonResult> {
    return dispatchRpcJson(payloadJson, 'Invalid legacy import payload', (b) => this.services.nativeMigrations.importLegacyVault(b as never));
  }
  async listNativeItemsRpc(identityId?: string | null): Promise<RpcJsonResult> {
    const url = doUrl('/native/items');
    if (identityId) url.searchParams.set('identityId', identityId);
    return responseToRpcJson(nativeItemsResponse(this.services, url, false));
  }
  async deltaNativeItemsRpc(queryString: string): Promise<RpcJsonResult> {
    return responseToRpcJson(nativeItemsResponse(this.services, doUrl('/native/delta', queryString), true));
  }
  async createNativeItemRpc(payloadJson: string): Promise<RpcJsonResult> {
    return dispatchRpcJson(payloadJson, 'Invalid native item payload', (b) => this.guardNativeBody(b) ?? this.services.nativeStore.createNativeItem(b as never));
  }
  async migrateNativeKdfRpc(payloadJson: string): Promise<RpcJsonResult> {
    return dispatchRpcJson(payloadJson, 'Invalid KDF migration payload', (b) => guardFullLegacy(this.services, b.requireLegacyMigrated === true) ?? this.services.nativeMigrations.migrateNativeKdf(b as never));
  }
  async updateNativeItemRpc(id: string, payloadJson: string): Promise<RpcJsonResult> {
    return dispatchRpcJson(payloadJson, 'Invalid native item update payload', (b) => this.guardNativeBody(b) ?? this.services.nativeStore.updateNativeItem(id, b as never));
  }
  async deleteNativeItemRpc(id: string, queryString: string): Promise<RpcJsonResult> {
    const url = doUrl(`/native/items/${encodeURIComponent(id)}`, queryString);
    const blocked = guardIdentityLegacy(this.services, url.searchParams.get('requireLegacyMigrated') === '1', url.searchParams.get('identityId'));
    return responseToRpcJson(blocked ?? this.services.nativeStore.deleteNativeItem(id, url, {}));
  }
  async bwPreloginRpc(payloadJson: string): Promise<RpcJsonResult> {
    return dispatchRpcJson(payloadJson, 'Invalid prelogin payload', (b) => this.services.bwTokens.prelogin(b as never));
  }
  async bwIssueTokenRpc(payloadJson: string): Promise<RpcJsonResult> {
    return dispatchRpcJson(payloadJson, 'Invalid token payload', (b) => this.services.bwTokens.issueToken(b as never));
  }
  async bwSyncRpc(queryString?: string | null): Promise<RpcJsonResult> {
    return responseToRpcJson(this.services.bwStore.sync(doUrl('/sync', queryString)));
  }
  async bwListFoldersRpc(): Promise<RpcJsonResult> { return responseToRpcJson(internalJson(this.services.bwStore.listFolders())); }
  async bwCreateFolderRpc(payloadJson: string): Promise<RpcJsonResult> {
    return dispatchRpcJson(payloadJson, 'Invalid folder payload', (b) => this.services.bwStore.createFolder(b as never));
  }
  async bwGetFolderRpc(id: string): Promise<RpcJsonResult> { return responseToRpcJson(this.services.bwStore.getFolder(id)); }
  async bwUpdateFolderRpc(id: string, payloadJson: string): Promise<RpcJsonResult> {
    return dispatchRpcJson(payloadJson, 'Invalid folder update payload', (b) => this.services.bwStore.updateFolder(id, b as never));
  }
  async bwDeleteFolderRpc(id: string): Promise<RpcJsonResult> { return responseToRpcJson(this.services.bwStore.deleteFolder(id)); }
  async bwListCiphersRpc(origin: string): Promise<RpcJsonResult> {
    return responseToRpcJson(internalJson(this.services.bwStore.listCiphers(doUrl('/ciphers', `origin=${encodeURIComponent(origin)}`))));
  }
  async bwCreateCipherRpc(payloadJson: string): Promise<RpcJsonResult> {
    return dispatchRpcJson(payloadJson, 'Invalid cipher payload', (b) => this.services.bwStore.createCipher(b as never));
  }
  async bwGetCipherRpc(id: string, origin: string): Promise<RpcJsonResult> {
    return responseToRpcJson(this.services.bwStore.getCipher(id, doUrl(`/ciphers/${encodeURIComponent(id)}`, `origin=${encodeURIComponent(origin)}`)));
  }
  async bwUpdateCipherRpc(id: string, queryString: string, payloadJson: string): Promise<RpcJsonResult> {
    return dispatchRpcJson(payloadJson, 'Invalid cipher update payload', (b) => this.services.bwStore.updateCipher(id, b as never, doUrl(`/ciphers/${encodeURIComponent(id)}`, queryString)));
  }
  async bwSoftDeleteCipherRpc(id: string, queryString: string, payloadJson: string): Promise<RpcJsonResult> {
    return dispatchRpcJson(payloadJson, 'Invalid cipher soft-delete payload', (b) => this.services.bwStore.softDeleteCipher(id, doUrl(`/ciphers/${encodeURIComponent(id)}/delete`, queryString), b as never));
  }
  async bwRestoreCipherRpc(id: string, queryString: string, payloadJson: string): Promise<RpcJsonResult> {
    return dispatchRpcJson(payloadJson, 'Invalid cipher restore payload', (b) => this.services.bwStore.restoreCipher(id, doUrl(`/ciphers/${encodeURIComponent(id)}/restore`, queryString), b as never));
  }
  async bwHardDeleteCipherRpc(id: string, queryString: string, payloadJson: string): Promise<RpcJsonResult> {
    return dispatchRpcJson(payloadJson, 'Invalid cipher delete payload', (b) => this.services.bwStore.hardDeleteCipher(id, doUrl(`/ciphers/${encodeURIComponent(id)}`, queryString), b as never));
  }
  async bwAddAttachmentRpc(cipherId: string, payloadJson: string): Promise<RpcJsonResult> {
    return dispatchRpcJson(payloadJson, 'Invalid attachment payload', (b) => this.services.bwAttachments.addAttachment(cipherId, b as never));
  }
  async bwGetAttachmentRpc(cipherId: string, attachmentId: string): Promise<RpcJsonResult> {
    return responseToRpcJson(this.services.bwAttachments.getAttachment(cipherId, attachmentId));
  }
  async bwDeleteAttachmentRpc(cipherId: string, attachmentId: string): Promise<RpcJsonResult> {
    return responseToRpcJson(this.services.bwAttachments.deleteAttachment(cipherId, attachmentId));
  }

  override async fetch(request: Request): Promise<Response> {
    try {
      return await routeVaultRequest(this.services, request);
    } catch (error) {
      console.error('VaultDO error', error instanceof Error ? error.message : error);
      return internalError(500, 'internal_error', 'Vault storage error');
    }
  }
}
