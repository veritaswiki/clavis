import { internalError, internalJson } from '../../lib/do';
import { safeJsonRequest } from '../../lib/http';
import type { BwAttachmentService } from './bw-attachments';
import type { BwAuthService } from './bw-auth';
import type { BwStoreService } from './bw-store';
import type { BwTokenService } from './bw-tokens';
import type { NativeVaultMigrations } from './native-migrations';
import type { NativeVaultStore } from './native-store';

export interface VaultServices {
  readonly bwAuth: BwAuthService;
  readonly bwTokens: BwTokenService;
  readonly bwStore: BwStoreService;
  readonly bwAttachments: BwAttachmentService;
  readonly nativeStore: NativeVaultStore;
  readonly nativeMigrations: NativeVaultMigrations;
}

const CONTROL_CHAR_RE = /[\u0000-\u001f\u007f]/;

export function safeDecodeSegment(raw: string): string | null {
  try {
    const decoded = decodeURIComponent(raw);
    if (!decoded || CONTROL_CHAR_RE.test(decoded)) return null;
    return decoded;
  } catch {
    return null;
  }
}

export function guardIdentityLegacy(
  services: VaultServices,
  requireFlag: boolean,
  identityId: string | null,
): Response | null {
  if (requireFlag && !services.nativeMigrations.isIdentityLegacyMigrated(identityId)) {
    return internalError(428, 'legacy_migration_required', 'Legacy vault migration required');
  }
  return null;
}

export function guardFullLegacy(services: VaultServices, requireFlag: boolean): Response | null {
  if (requireFlag && !services.nativeMigrations.isLegacyMigrationComplete()) {
    return internalError(428, 'legacy_migration_required', 'Legacy vault migration required');
  }
  return null;
}

export function nativeItemsResponse(services: VaultServices, url: URL, delta: boolean): Response {
  const identityId = url.searchParams.get('identityId');
  const payload = delta
    ? services.nativeStore.deltaNativeItems(url)
    : services.nativeStore.listNativeItems(url);
  return internalJson({
    ...payload,
    legacyMigrated: services.nativeMigrations.isIdentityLegacyMigrated(identityId),
  });
}

export function parseBitwardenRpcError(
  res: Response,
  body: Record<string, unknown> | null,
  fallbackMessage: string,
): { ok: false; status: number; code: string; error: string } {
  const errObj = body?.error as { code?: string; message?: string } | undefined;
  return {
    ok: false,
    status: res.status,
    code: typeof errObj?.code === 'string' ? errObj.code : 'invalid_request',
    error: typeof errObj?.message === 'string' ? errObj.message : fallbackMessage,
  };
}

export async function routeVaultRequest(services: VaultServices, request: Request): Promise<Response> {
  const url = new URL(request.url);
  const path = url.pathname;
  const method = request.method;

  if (method === 'GET' && path === '/status') return internalJson(services.bwAuth.status());
  if (method === 'GET' && path === '/key-material') return services.bwAuth.keyMaterial();
  if (method === 'POST' && path === '/configure') return services.bwAuth.configure(await request.json());
  if (method === 'POST' && path === '/rotate') return services.bwAuth.rotateCredentials(await request.json());
  if (method === 'POST' && path === '/revoke-sessions') return services.bwAuth.revokeAllSessions();
  if (method === 'PUT' && path === '/bridge-key') return services.bwAuth.setBridgeKey(await request.json());

  if (method === 'GET' && path === '/native/key') return services.nativeMigrations.getNativeVaultKey();
  if (method === 'POST' && path === '/native/key') return services.nativeMigrations.setNativeVaultKey(await request.json());
  if (method === 'POST' && path === '/native/legacy-pending') {
    return internalJson(services.nativeMigrations.pendingLegacyImports(await request.json()));
  }
  if (method === 'POST' && path === '/native/legacy-complete') {
    return services.nativeMigrations.markLegacyMigrationComplete();
  }
  if (method === 'POST' && path === '/native/legacy-reset') {
    return services.nativeMigrations.resetLegacyMigrationState(await safeJsonRequest(request));
  }
  if (method === 'POST' && path === '/native/import-legacy') {
    return services.nativeMigrations.importLegacyVault(await request.json());
  }
  if (method === 'GET' && path === '/native/items') return nativeItemsResponse(services, url, false);
  if (method === 'GET' && path === '/native/delta') return nativeItemsResponse(services, url, true);
  if (method === 'POST' && path === '/native/items') {
    const body = (await request.json()) as Record<string, unknown>;
    const blocked = guardIdentityLegacy(
      services,
      body.requireLegacyMigrated === true,
      typeof body.identityId === 'string' ? body.identityId : null,
    );
    return blocked ?? services.nativeStore.createNativeItem(body);
  }
  if (method === 'POST' && path === '/native/migrate-kdf') {
    const body = (await request.json()) as Record<string, unknown>;
    const blocked = guardFullLegacy(services, body.requireLegacyMigrated === true);
    return blocked ?? services.nativeMigrations.migrateNativeKdf(body);
  }

  const nativeItemMatch = /^\/native\/items\/([^/]+)$/.exec(path);
  if (nativeItemMatch) {
    const id = safeDecodeSegment(nativeItemMatch[1]);
    if (!id) return internalError(400, 'invalid_request', 'Malformed path segment');
    if (method === 'PUT') {
      const body = (await request.json()) as Record<string, unknown>;
      const blocked = guardIdentityLegacy(
        services,
        body.requireLegacyMigrated === true,
        typeof body.identityId === 'string' ? body.identityId : null,
      );
      return blocked ?? services.nativeStore.updateNativeItem(id, body);
    }
    if (method === 'DELETE') {
      const blocked = guardIdentityLegacy(
        services,
        url.searchParams.get('requireLegacyMigrated') === '1',
        url.searchParams.get('identityId'),
      );
      return blocked ?? services.nativeStore.deleteNativeItem(id, url, await safeJsonRequest(request));
    }
  }

  if (method === 'POST' && path === '/prelogin') return services.bwTokens.prelogin(await request.json());
  if (method === 'POST' && path === '/token') return services.bwTokens.issueToken(await request.json());
  if (method === 'POST' && path === '/verify-token') return services.bwTokens.verifyToken(await request.json());
  if (method === 'GET' && path === '/sync') return services.bwStore.sync(url);
  if (method === 'GET' && path === '/revision') return services.bwStore.revisionInfo();
  if (method === 'GET' && path === '/folders') return internalJson(services.bwStore.listFolders());
  if (method === 'POST' && path === '/folders') return services.bwStore.createFolder(await request.json());

  const folderMatch = /^\/folders\/([^/]+)$/.exec(path);
  if (folderMatch) {
    const id = safeDecodeSegment(folderMatch[1]);
    if (!id) return internalError(400, 'invalid_request', 'Malformed path segment');
    if (method === 'GET') return services.bwStore.getFolder(id);
    if (method === 'PUT') return services.bwStore.updateFolder(id, await request.json());
    if (method === 'DELETE') return services.bwStore.deleteFolder(id);
  }

  if (method === 'GET' && path === '/ciphers') return internalJson(services.bwStore.listCiphers(url));
  if (method === 'POST' && path === '/ciphers') return services.bwStore.createCipher(await request.json());

  const cipherAttachMatch = /^\/ciphers\/([^/]+)\/attachments(?:\/([^/]+))?$/.exec(path);
  if (cipherAttachMatch) {
    const cipherId = safeDecodeSegment(cipherAttachMatch[1]);
    const attachmentId = cipherAttachMatch[2] ? safeDecodeSegment(cipherAttachMatch[2]) : null;
    if (!cipherId || (cipherAttachMatch[2] && !attachmentId)) {
      return internalError(400, 'invalid_request', 'Malformed path segment');
    }
    if (!attachmentId && method === 'POST') return services.bwAttachments.addAttachment(cipherId, await request.json());
    if (attachmentId && method === 'GET') return services.bwAttachments.getAttachment(cipherId, attachmentId);
    if (attachmentId && method === 'DELETE') return services.bwAttachments.deleteAttachment(cipherId, attachmentId);
  }

  const cipherMatch = /^\/ciphers\/([^/]+)(?:\/(delete|restore))?$/.exec(path);
  if (cipherMatch) {
    const id = safeDecodeSegment(cipherMatch[1]);
    if (!id) return internalError(400, 'invalid_request', 'Malformed path segment');
    const action = cipherMatch[2] ?? null;
    if (!action && method === 'GET') return services.bwStore.getCipher(id, url);
    if (!action && method === 'PUT') return services.bwStore.updateCipher(id, await request.json(), url);
    if (!action && method === 'DELETE') return services.bwStore.hardDeleteCipher(id, url, await safeJsonRequest(request));
    if (action === 'delete' && method === 'PUT') return services.bwStore.softDeleteCipher(id, url, await safeJsonRequest(request));
    if (action === 'restore' && method === 'PUT') return services.bwStore.restoreCipher(id, url, await safeJsonRequest(request));
  }

  return internalError(404, 'not_found', 'Unknown vault operation');
}
