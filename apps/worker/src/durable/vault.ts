import { DurableObject } from 'cloudflare:workers';
import type { BitwardenStatusDTO } from '@clavis/shared';
import type { Env } from '../env';
import { internalError, internalJson } from '../lib/do';
import { safeJsonRequest } from '../lib/http';
import { BwAttachmentService } from './vault/bw-attachments';
import { BwAuthService } from './vault/bw-auth';
import { BwStoreService } from './vault/bw-store';
import { BwTokenService } from './vault/bw-tokens';
import { VaultDb } from './vault/context';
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

/**
 * VaultDO — Single-writer SQLite Durable Object implementing Clavis's
 * authoritative zero-knowledge native vault and clean-room Bitwarden-compatible
 * sync store.
 *
 * Security invariants:
 * - Only stores client-encrypted CipherStrings and native AES-256-GCM blobs.
 * - Worker performs no heavy KDFs (the client runs Argon2id/PBKDF2 before sending
 *   the master password hash; VaultDO verifies a salted HMAC-SHA256 digest).
 * - Bitwarden sync JWTs are signed with an isolated per-DO HS256 secret and
 *   cannot authenticate Clavis web/extension routes.
 * - Single-writer monotonic `canonical_revision` coordinates both native and
 *   Bitwarden tables inside atomic `transactionSync` boundaries (F1, F3, N2, R1).
 */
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
      this.migrate();
    });
  }

  // Strongly-typed hot-path DO RPC methods (share core logic with fetch()).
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
    let parsed: unknown;
    try {
      if (typeof payloadJson !== 'string') throw new TypeError('Expected JSON string');
      parsed = JSON.parse(payloadJson);
    } catch {
      return { ok: false, status: 400, code: 'invalid_json', error: 'Invalid Bitwarden configure payload' };
    }
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      return { ok: false, status: 400, code: 'invalid_json', error: 'Invalid Bitwarden configure payload' };
    }
    const res = await this.bwAuth.configure(parsed as Parameters<BwAuthService['configure']>[0]);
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
    let parsed: unknown;
    try {
      if (typeof payloadJson !== 'string') throw new TypeError('Expected JSON string');
      parsed = JSON.parse(payloadJson);
    } catch {
      return { ok: false, status: 400, code: 'invalid_json', error: 'Invalid Bitwarden rotate payload' };
    }
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      return { ok: false, status: 400, code: 'invalid_json', error: 'Invalid Bitwarden rotate payload' };
    }
    const res = await this.bwAuth.rotateCredentials(
      parsed as Parameters<BwAuthService['rotateCredentials']>[0],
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

  private migrate(): void {
    this.db.sql.exec(`
      CREATE TABLE IF NOT EXISTS bw_account (
        id INTEGER PRIMARY KEY CHECK (id = 1),
        user_id TEXT NOT NULL,
        email TEXT NOT NULL,
        name TEXT,
        master_hash_salt TEXT NOT NULL,
        master_hash_verifier TEXT NOT NULL,
        kdf INTEGER NOT NULL,
        kdf_iterations INTEGER NOT NULL,
        kdf_memory INTEGER,
        kdf_parallelism INTEGER,
        enc_key TEXT NOT NULL,
        enc_private_key TEXT,
        public_key TEXT,
        security_stamp TEXT NOT NULL,
        jwt_secret TEXT NOT NULL,
        revision INTEGER NOT NULL DEFAULT 1,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
      )
    `);
    this.db.sql.exec(`
      CREATE TABLE IF NOT EXISTS bw_refresh_tokens (
        token_hash TEXT PRIMARY KEY,
        device_id TEXT NOT NULL,
        device_name TEXT,
        created_at TEXT NOT NULL,
        expires_at TEXT NOT NULL,
        revoked_at TEXT
      )
    `);
    this.db.sql.exec(`
      CREATE TABLE IF NOT EXISTS bw_folders (
        id TEXT PRIMARY KEY,
        name TEXT NOT NULL,
        revision INTEGER NOT NULL DEFAULT 1,
        revision_date TEXT NOT NULL,
        created_at TEXT NOT NULL
      )
    `);
    this.db.sql.exec(`
      CREATE TABLE IF NOT EXISTS bw_ciphers (
        id TEXT PRIMARY KEY,
        folder_id TEXT,
        type INTEGER NOT NULL,
        name TEXT NOT NULL,
        payload_json TEXT NOT NULL,
        revision INTEGER NOT NULL DEFAULT 1,
        revision_date TEXT NOT NULL,
        creation_date TEXT NOT NULL,
        deleted_date TEXT
      )
    `);
    this.db.sql.exec('CREATE INDEX IF NOT EXISTS bw_ciphers_updated ON bw_ciphers(revision_date DESC)');
    this.db.sql.exec(`
      CREATE TABLE IF NOT EXISTS bw_attachments (
        id TEXT PRIMARY KEY,
        cipher_id TEXT NOT NULL,
        file_name TEXT NOT NULL,
        key TEXT,
        size INTEGER NOT NULL,
        r2_key TEXT NOT NULL,
        created_at TEXT NOT NULL
      )
    `);
    this.db.sql.exec('CREATE INDEX IF NOT EXISTS bw_attachments_cipher ON bw_attachments(cipher_id)');
    this.db.sql.exec(`
      CREATE TABLE IF NOT EXISTS bw_rate_limits (
        key TEXT PRIMARY KEY,
        count INTEGER NOT NULL,
        window_start TEXT NOT NULL,
        locked_until TEXT,
        strikes INTEGER NOT NULL DEFAULT 0
      )
    `);
    try {
      this.db.sql.exec('ALTER TABLE bw_rate_limits ADD COLUMN strikes INTEGER NOT NULL DEFAULT 0');
    } catch {
      // Column already exists.
    }
    this.db.sql.exec(`
      CREATE TABLE IF NOT EXISTS bw_tombstones (
        id TEXT PRIMARY KEY,
        revision INTEGER NOT NULL,
        deleted_at TEXT NOT NULL
      )
    `);
    this.db.sql.exec(`
      CREATE TABLE IF NOT EXISTS vault_meta (
        key TEXT PRIMARY KEY,
        value TEXT NOT NULL
      )
    `);
    this.db.sql.exec(`
      CREATE TABLE IF NOT EXISTS native_vault_items (
        id TEXT PRIMARY KEY,
        identity_id TEXT NOT NULL,
        kind TEXT NOT NULL,
        blob_json TEXT NOT NULL,
        revision INTEGER NOT NULL,
        native_stale INTEGER NOT NULL DEFAULT 0,
        deleted_at TEXT,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
      )
    `);
    const nativeCols = this.db.sql.all<{ name: string }>('PRAGMA table_info(native_vault_items)');
    if (!nativeCols.some((c) => c.name === 'native_stale')) {
      this.db.sql.exec('ALTER TABLE native_vault_items ADD COLUMN native_stale INTEGER NOT NULL DEFAULT 0');
    }
    if (!nativeCols.some((c) => c.name === 'deleted_at')) {
      this.db.sql.exec('ALTER TABLE native_vault_items ADD COLUMN deleted_at TEXT');
    }
    this.db.sql.exec('CREATE INDEX IF NOT EXISTS native_vault_identity ON native_vault_items(identity_id)');
    this.db.sql.exec('CREATE INDEX IF NOT EXISTS native_vault_revision ON native_vault_items(revision)');
    this.db.sql.exec(`
      CREATE TABLE IF NOT EXISTS native_vault_tombstones (
        id TEXT PRIMARY KEY,
        identity_id TEXT NOT NULL,
        revision INTEGER NOT NULL,
        deleted_at TEXT NOT NULL
      )
    `);
    this.db.sql.exec('CREATE INDEX IF NOT EXISTS native_tomb_rev ON native_vault_tombstones(revision)');
    this.db.sql.exec(`
      CREATE TABLE IF NOT EXISTS legacy_imports (
        identity_id TEXT PRIMARY KEY,
        imported_at TEXT NOT NULL
      )
    `);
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

    // Bitwarden account & session control plane
    if (method === 'GET' && path === '/status') return internalJson(this.bwAuth.status());
    if (method === 'GET' && path === '/key-material') return this.bwAuth.keyMaterial();
    if (method === 'POST' && path === '/configure') return this.bwAuth.configure(await request.json());
    if (method === 'POST' && path === '/rotate') return this.bwAuth.rotateCredentials(await request.json());
    if (method === 'POST' && path === '/revoke-sessions') return this.bwAuth.revokeAllSessions();
    if (method === 'PUT' && path === '/bridge-key') return this.bwAuth.setBridgeKey(await request.json());

    // Authoritative native zero-knowledge vault endpoints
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

    // Bitwarden OAuth / sync / folders / ciphers / attachments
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
