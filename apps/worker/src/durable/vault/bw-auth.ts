import {
  BW_KDF_ARGON2ID,
  BW_KDF_PBKDF2,
  bytesToBase64,
  bytesToBase64Url,
  isValidCipherString,
  randomBytes,
  timingSafeEqual,
  type BitwardenKeyMaterialDTO,
  type BitwardenStatusDTO,
  type BwKdfType,
  type VaultBlobDTO,
} from '@clavis/shared';
import { hmacSha256Hex } from '../../lib/crypto';
import { internalError, internalJson } from '../../lib/do';
import { clampInt, normalizeEmail, nowIso } from '../../lib/ids';
import { sanitizeVaultBlob } from '../../lib/vault-validation';
import { isRecord, validateCipherInput, validateCompleteIdSet } from './cipher-codec';
import type {
  AccountRow,
  AttachmentRow,
  CipherPayload,
  CipherRow,
  FolderRow,
  VaultDb,
} from './context';

/**
 * Bitwarden-compatible account setup, safe credential rotation (`rewrap` / `rekey`),
 * session revocation, and bridge-key storage.
 */
export class BwAuthService {
  constructor(private readonly db: VaultDb) {}

  status(): BitwardenStatusDTO {
    const acc = this.db.account();
    const cipherCount =
      this.db.sql.one<{ count: number }>(
        'SELECT COUNT(*) AS count FROM bw_ciphers WHERE deleted_date IS NULL',
      )?.count ?? 0;
    const folderCount =
      this.db.sql.one<{ count: number }>('SELECT COUNT(*) AS count FROM bw_folders')?.count ?? 0;
    const bridgeKey = this.db.getBridgeKey();
    if (!acc) {
      return {
        configured: false,
        email: null,
        kdf: BW_KDF_ARGON2ID,
        kdfIterations: 3,
        kdfMemory: 64,
        kdfParallelism: 4,
        cipherCount: 0,
        folderCount: 0,
        revision: 0,
        updatedAt: null,
        hasPrivateKey: false,
        hasBridgeKey: Boolean(bridgeKey),
      };
    }
    return {
      configured: true,
      email: acc.email,
      kdf: acc.kdf,
      kdfIterations: acc.kdf_iterations,
      kdfMemory: acc.kdf_memory,
      kdfParallelism: acc.kdf_parallelism,
      cipherCount,
      folderCount,
      revision: this.db.canonicalRevision(),
      updatedAt: acc.updated_at,
      hasPrivateKey: Boolean(acc.enc_private_key),
      hasBridgeKey: Boolean(bridgeKey),
    };
  }

  keyMaterial(): Response {
    const acc = this.db.account();
    if (!acc) return internalError(404, 'vault_not_configured', 'Mobile sync vault is not configured');
    const cipherCount =
      this.db.sql.one<{ count: number }>(
        'SELECT COUNT(*) AS count FROM bw_ciphers WHERE deleted_date IS NULL',
      )?.count ?? 0;
    const folderCount =
      this.db.sql.one<{ count: number }>('SELECT COUNT(*) AS count FROM bw_folders')?.count ?? 0;
    return internalJson({
      email: acc.email,
      kdf: acc.kdf,
      kdfIterations: acc.kdf_iterations,
      kdfMemory: acc.kdf_memory,
      kdfParallelism: acc.kdf_parallelism,
      key: acc.enc_key,
      privateKey: acc.enc_private_key,
      publicKey: acc.public_key,
      cipherCount,
      folderCount,
      revision: this.db.canonicalRevision(),
      bridgeKey: this.db.getBridgeKey(),
    } satisfies BitwardenKeyMaterialDTO);
  }

  async configure(body: {
    email?: string;
    name?: string | null;
    masterPasswordHash?: string;
    kdf?: BwKdfType;
    kdfIterations?: number;
    kdfMemory?: number | null;
    kdfParallelism?: number | null;
    key?: string;
    privateKey?: string | null;
    publicKey?: string | null;
    bridgeKey?: VaultBlobDTO | null;
  }): Promise<Response> {
    if (this.db.account()) {
      return internalError(
        409,
        'vault_already_configured',
        'Mobile vault sync is already configured. Use credential rotation (/rotate) with your current passphrase to rewrap the existing vault key without losing data.',
      );
    }
    const email = normalizeEmail(body.email);
    if (!email) return internalError(400, 'invalid_email', 'A valid account email is required');
    if (
      typeof body.masterPasswordHash !== 'string' ||
      body.masterPasswordHash.length < 16 ||
      body.masterPasswordHash.length > 512
    ) {
      return internalError(
        400,
        'invalid_master_hash',
        'A client-derived master password hash is required',
      );
    }
    if (!isValidCipherString(body.key)) {
      return internalError(
        400,
        'invalid_cipher_key',
        'Encrypted symmetric key must be a valid client-encrypted CipherString',
      );
    }
    if (body.privateKey && !isValidCipherString(body.privateKey)) {
      return internalError(
        400,
        'invalid_private_key',
        'Encrypted private key must be a valid CipherString',
      );
    }
    let validatedBridge: VaultBlobDTO | null = null;
    if (body.bridgeKey !== undefined && body.bridgeKey !== null) {
      validatedBridge = sanitizeVaultBlob(body.bridgeKey);
      if (!validatedBridge) {
        return internalError(400, 'invalid_bridge_key', 'Wrapped bridge key blob is invalid');
      }
    }

    const kdf: BwKdfType = body.kdf === BW_KDF_ARGON2ID ? BW_KDF_ARGON2ID : BW_KDF_PBKDF2;
    const kdfIterations =
      kdf === BW_KDF_ARGON2ID
        ? clampInt(body.kdfIterations, 2, 10, 3)
        : clampInt(body.kdfIterations, 100_000, 2_000_000, 600_000);
    const kdfMemory = kdf === BW_KDF_ARGON2ID ? clampInt(body.kdfMemory, 16, 1024, 64) : null;
    const kdfParallelism = kdf === BW_KDF_ARGON2ID ? clampInt(body.kdfParallelism, 1, 16, 4) : null;

    const salt = bytesToBase64(randomBytes(16));
    const verifier = await hmacSha256Hex(salt, body.masterPasswordHash);
    const now = nowIso();
    const userId = crypto.randomUUID();
    const securityStamp = crypto.randomUUID();
    const jwtSecret = bytesToBase64Url(randomBytes(32));

    this.db.transaction(() => {
      const initialRev = this.db.bumpCanonicalRevision(now);
      this.db.sql.exec(
        `INSERT INTO bw_account
          (id, user_id, email, name, master_hash_salt, master_hash_verifier, kdf, kdf_iterations,
           kdf_memory, kdf_parallelism, enc_key, enc_private_key, public_key, security_stamp,
           jwt_secret, revision, created_at, updated_at)
         VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        userId,
        email,
        typeof body.name === 'string' ? body.name.trim().slice(0, 80) || null : null,
        salt,
        verifier,
        kdf,
        kdfIterations,
        kdfMemory,
        kdfParallelism,
        String(body.key),
        body.privateKey ?? null,
        body.publicKey ?? null,
        securityStamp,
        jwtSecret,
        initialRev,
        now,
        now,
      );
      if (validatedBridge) {
        this.db.setMeta('bridge_key_json', JSON.stringify(validatedBridge));
      }
    });

    return internalJson(this.status(), 201);
  }

  /**
   * Safe credential rotation (R1): supports both `rewrap` (keep symmetric key) and
   * atomic `rekey` (re-encrypt all ciphers, folders, attachments, and private/bridge keys).
   */
  async rotateCredentials(body: {
    currentMasterPasswordHash?: string;
    newMasterPasswordHash?: string;
    email?: string;
    name?: string | null;
    kdf?: BwKdfType;
    kdfIterations?: number;
    kdfMemory?: number | null;
    kdfParallelism?: number | null;
    key?: string;
    privateKey?: string | null;
    publicKey?: string | null;
    bridgeKey?: VaultBlobDTO | null;
    mode?: 'rewrap' | 'rekey';
    expectedRevision?: number;
    ciphers?: Array<Record<string, unknown>>;
    folders?: Array<{ id: string; name: string }>;
    attachments?: Array<{ cipherId: string; id: string; fileName: string; key?: string | null }>;
  }): Promise<Response> {
    const acc = this.db.account();
    if (!acc) return internalError(404, 'vault_not_configured', 'Mobile sync vault is not configured');

    if (
      typeof body.currentMasterPasswordHash !== 'string' ||
      body.currentMasterPasswordHash.length < 16 ||
      body.currentMasterPasswordHash.length > 512
    ) {
      return internalError(
        400,
        'current_password_required',
        'Current sync passphrase verification is required before rotating credentials',
      );
    }
    const candidateCurrent = await hmacSha256Hex(acc.master_hash_salt, body.currentMasterPasswordHash);
    if (!timingSafeEqual(candidateCurrent, acc.master_hash_verifier)) {
      return internalError(401, 'invalid_credentials', 'Current sync passphrase is incorrect');
    }

    if (
      typeof body.newMasterPasswordHash !== 'string' ||
      body.newMasterPasswordHash.length < 16 ||
      body.newMasterPasswordHash.length > 512
    ) {
      return internalError(400, 'invalid_master_hash', 'New master password hash is required');
    }
    if (!isValidCipherString(body.key)) {
      return internalError(
        400,
        'invalid_cipher_key',
        'Rewrapped symmetric key must be a valid client-encrypted CipherString',
      );
    }
    if (body.privateKey !== undefined && body.privateKey !== null && !isValidCipherString(body.privateKey)) {
      return internalError(400, 'invalid_private_key', 'Encrypted private key must be a valid CipherString');
    }

    const email = body.email ? normalizeEmail(body.email) : acc.email;
    if (!email) return internalError(400, 'invalid_email', 'A valid account email is required');

    let validatedBridge: VaultBlobDTO | null | undefined;
    if (body.bridgeKey !== undefined) {
      if (body.bridgeKey === null) {
        validatedBridge = null;
      } else {
        const valid = sanitizeVaultBlob(body.bridgeKey);
        if (!valid) return internalError(400, 'invalid_bridge_key', 'Wrapped bridge key blob is invalid');
        validatedBridge = valid;
      }
    }

    const mode = body.mode === 'rekey' ? 'rekey' : 'rewrap';
    const parsedRekeyCiphers: Array<{
      id: string;
      folderId: string | null;
      type: number;
      name: string;
      payload: CipherPayload;
    }> = [];
    const parsedRekeyFolders: Array<{ id: string; name: string }> = [];
    const parsedRekeyAttachments: Array<{
      id: string;
      cipherId: string;
      fileName: string;
      key: string | null;
    }> = [];

    if (mode === 'rekey') {
      const checkError = this.validateRekeyBatch(
        acc,
        body,
        validatedBridge,
        parsedRekeyCiphers,
        parsedRekeyFolders,
        parsedRekeyAttachments,
      );
      if (checkError) return checkError;
    }

    const kdf: BwKdfType = body.kdf === BW_KDF_ARGON2ID ? BW_KDF_ARGON2ID : BW_KDF_PBKDF2;
    const kdfIterations =
      kdf === BW_KDF_ARGON2ID
        ? clampInt(body.kdfIterations, 2, 10, 3)
        : clampInt(body.kdfIterations, 100_000, 2_000_000, 600_000);
    const kdfMemory = kdf === BW_KDF_ARGON2ID ? clampInt(body.kdfMemory, 16, 1024, 64) : null;
    const kdfParallelism = kdf === BW_KDF_ARGON2ID ? clampInt(body.kdfParallelism, 1, 16, 4) : null;

    const salt = bytesToBase64(randomBytes(16));
    const verifier = await hmacSha256Hex(salt, body.newMasterPasswordHash);
    const now = nowIso();
    const newStamp = crypto.randomUUID();
    const newJwtSecret = bytesToBase64Url(randomBytes(32));

    const nextPrivateKey = body.privateKey !== undefined ? body.privateKey : acc.enc_private_key;
    const nextPublicKey = body.publicKey !== undefined ? body.publicKey : acc.public_key;
    const nextName =
      body.name !== undefined
        ? typeof body.name === 'string'
          ? body.name.trim().slice(0, 80) || null
          : null
        : acc.name;

    let rekeyConflict = false;
    this.db.transaction(() => {
      if (mode === 'rekey' && typeof body.expectedRevision === 'number') {
        if (this.db.canonicalRevision() !== body.expectedRevision) {
          rekeyConflict = true;
          return;
        }
      }
      const nextRevision = this.db.bumpCanonicalRevision(now);
      this.db.sql.exec(
        `UPDATE bw_account SET
          email = ?, name = ?, master_hash_salt = ?, master_hash_verifier = ?,
          kdf = ?, kdf_iterations = ?, kdf_memory = ?, kdf_parallelism = ?,
          enc_key = ?, enc_private_key = ?, public_key = ?,
          security_stamp = ?, jwt_secret = ?, revision = ?, updated_at = ?
         WHERE id = 1`,
        email,
        nextName,
        salt,
        verifier,
        kdf,
        kdfIterations,
        kdfMemory,
        kdfParallelism,
        String(body.key),
        nextPrivateKey,
        nextPublicKey,
        newStamp,
        newJwtSecret,
        nextRevision,
        now,
      );
      if (mode === 'rekey') {
        for (const c of parsedRekeyCiphers) {
          this.db.sql.exec(
            'UPDATE bw_ciphers SET folder_id = ?, type = ?, name = ?, payload_json = ?, revision = ?, revision_date = ? WHERE id = ?',
            c.folderId,
            c.type,
            c.name,
            JSON.stringify(c.payload),
            nextRevision,
            now,
            c.id,
          );
          this.db.sql.exec(
            'UPDATE native_vault_items SET revision = ?, updated_at = ? WHERE id = ?',
            nextRevision,
            now,
            c.id,
          );
        }
        for (const f of parsedRekeyFolders) {
          this.db.sql.exec(
            'UPDATE bw_folders SET name = ?, revision = ?, revision_date = ? WHERE id = ?',
            f.name,
            nextRevision,
            now,
            f.id,
          );
        }
        for (const a of parsedRekeyAttachments) {
          this.db.sql.exec(
            'UPDATE bw_attachments SET file_name = ?, key = ? WHERE id = ? AND cipher_id = ?',
            a.fileName,
            a.key,
            a.id,
            a.cipherId,
          );
        }
      }
      if (validatedBridge !== undefined) {
        if (validatedBridge === null) this.db.deleteMeta('bridge_key_json');
        else this.db.setMeta('bridge_key_json', JSON.stringify(validatedBridge));
      }
      this.db.sql.exec('UPDATE bw_refresh_tokens SET revoked_at = ? WHERE revoked_at IS NULL', now);
    });

    if (rekeyConflict) {
      return internalError(
        409,
        'rekey_revision_conflict',
        'Vault was modified concurrently during rekey. Refresh and retry.',
      );
    }

    return internalJson({
      status: this.status(),
      previousSecurityStamp: acc.security_stamp,
      securityStamp: newStamp,
    });
  }

  setBridgeKey(body: { bridgeKey?: VaultBlobDTO | null }): Response {
    if (body.bridgeKey === null) {
      this.db.deleteMeta('bridge_key_json');
      return internalJson({ ok: true, hasBridgeKey: false });
    }
    const valid = sanitizeVaultBlob(body.bridgeKey);
    if (!valid) return internalError(400, 'invalid_bridge_key', 'Wrapped bridge key blob is invalid');
    this.db.setMeta('bridge_key_json', JSON.stringify(valid));
    return internalJson({ ok: true, hasBridgeKey: true });
  }

  revokeAllSessions(): Response {
    const acc = this.db.account();
    if (!acc) return internalJson({ ok: true });
    const now = nowIso();
    const newStamp = crypto.randomUUID();
    const newSecret = bytesToBase64Url(randomBytes(32));
    this.db.transaction(() => {
      this.db.sql.exec(
        'UPDATE bw_account SET security_stamp = ?, jwt_secret = ?, updated_at = ? WHERE id = 1',
        newStamp,
        newSecret,
        now,
      );
      this.db.sql.exec('UPDATE bw_refresh_tokens SET revoked_at = ? WHERE revoked_at IS NULL', now);
    });
    return internalJson({ ok: true });
  }

  private validateRekeyBatch(
    acc: AccountRow,
    body: {
      expectedRevision?: number;
      privateKey?: string | null;
      ciphers?: Array<Record<string, unknown>>;
      folders?: Array<{ id: string; name: string }>;
      attachments?: Array<{ cipherId: string; id: string; fileName: string; key?: string | null }>;
    },
    validatedBridge: VaultBlobDTO | null | undefined,
    outCiphers: Array<{ id: string; folderId: string | null; type: number; name: string; payload: CipherPayload }>,
    outFolders: Array<{ id: string; name: string }>,
    outAttachments: Array<{ id: string; cipherId: string; fileName: string; key: string | null }>,
  ): Response | null {
    const currentRev = this.db.canonicalRevision();
    if (typeof body.expectedRevision !== 'number' || body.expectedRevision !== currentRev) {
      return internalError(
        409,
        'revision_conflict',
        `Vault revision changed during key rotation (current ${currentRev})`,
      );
    }
    if (acc.enc_private_key && !body.privateKey) {
      return internalError(
        400,
        'private_key_migration_required',
        'Re-encrypted private key must be supplied during full data-key rotation',
      );
    }
    if (this.db.getBridgeKey() && validatedBridge === undefined) {
      return internalError(
        400,
        'bridge_key_migration_required',
        'Re-wrapped bridgeKey (or null to clear) must be supplied during full data-key rotation',
      );
    }

    const existingCiphers = this.db.sql.all<CipherRow>('SELECT * FROM bw_ciphers');
    const cipherCheck = validateCompleteIdSet({
      existingIds: new Set(existingCiphers.map((c) => c.id)),
      supplied: Array.isArray(body.ciphers) ? body.ciphers : [],
      getKey: (raw) => (isRecord(raw) && typeof raw.id === 'string' ? raw.id : null),
      parseEntry: (raw, id) => {
        const parsed = validateCipherInput(raw);
        return parsed.ok
          ? { ok: true, value: { id, ...parsed.value } }
          : { ok: false, code: 'invalid_cipher', error: parsed.error };
      },
      entityLabel: 'cipher',
      incompleteMessage: 'Full key rotation must include every existing cipher atomically',
      incompleteUniqueMessage: 'Full key rotation must include every unique cipher',
      invalidCode: 'invalid_migration_cipher',
      invalidMessage: 'Unknown or missing cipher in migration batch',
    });
    if (!cipherCheck.ok) return cipherCheck.response;
    outCiphers.push(...cipherCheck.items);

    const existingFolders = this.db.sql.all<FolderRow>('SELECT * FROM bw_folders');
    const folderCheck = validateCompleteIdSet({
      existingIds: new Set(existingFolders.map((f) => f.id)),
      supplied: Array.isArray(body.folders) ? body.folders : [],
      getKey: (f) => (f && typeof f.id === 'string' ? f.id : null),
      parseEntry: (f, id) =>
        isValidCipherString(f.name)
          ? { ok: true, value: { id, name: f.name } }
          : { ok: false, error: 'Invalid folder in migration batch' },
      entityLabel: 'folder',
      incompleteMessage: 'Full key rotation must include every existing folder atomically',
      incompleteUniqueMessage: 'Full key rotation must include every unique folder',
      invalidCode: 'invalid_migration_folder',
      invalidMessage: 'Invalid folder in migration batch',
    });
    if (!folderCheck.ok) return folderCheck.response;
    outFolders.push(...folderCheck.items);

    const existingAttachments = this.db.sql.all<AttachmentRow>('SELECT * FROM bw_attachments');
    const attCheck = validateCompleteIdSet({
      existingIds: new Set(existingAttachments.map((a) => `${a.cipher_id}:${a.id}`)),
      supplied: Array.isArray(body.attachments) ? body.attachments : [],
      getKey: (a) => (a ? `${a.cipherId}:${a.id}` : null),
      parseEntry: (a) =>
        isValidCipherString(a.fileName) &&
        (a.key === undefined || a.key === null || isValidCipherString(a.key))
          ? { ok: true, value: { id: a.id, cipherId: a.cipherId, fileName: a.fileName, key: a.key ?? null } }
          : { ok: false, error: 'Invalid attachment in migration batch' },
      entityLabel: 'attachment',
      incompleteMessage: 'Full key rotation must include every existing attachment atomically',
      incompleteUniqueMessage: 'Full key rotation must include every unique attachment',
      invalidCode: 'invalid_migration_attachment',
      invalidMessage: 'Invalid attachment in migration batch',
    });
    if (!attCheck.ok) return attCheck.response;
    outAttachments.push(...attCheck.items);
    return null;
  }
}
