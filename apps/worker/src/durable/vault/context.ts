import {
  type BwKdfType,
  type VaultBlobDTO,
  type VaultItemKind,
} from '@clavis/shared';
import { DoSql, SlidingWindowRateLimiter } from '../../lib/do-sql';
import { nowIso } from '../../lib/ids';

/**
 * Shared SQLite state & atomic transaction context for VaultDO submodules.
 * Keeps canonical revision tracking, meta-table access, rate limiting, and
 * row schemas in one place so Bitwarden and native vault stores share the
 * exact same single-writer consistency guarantees.
 */

export const ACCESS_TOKEN_TTL_SECONDS = 3600;
export const REFRESH_TOKEN_TTL_SECONDS = 30 * 24 * 60 * 60;
const RATE_WINDOW_MS = 15 * 60 * 1000;
const RATE_LOCK_MS = 15 * 60 * 1000;
export const MAX_LOGIN_FAILURES = 5;

export interface AccountRow {
  id: number;
  user_id: string;
  email: string;
  name: string | null;
  master_hash_salt: string;
  master_hash_verifier: string;
  kdf: BwKdfType;
  kdf_iterations: number;
  kdf_memory: number | null;
  kdf_parallelism: number | null;
  enc_key: string;
  enc_private_key: string | null;
  public_key: string | null;
  security_stamp: string;
  jwt_secret: string;
  revision: number;
  created_at: string;
  updated_at: string;
}

export interface RefreshTokenRow {
  token_hash: string;
  device_id: string;
  device_name: string | null;
  created_at: string;
  expires_at: string;
  revoked_at: string | null;
}

export interface FolderRow {
  id: string;
  name: string;
  revision: number;
  revision_date: string;
  created_at: string;
}

export interface CipherRow {
  id: string;
  folder_id: string | null;
  type: number;
  name: string;
  payload_json: string;
  revision: number;
  revision_date: string;
  creation_date: string;
  deleted_date: string | null;
}

export interface AttachmentRow {
  id: string;
  cipher_id: string;
  file_name: string;
  key: string | null;
  size: number;
  r2_key: string;
  created_at: string;
}

export interface NativeItemRow {
  id: string;
  identity_id: string;
  kind: VaultItemKind;
  blob_json: string;
  revision: number;
  native_stale: number;
  deleted_at: string | null;
  created_at: string;
  updated_at: string;
}

export interface NativeTombstoneRow {
  id: string;
  identity_id: string;
  revision: number;
  deleted_at: string;
}

export interface CipherPayload {
  notes: string | null;
  favorite: boolean;
  reprompt: number;
  key: string | null;
  login: Record<string, unknown> | null;
  secureNote: Record<string, unknown> | null;
  card: Record<string, unknown> | null;
  identity: Record<string, unknown> | null;
  sshKey: Record<string, unknown> | null;
  fields: Array<Record<string, unknown>> | null;
  passwordHistory: Array<Record<string, unknown>> | null;
}

export interface BwJwtClaims {
  sub: string;
  email: string;
  sstamp: string;
  scope: string;
  clavis_kind: 'bitwarden';
  iat: number;
  exp: number;
}

export class VaultDb {
  readonly sql: DoSql;
  readonly rateLimiter: SlidingWindowRateLimiter;

  constructor(private readonly ctx: DurableObjectState) {
    this.sql = new DoSql(ctx.storage.sql);
    this.rateLimiter = new SlidingWindowRateLimiter(this.sql, 'bw_rate_limits', {
      windowMs: RATE_WINDOW_MS,
      lockMs: RATE_LOCK_MS,
    });
  }

  transaction<T>(fn: () => T): T {
    return this.ctx.storage.transactionSync(fn);
  }

  account(): AccountRow | null {
    return this.sql.one<AccountRow>('SELECT * FROM bw_account WHERE id = 1');
  }

  getMeta(key: string): string | null {
    return this.sql.one<{ value: string }>('SELECT value FROM vault_meta WHERE key = ?', key)?.value ?? null;
  }

  setMeta(key: string, value: string): void {
    this.sql.exec(
      `INSERT INTO vault_meta (key, value) VALUES (?, ?)
       ON CONFLICT(key) DO UPDATE SET value = excluded.value`,
      key,
      value,
    );
  }

  deleteMeta(key: string): void {
    this.sql.exec('DELETE FROM vault_meta WHERE key = ?', key);
  }

  getBridgeKey(): VaultBlobDTO | null {
    const raw = this.getMeta('bridge_key_json');
    if (!raw) return null;
    try {
      return JSON.parse(raw) as VaultBlobDTO;
    } catch {
      return null;
    }
  }

  canonicalRevision(): number {
    const canonRaw = this.getMeta('canonical_revision');
    const canon = canonRaw ? Number.parseInt(canonRaw, 10) : 0;
    const nativeRaw = this.getMeta('native_revision');
    const nativeRev = nativeRaw ? Number.parseInt(nativeRaw, 10) : 0;
    const bwRev = this.account()?.revision ?? 0;
    return Math.max(
      Number.isFinite(canon) && canon >= 0 ? canon : 0,
      Number.isFinite(nativeRev) && nativeRev >= 0 ? nativeRev : 0,
      bwRev,
    );
  }

  bumpCanonicalRevision(now = nowIso()): number {
    const next = this.canonicalRevision() + 1;
    this.setMeta('canonical_revision', String(next));
    this.setMeta('native_revision', String(next));
    if (this.account()) {
      this.sql.exec('UPDATE bw_account SET revision = ?, updated_at = ? WHERE id = 1', next, now);
    }
    return next;
  }

  activeNativeCountForIdentity(identityId: string): number {
    return (
      this.sql.one<{ count: number }>(
        'SELECT COUNT(*) AS count FROM native_vault_items WHERE identity_id = ? AND deleted_at IS NULL',
        identityId,
      )?.count ?? 0
    );
  }

  attachmentsByCipherMap(): Map<string, AttachmentRow[]> {
    const map = new Map<string, AttachmentRow[]>();
    for (const att of this.sql.all<AttachmentRow>(
      'SELECT * FROM bw_attachments ORDER BY created_at ASC',
    )) {
      const list = map.get(att.cipher_id) ?? [];
      list.push(att);
      map.set(att.cipher_id, list);
    }
    return map;
  }
}
