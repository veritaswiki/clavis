import { DurableObject } from 'cloudflare:workers';
import type { AliasStatus, IdentityDTO, MailSummaryDTO, TraceSenderDTO } from '@clavis/shared';
import type { InboundMailRecord } from '../email/types';
import type { Env } from '../env';
import { getVaultStub } from '../lib/account';
import { doRpc, internalError, internalJson, parseRpcJsonObject, responseToRpcJson, type RpcJsonResult } from '../lib/do';
import { DoSql } from '../lib/do-sql';
import { canTransition } from '../lib/domain';
import { nowIso } from '../lib/ids';
import {
  deleteMail,
  getMail,
  getMailResult,
  insertMail,
  insertMailResult,
  latestOtp,
  listMail,
  listMailResult,
  markRead,
  markReadResult,
  purgeMailBefore,
  setMailArchived,
  traceSenders,
} from './identity/mail';
import {
  createVaultItem,
  deleteVaultItem,
  exportLegacyVault,
  type IdentityRow,
  type IdentityStore,
} from './identity/vault';
import type {
  GetMailRpcResult,
  IdentityDORpc,
  InsertMailRpcResult,
  ListMailRpcInput,
  MarkReadRpcResult,
  UpdateIdentityRpcResult,
  UpdateLocalIdentityRpcInput,
} from './rpc-contracts';

/**
 * IdentityDO owns one alias: its strict origin binding, status, encrypted
 * vault blobs, and received mail metadata. Every vault operation is scoped to
 * this object, so a ciphertext from identity A cannot be read through B.
 */
export class IdentityDO extends DurableObject<Env> implements IdentityDORpc {
  private readonly db: DoSql;
  private readonly store: IdentityStore;

  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    this.db = new DoSql(ctx.storage.sql);
    this.store = {
      db: this.db,
      storage: ctx.storage,
      identityRow: () => this.identityRow(),
      toIdentity: (row) => this.toIdentity(row),
      vaultCount: () => this.vaultCount(),
    };
    ctx.blockConcurrencyWhile(async () => {
      this.migrate();
    });
  }

  // Strongly-typed hot-path DO RPC methods (share core logic with fetch()).
  async updateIdentityRpc(input: UpdateLocalIdentityRpcInput): Promise<UpdateIdentityRpcResult> {
    return this.updateIdentityResult(input);
  }

  async insertMailRpc(message: InboundMailRecord): Promise<InsertMailRpcResult> {
    return insertMailResult(this.store, message);
  }

  async listMailRpc(
    options?: ListMailRpcInput,
  ): Promise<{ items: MailSummaryDTO[]; nextCursor: string | null }> {
    return listMailResult(this.store, options);
  }

  async getMailRpc(id: string): Promise<GetMailRpcResult> {
    return getMailResult(this.store, id);
  }

  async markReadRpc(id: string): Promise<MarkReadRpcResult> {
    return markReadResult(this.store, id);
  }

  async latestOtpRpc(): Promise<MailSummaryDTO | null> {
    return latestOtp(this.store);
  }

  async traceSendersRpc(): Promise<TraceSenderDTO[]> {
    return traceSenders(this.store);
  }

  async initIdentityRpc(payloadJson: string): Promise<RpcJsonResult> {
    const parsed = parseRpcJsonObject(payloadJson, 'Invalid identity init payload');
    if (!parsed.ok) return parsed.result;
    return responseToRpcJson(this.init(parsed.value as { identity?: IdentityDTO }));
  }

  async setMailArchivedRpc(id: string, archived: boolean): Promise<RpcJsonResult> {
    return responseToRpcJson(setMailArchived(this.store, id, { archived }));
  }

  async deleteMailRpc(id: string): Promise<RpcJsonResult> {
    return responseToRpcJson(deleteMail(this.store, id));
  }

  async purgeMailBeforeRpc(cutoffIso: string): Promise<RpcJsonResult> {
    return responseToRpcJson(purgeMailBefore(this.store, { cutoffIso }));
  }

  async exportLegacyVaultRpc(): Promise<RpcJsonResult> {
    return responseToRpcJson(internalJson(exportLegacyVault(this.store)));
  }

  private migrate(): void {
    this.db.exec(
      `CREATE TABLE IF NOT EXISTS identity (
        id TEXT PRIMARY KEY,
        label TEXT NOT NULL,
        site TEXT NOT NULL,
        origin TEXT NOT NULL,
        registrable_domain TEXT NOT NULL,
        alias TEXT NOT NULL,
        status TEXT NOT NULL,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        message_count INTEGER NOT NULL DEFAULT 0,
        last_received_at TEXT
      )`,
    );
    this.db.exec(
      `CREATE TABLE IF NOT EXISTS vault_items (
        id TEXT PRIMARY KEY,
        kind TEXT NOT NULL,
        blob_json TEXT NOT NULL,
        revision INTEGER NOT NULL DEFAULT 1,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
      )`,
    );
    const cols = this.db.all<{ name: string }>('PRAGMA table_info(vault_items)');
    if (!cols.some((col) => col.name === 'revision')) {
      this.db.exec('ALTER TABLE vault_items ADD COLUMN revision INTEGER NOT NULL DEFAULT 1');
    }
    this.db.exec(
      `CREATE TABLE IF NOT EXISTS vault_tombstones (
        id TEXT PRIMARY KEY,
        revision INTEGER NOT NULL,
        deleted_at TEXT NOT NULL
      )`,
    );
    this.db.exec('CREATE INDEX IF NOT EXISTS vault_items_updated ON vault_items(updated_at DESC)');
    this.db.exec(
      `CREATE TABLE IF NOT EXISTS messages (
        id TEXT PRIMARY KEY,
        identity_id TEXT NOT NULL,
        rfc_message_id TEXT,
        message_id_hash TEXT NOT NULL UNIQUE,
        from_addr TEXT NOT NULL,
        from_name TEXT,
        reply_to TEXT,
        to_addr TEXT NOT NULL,
        subject TEXT NOT NULL,
        received_at TEXT NOT NULL,
        spf TEXT NOT NULL,
        dkim TEXT NOT NULL,
        dmarc TEXT NOT NULL,
        auth_json TEXT NOT NULL,
        trust TEXT NOT NULL,
        sender_alignment TEXT NOT NULL,
        otp_code TEXT,
        otp_confidence INTEGER,
        links_json TEXT NOT NULL,
        r2_key TEXT NOT NULL,
        images_key TEXT,
        size INTEGER NOT NULL,
        snippet TEXT NOT NULL,
        has_html INTEGER NOT NULL,
        text_body TEXT NOT NULL,
        read_at TEXT,
        archived_at TEXT,
        attachments_json TEXT,
        created_at TEXT NOT NULL
      )`,
    );
    const msgCols = this.db.all<{ name: string }>('PRAGMA table_info(messages)');
    if (!msgCols.some((col) => col.name === 'archived_at')) {
      this.db.exec('ALTER TABLE messages ADD COLUMN archived_at TEXT');
    }
    if (!msgCols.some((col) => col.name === 'attachments_json')) {
      this.db.exec('ALTER TABLE messages ADD COLUMN attachments_json TEXT');
    }
    this.db.exec(
      'CREATE INDEX IF NOT EXISTS messages_received ON messages(received_at DESC, id DESC)',
    );
    this.db.exec('CREATE INDEX IF NOT EXISTS messages_from ON messages(from_addr)');
    this.db.exec('CREATE INDEX IF NOT EXISTS messages_archived ON messages(archived_at, received_at DESC)');
  }

  override async fetch(request: Request): Promise<Response> {
    try {
      return await this.route(request);
    } catch (error) {
      console.error('IdentityDO error', error instanceof Error ? error.message : error);
      return internalError(500, 'internal_error', 'Identity storage error');
    }
  }

  private async route(request: Request): Promise<Response> {
    const url = new URL(request.url);
    const path = url.pathname;
    const method = request.method;
    const s = this.store;

    if (method === 'POST' && path === '/init') return this.init(await request.json());
    if (method === 'PATCH' && path === '/identity') return this.updateIdentity(await request.json());

    if (method === 'GET' && path === '/vault/export') return internalJson(exportLegacyVault(s));
    if (method === 'POST' && path === '/vault') {
      const res = createVaultItem(s, await request.json());
      if (res.status === 201 && this.env?.VAULT) {
        const idToReset = this.identityRow()?.id ?? null;
        await doRpc('vault.resetLegacyMigration', () =>
          getVaultStub(this.env).resetLegacyMigrationRpc(idToReset),
        ).catch(() => undefined);
      }
      return res;
    }
    const vaultMatch = /^\/vault\/([^/]+)$/.exec(path);
    if (vaultMatch) {
      const id = decodeURIComponent(vaultMatch[1]);
      if (method === 'DELETE') {
        const res = deleteVaultItem(s, id, url);
        if (res.status === 200 && this.env?.VAULT) {
          const idToReset = this.identityRow()?.id ?? null;
          await doRpc('vault.resetLegacyMigration', () =>
            getVaultStub(this.env).resetLegacyMigrationRpc(idToReset),
          ).catch(() => undefined);
        }
        return res;
      }
    }

    if (method === 'POST' && path === '/mail') return insertMail(s, await request.json());
    if (method === 'GET' && path === '/mail') return internalJson(listMail(s, url));
    if (method === 'GET' && path === '/mail/latest-otp') return internalJson(latestOtp(s));
    if (method === 'POST' && path === '/mail/purge') return purgeMailBefore(s, await request.json());
    if (method === 'GET' && path === '/trace') return internalJson(traceSenders(s));
    const mailMatch = /^\/mail\/([^/]+)(?:\/(read|archive))?$/.exec(path);
    if (mailMatch) {
      const id = decodeURIComponent(mailMatch[1]);
      if (!mailMatch[2] && method === 'GET') return getMail(s, id);
      if (!mailMatch[2] && method === 'DELETE') return deleteMail(s, id);
      if (mailMatch[2] === 'read' && method === 'POST') return markRead(s, id);
      if (mailMatch[2] === 'archive' && method === 'POST') {
        return setMailArchived(s, id, await request.json());
      }
    }

    return internalError(404, 'not_found', 'Unknown identity operation');
  }

  private init(body: { identity?: IdentityDTO }): Response {
    const identity = body.identity;
    if (!identity || !identity.id) {
      return internalError(400, 'invalid_identity', 'Identity data is required');
    }
    const existing = this.identityRow();
    if (existing) return internalJson(this.toIdentity(existing));
    this.db.exec(
      `INSERT INTO identity
        (id, label, site, origin, registrable_domain, alias, status, created_at, updated_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      identity.id,
      identity.label,
      identity.site,
      identity.origin,
      identity.registrableDomain,
      identity.alias,
      identity.status,
      identity.createdAt,
      identity.updatedAt,
    );
    return internalJson(this.toIdentity(this.identityRow()));
  }

  private updateIdentityResult(rawBody: unknown): UpdateIdentityRpcResult {
    const row = this.identityRow();
    if (!row) {
      return { ok: false, status: 404, code: 'identity_not_found', error: 'Identity is not initialized' };
    }
    const body = (rawBody && typeof rawBody === 'object' ? rawBody : {}) as {
      status?: AliasStatus;
      label?: unknown;
    };
    const status = body.status ?? row.status;
    if (status !== 'active' && status !== 'paused' && status !== 'revoked') {
      return { ok: false, status: 400, code: 'invalid_status', error: 'Unknown alias status' };
    }
    if (!canTransition(row.status, status)) {
      return {
        ok: false,
        status: 409,
        code: 'invalid_transition',
        error: `Cannot change a ${row.status} alias to ${status}`,
      };
    }
    const label = typeof body.label === 'string' ? body.label.trim().slice(0, 60) : row.label;
    this.db.exec(
      'UPDATE identity SET status = ?, label = ?, updated_at = ? WHERE id = ?',
      status,
      label || row.label,
      nowIso(),
      row.id,
    );
    return { ok: true, identity: this.toIdentity(this.identityRow()) };
  }

  private updateIdentity(body: { status?: AliasStatus; label?: string }): Response {
    const result = this.updateIdentityResult(body);
    if (!result.ok || !result.identity) {
      return internalError(
        result.status ?? 400,
        result.code ?? 'invalid_request',
        result.error ?? 'Failed to update identity',
      );
    }
    return internalJson(result.identity);
  }

  private identityRow(): IdentityRow | null {
    return this.db.all<IdentityRow>('SELECT * FROM identity LIMIT 1')[0] ?? null;
  }

  private toIdentity(row: IdentityRow | null): IdentityDTO {
    if (!row) throw new Error('Identity row missing');
    return {
      id: row.id,
      label: row.label,
      site: row.site,
      origin: row.origin,
      registrableDomain: row.registrable_domain,
      alias: row.alias,
      status: row.status,
      createdAt: row.created_at,
      updatedAt: row.updated_at,
      messageCount: row.message_count,
      lastReceivedAt: row.last_received_at,
      vaultItemCount: this.vaultCount(),
    };
  }

  private vaultCount(): number {
    return this.db.all<{ count: number }>('SELECT COUNT(*) AS count FROM vault_items')[0]?.count ?? 0;
  }
}
