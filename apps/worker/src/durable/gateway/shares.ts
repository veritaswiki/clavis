import type { SecretShareDTO, SecretSharePublicDTO, ShareCryptoVersion } from '@clavis/shared';
import { internalError, internalJson } from '../../lib/do';
import type { DoSql } from '../../lib/do-sql';
import { clampInt, futureIso, nowIso } from '../../lib/ids';
import type { ClaimShareRpcResult, CreateShareRpcResult } from '../rpc-contracts';
import { toShareDto, type ShareRow } from './types';

const MAX_SHARE_LABEL_LENGTH = 120;
const MAX_SHARE_ENVELOPE_LENGTH = 65_536;
const MAX_SHARE_JWK_JSON_LENGTH = 8192;

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function normalizeSenderPublicKeyJwkJson(
  rawJson: unknown,
  rawObj: unknown,
): { ok: true; value: string | null } | { ok: false } {
  if (rawJson !== undefined && rawJson !== null) {
    if (typeof rawJson !== 'string' || rawJson.length > MAX_SHARE_JWK_JSON_LENGTH) {
      return { ok: false };
    }
    try {
      const parsed: unknown = JSON.parse(rawJson);
      if (!isPlainObject(parsed)) return { ok: false };
      return { ok: true, value: rawJson };
    } catch {
      return { ok: false };
    }
  }
  if (rawObj !== undefined && rawObj !== null) {
    if (!isPlainObject(rawObj)) return { ok: false };
    try {
      const serialized = JSON.stringify(rawObj);
      if (!serialized || serialized.length > MAX_SHARE_JWK_JSON_LENGTH) {
        return { ok: false };
      }
      return { ok: true, value: serialized };
    } catch {
      return { ok: false };
    }
  }
  return { ok: true, value: null };
}

function parseStoredJwk(raw: string | null | undefined): JsonWebKey | null {
  if (!raw) return null;
  try {
    const parsed: unknown = JSON.parse(raw);
    return isPlainObject(parsed) ? (parsed as unknown as JsonWebKey) : null;
  } catch {
    return null;
  }
}

export class SecretShareStore {
  constructor(private readonly sql: DoSql) {}

  listSharesResult(): { items: SecretShareDTO[] } {
    const rows = this.sql.all<ShareRow>('SELECT * FROM secret_shares ORDER BY created_at DESC');
    return { items: rows.map(toShareDto) };
  }

  listShares(): Response {
    return internalJson(this.listSharesResult());
  }

  createShareResult(rawBody: unknown): CreateShareRpcResult {
    const input = (rawBody && typeof rawBody === 'object' ? rawBody : null) as {
      label?: unknown;
      cryptoVersion?: unknown;
      envelope?: unknown;
      senderPublicKeyJwk?: unknown;
      senderPublicKeyJwkJson?: unknown;
      burnAfterReading?: unknown;
      maxViews?: unknown;
      expiresInHours?: unknown;
    } | null;
    const label = typeof input?.label === 'string' ? input.label.trim() : '';
    const envelope = typeof input?.envelope === 'string' ? input.envelope : '';
    const cryptoVersion = input?.cryptoVersion;
    const validVersion =
      cryptoVersion === 'clv1:share-aes256gcm' ||
      cryptoVersion === 'clv1:ecdh-p256-aes256gcm' ||
      cryptoVersion === 'clv2:pq-hybrid-mlkem768';
    if (
      !label ||
      label.length > MAX_SHARE_LABEL_LENGTH ||
      !envelope ||
      envelope.length > MAX_SHARE_ENVELOPE_LENGTH ||
      !validVersion
    ) {
      return { ok: false, status: 400, code: 'invalid_share', error: 'Invalid secret share payload' };
    }
    const normalizedJwk = normalizeSenderPublicKeyJwkJson(
      input?.senderPublicKeyJwkJson,
      input?.senderPublicKeyJwk,
    );
    if (!normalizedJwk.ok) {
      return { ok: false, status: 400, code: 'invalid_share', error: 'Invalid secret share payload' };
    }
    const id = crypto.randomUUID();
    const now = nowIso();
    const burn = input?.burnAfterReading !== false;
    const maxViews = burn ? 1 : clampInt(input?.maxViews as number | undefined, 1, 50, 3);
    const ttlHours = clampInt(input?.expiresInHours as number | undefined, 1, 168, 24);
    const expiresAt = futureIso(ttlHours * 3600);
    const jwkJson = normalizedJwk.value;

    this.sql.exec(
      `INSERT INTO secret_shares (
        id, label, crypto_version, envelope, sender_public_key_jwk,
        burn_after_reading, max_views, views_used, expires_at, revoked_at, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?, NULL, ?)`,
      id,
      label,
      cryptoVersion as ShareCryptoVersion,
      envelope,
      jwkJson,
      burn ? 1 : 0,
      maxViews,
      expiresAt,
      now,
    );
    const row = this.sql.one<ShareRow>('SELECT * FROM secret_shares WHERE id = ?', id)!;
    return { ok: true, share: toShareDto(row) };
  }

  createShare(body: unknown): Response {
    const result = this.createShareResult(body);
    if (!result.ok || !result.share) {
      return internalError(
        result.status ?? 400,
        result.code ?? 'invalid_share',
        result.error ?? 'Invalid secret share payload',
      );
    }
    return internalJson(result.share, 201);
  }

  revokeShareResult(rawId: unknown): { ok: boolean } {
    const id = typeof rawId === 'string' ? rawId.trim() : '';
    if (!id) return { ok: false };
    this.sql.exec(
      "UPDATE secret_shares SET revoked_at = COALESCE(revoked_at, ?), envelope = '' WHERE id = ?",
      nowIso(),
      id,
    );
    return { ok: true };
  }

  revokeShare(id: string): Response {
    return internalJson(this.revokeShareResult(id));
  }

  claimShareResult(rawId: unknown): ClaimShareRpcResult {
    const id = typeof rawId === 'string' ? rawId.trim() : '';
    if (!id) return { ok: false, status: 404, code: 'share_not_found', error: 'Encrypted share not found' };
    const row = this.sql.one<ShareRow>('SELECT * FROM secret_shares WHERE id = ?', id);
    if (!row) return { ok: false, status: 404, code: 'share_not_found', error: 'Encrypted share not found' };
    const now = nowIso();
    if (row.revoked_at) {
      return { ok: false, status: 410, code: 'share_revoked', error: 'This share has been revoked' };
    }
    if (row.expires_at <= now) {
      if (row.envelope) {
        this.sql.exec("UPDATE secret_shares SET envelope = '' WHERE id = ?", id);
      }
      return { ok: false, status: 410, code: 'share_expired', error: 'This share has expired' };
    }
    if (row.views_used >= row.max_views || !row.envelope) {
      return {
        ok: false,
        status: 410,
        code: 'share_burned',
        error: 'This share has already been opened and burned',
      };
    }

    const nextViews = row.views_used + 1;
    const burnEnvelope = row.burn_after_reading === 1 || nextViews >= row.max_views;
    this.sql.exec(
      'UPDATE secret_shares SET views_used = ?, envelope = CASE WHEN ? = 1 THEN ? ELSE envelope END WHERE id = ? AND views_used = ? AND revoked_at IS NULL',
      nextViews,
      burnEnvelope ? 1 : 0,
      '',
      id,
      row.views_used,
    );

    return {
      ok: true,
      id: row.id,
      label: row.label,
      cryptoVersion: row.crypto_version,
      envelope: row.envelope,
      senderPublicKeyJwkJson: row.sender_public_key_jwk,
      burnAfterReading: row.burn_after_reading === 1,
      remainingViews: Math.max(0, row.max_views - nextViews),
      expiresAt: row.expires_at,
    };
  }

  claimShare(id: string): Response {
    const res = this.claimShareResult(id);
    if (!res.ok) {
      return internalError(
        res.status ?? 404,
        res.code ?? 'share_not_found',
        res.error ?? 'Encrypted share not found',
      );
    }
    const dto: SecretSharePublicDTO = {
      id: res.id!,
      label: res.label!,
      cryptoVersion: res.cryptoVersion!,
      envelope: res.envelope!,
      senderPublicKeyJwk: parseStoredJwk(res.senderPublicKeyJwkJson),
      burnAfterReading: Boolean(res.burnAfterReading),
      remainingViews: res.remainingViews ?? 0,
      expiresAt: res.expiresAt!,
    };
    return internalJson(dto);
  }
}
