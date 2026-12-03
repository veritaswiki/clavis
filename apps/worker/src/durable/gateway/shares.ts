import type { SecretSharePublicDTO, ShareCryptoVersion } from '@clavis/shared';
import { internalError, internalJson } from '../../lib/do';
import type { DoSql } from '../../lib/do-sql';
import { clampInt, futureIso, nowIso } from '../../lib/ids';
import { toShareDto, type ShareRow } from './types';

/**
 * Isolated store for end-to-end encrypted burn-after-reading human secret shares.
 * Ciphertext envelopes are opaque to the server; opening a burned share clears
 * its stored envelope in SQLite immediately.
 */
export class SecretShareStore {
  constructor(private readonly sql: DoSql) {}

  listShares(): Response {
    const rows = this.sql.all<ShareRow>('SELECT * FROM secret_shares ORDER BY created_at DESC');
    return internalJson({ items: rows.map(toShareDto) });
  }

  createShare(body: unknown): Response {
    const input = body as {
      label: string;
      cryptoVersion: ShareCryptoVersion;
      envelope: string;
      senderPublicKeyJwk?: JsonWebKey | null;
      burnAfterReading?: boolean;
      maxViews?: number;
      expiresInHours?: number;
    };
    const id = crypto.randomUUID();
    const now = nowIso();
    const burn = input.burnAfterReading !== false;
    const maxViews = burn ? 1 : clampInt(input.maxViews, 1, 50, 3);
    const ttlHours = clampInt(input.expiresInHours, 1, 168, 24);
    const expiresAt = futureIso(ttlHours * 3600);

    this.sql.exec(
      `INSERT INTO secret_shares (
        id, label, crypto_version, envelope, sender_public_key_jwk,
        burn_after_reading, max_views, views_used, expires_at, revoked_at, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?, NULL, ?)`,
      id,
      input.label.trim(),
      input.cryptoVersion,
      input.envelope,
      input.senderPublicKeyJwk ? JSON.stringify(input.senderPublicKeyJwk) : null,
      burn ? 1 : 0,
      maxViews,
      expiresAt,
      now,
    );
    const row = this.sql.one<ShareRow>('SELECT * FROM secret_shares WHERE id = ?', id)!;
    return internalJson(toShareDto(row), 201);
  }

  revokeShare(id: string): Response {
    this.sql.exec('UPDATE secret_shares SET revoked_at = ? WHERE id = ?', nowIso(), id);
    return internalJson({ ok: true });
  }

  claimShare(id: string): Response {
    const row = this.sql.one<ShareRow>('SELECT * FROM secret_shares WHERE id = ?', id);
    if (!row) return internalError(404, 'share_not_found', 'Encrypted share not found');
    const now = nowIso();
    if (row.revoked_at) return internalError(410, 'share_revoked', 'This share has been revoked');
    if (row.expires_at <= now) return internalError(410, 'share_expired', 'This share has expired');
    if (row.views_used >= row.max_views) {
      return internalError(410, 'share_burned', 'This share has already been opened and burned');
    }

    const nextViews = row.views_used + 1;
    const burnEnvelope = row.burn_after_reading === 1 || nextViews >= row.max_views;
    this.sql.exec(
      'UPDATE secret_shares SET views_used = ?, envelope = CASE WHEN ? = 1 THEN ? ELSE envelope END WHERE id = ?',
      nextViews,
      burnEnvelope ? 1 : 0,
      '',
      id,
    );

    const dto: SecretSharePublicDTO = {
      id: row.id,
      label: row.label,
      cryptoVersion: row.crypto_version,
      envelope: row.envelope,
      senderPublicKeyJwk: row.sender_public_key_jwk
        ? (JSON.parse(row.sender_public_key_jwk) as JsonWebKey)
        : null,
      burnAfterReading: row.burn_after_reading === 1,
      remainingViews: Math.max(0, row.max_views - nextViews),
      expiresAt: row.expires_at,
    };
    return internalJson(dto);
  }
}
