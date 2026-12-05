import {
  isFeatureFlagKey,
  type FeatureFlagKey,
  type FeatureFlagOverride,
  type FeatureFlagOverrides,
} from '@clavis/shared';
import { internalError, internalJson } from '../../lib/do';
import { nowIso } from '../../lib/ids';
import type { AccountStore } from './types';

/**
 * Durable Object SQLite store for runtime feature flag overrides (#5).
 */

interface FlagRow {
  key: string;
  value_json: string;
  updated_at: string;
}

export function getFeatureFlagOverrides(store: AccountStore): FeatureFlagOverrides {
  const rows = store.db.all<FlagRow>('SELECT key, value_json, updated_at FROM feature_flags');
  const out: Partial<Record<FeatureFlagKey, boolean | FeatureFlagOverride>> = {};
  for (const row of rows) {
    if (!isFeatureFlagKey(row.key)) continue;
    try {
      const parsed = JSON.parse(row.value_json) as unknown;
      if (typeof parsed === 'boolean') {
        out[row.key] = parsed;
      } else if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
        out[row.key] = parsed as FeatureFlagOverride;
      }
    } catch {
      // Ignore malformed stored override rows.
    }
  }
  return out;
}

export function setFeatureFlagOverrides(
  store: AccountStore,
  body: unknown,
): Response {
  if (!body || typeof body !== 'object' || Array.isArray(body)) {
    return internalError(400, 'invalid_flags', 'Feature flag overrides must be a JSON object');
  }
  const input = body as {
    overrides?: Record<string, boolean | FeatureFlagOverride | null>;
    replace?: boolean;
  };
  const overrides = input.overrides;
  if (!overrides || typeof overrides !== 'object' || Array.isArray(overrides)) {
    return internalError(400, 'invalid_flags', 'Field "overrides" must be an object');
  }

  const now = nowIso();
  store.db.transactionBatch(store.storage, (tx) => {
    if (input.replace === true) {
      tx.exec('DELETE FROM feature_flags');
    }
    for (const [key, val] of Object.entries(overrides)) {
      if (!isFeatureFlagKey(key)) continue;
      if (val === null) {
        tx.exec('DELETE FROM feature_flags WHERE key = ?', key);
        continue;
      }
      if (typeof val === 'boolean') {
        tx.exec(
          `INSERT INTO feature_flags (key, value_json, updated_at) VALUES (?, ?, ?)
           ON CONFLICT(key) DO UPDATE SET value_json = excluded.value_json, updated_at = excluded.updated_at`,
          key,
          JSON.stringify(val),
          now,
        );
        continue;
      }
      if (val && typeof val === 'object' && !Array.isArray(val)) {
        const clean: { enabled?: boolean; rolloutPercent?: number; killSwitch?: boolean } = {};
        if (typeof val.enabled === 'boolean') clean.enabled = val.enabled;
        if (typeof val.rolloutPercent === 'number' && Number.isFinite(val.rolloutPercent)) {
          clean.rolloutPercent = Math.max(0, Math.min(100, val.rolloutPercent));
        }
        if (typeof val.killSwitch === 'boolean') clean.killSwitch = val.killSwitch;
        tx.exec(
          `INSERT INTO feature_flags (key, value_json, updated_at) VALUES (?, ?, ?)
           ON CONFLICT(key) DO UPDATE SET value_json = excluded.value_json, updated_at = excluded.updated_at`,
          key,
          JSON.stringify(clean),
          now,
        );
      }
    }
  });

  return internalJson({ overrides: getFeatureFlagOverrides(store), updatedAt: now });
}
