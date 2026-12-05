/**
 * Typed feature flag registry, deterministic percentage rollout evaluator,
 * override precedence, and kill-switch support for Clavis.
 */

export type FeatureFlagCategory = 'security' | 'ui' | 'resilience' | 'data' | 'ops';

export interface FeatureFlagDefinition {
  readonly key: FeatureFlagKey;
  readonly description: string;
  readonly category: FeatureFlagCategory;
  readonly defaultEnabled: boolean;
  /** Percentage of subjects (0..100) enabled when not overridden. */
  readonly rolloutPercent: number;
  /** Emergency kill switch; when true, forces flag OFF regardless of overrides. */
  readonly killSwitch: boolean;
}

export const FEATURE_FLAG_KEYS = [
  'cnsa2_strict',
  'gemini_neon_theme',
  'local_first_offline_queue',
  'adaptive_rate_limit',
  'chaos_fault_injection',
  'anomaly_detection',
  'event_sourcing_projections',
  'query_batching',
] as const;

export type FeatureFlagKey = (typeof FEATURE_FLAG_KEYS)[number];

export const FEATURE_FLAGS: Readonly<Record<FeatureFlagKey, FeatureFlagDefinition>> =
  Object.freeze({
    cnsa2_strict: {
      key: 'cnsa2_strict',
      description: 'Require NSA CNSA Suite 2.0 (ML-KEM-1024 + ML-DSA-87 + P-384) for new keys',
      category: 'security',
      defaultEnabled: true,
      rolloutPercent: 100,
      killSwitch: false,
    },
    gemini_neon_theme: {
      key: 'gemini_neon_theme',
      description: 'Enable Gemini Neon dark accent theme mode in Web Console',
      category: 'ui',
      defaultEnabled: true,
      rolloutPercent: 100,
      killSwitch: false,
    },
    local_first_offline_queue: {
      key: 'local_first_offline_queue',
      description: 'Enable local-first encrypted cache and offline mutation replay queue',
      category: 'data',
      defaultEnabled: true,
      rolloutPercent: 100,
      killSwitch: false,
    },
    adaptive_rate_limit: {
      key: 'adaptive_rate_limit',
      description: 'Enable AIMD latency- and error-driven adaptive rate limiting',
      category: 'resilience',
      defaultEnabled: true,
      rolloutPercent: 100,
      killSwitch: false,
    },
    chaos_fault_injection: {
      key: 'chaos_fault_injection',
      description: 'Enable gated chaos fault injection middleware (non-production / explicit opt-in)',
      category: 'ops',
      defaultEnabled: false,
      rolloutPercent: 0,
      killSwitch: false,
    },
    anomaly_detection: {
      key: 'anomaly_detection',
      description: 'Enable behavioral security anomaly scoring on auth and gateway traffic',
      category: 'security',
      defaultEnabled: true,
      rolloutPercent: 100,
      killSwitch: false,
    },
    event_sourcing_projections: {
      key: 'event_sourcing_projections',
      description: 'Enable versioned domain event store and snapshot projections',
      category: 'data',
      defaultEnabled: true,
      rolloutPercent: 100,
      killSwitch: false,
    },
    query_batching: {
      key: 'query_batching',
      description: 'Enable DoSql batching and request-scoped DataLoader query coalescing',
      category: 'resilience',
      defaultEnabled: true,
      rolloutPercent: 100,
      killSwitch: false,
    },
  });

export interface FeatureFlagEvaluationContext {
  /** Stable identifier (e.g. accountId, sessionId, tenantId) for deterministic rollout bucketing. */
  readonly subjectId?: string;
  /** Optional environment tag (e.g. 'production', 'staging', 'development'). */
  readonly environment?: string;
}

export interface FeatureFlagOverride {
  readonly enabled?: boolean;
  readonly rolloutPercent?: number;
  readonly killSwitch?: boolean;
}

export type FeatureFlagOverrides = Readonly<Partial<Record<FeatureFlagKey, boolean | FeatureFlagOverride>>>;

export type FeatureFlagResolutionSource =
  | 'kill_switch'
  | 'override'
  | 'rollout'
  | 'default';

export interface FeatureFlagEvaluation {
  readonly key: FeatureFlagKey;
  readonly enabled: boolean;
  readonly source: FeatureFlagResolutionSource;
  readonly bucket?: number;
}

export function isFeatureFlagKey(value: unknown): value is FeatureFlagKey {
  return typeof value === 'string' && (FEATURE_FLAG_KEYS as readonly string[]).includes(value);
}

/** Deterministic FNV-1a 32-bit hash mapped to bucket 0..99. */
export function computeRolloutBucket(flagKey: string, subjectId: string): number {
  let hash = 0x811c9dc5;
  const input = `${flagKey}:${subjectId}`;
  for (let i = 0; i < input.length; i += 1) {
    hash ^= input.charCodeAt(i);
    hash = Math.imul(hash, 0x01000193) >>> 0;
  }
  return hash % 100;
}

function normalizeOverride(
  raw: boolean | FeatureFlagOverride | undefined,
): FeatureFlagOverride | undefined {
  if (raw === undefined) return undefined;
  if (typeof raw === 'boolean') return { enabled: raw };
  return raw;
}

/**
 * Evaluate a single feature flag with strict precedence:
 * 1. Kill switch (definition or override) -> always `false`
 * 2. Explicit boolean override -> `override.enabled`
 * 3. Deterministic rollout percentage (if `subjectId` provided and `0 < pct < 100`)
 * 4. Default enabled value
 */
export function evaluateFeatureFlag(
  key: FeatureFlagKey,
  context: FeatureFlagEvaluationContext = {},
  overrides?: FeatureFlagOverrides,
): FeatureFlagEvaluation {
  const def = FEATURE_FLAGS[key];
  const ov = normalizeOverride(overrides?.[key]);

  if (def.killSwitch || ov?.killSwitch === true) {
    return { key, enabled: false, source: 'kill_switch' };
  }

  if (ov?.enabled !== undefined) {
    return { key, enabled: ov.enabled, source: 'override' };
  }

  const pct = ov?.rolloutPercent ?? def.rolloutPercent;
  if (pct <= 0) {
    return { key, enabled: false, source: ov?.rolloutPercent !== undefined ? 'rollout' : 'default' };
  }
  if (pct >= 100) {
    return { key, enabled: true, source: ov?.rolloutPercent !== undefined ? 'rollout' : 'default' };
  }

  if (context.subjectId) {
    const bucket = computeRolloutBucket(key, context.subjectId);
    return { key, enabled: bucket < pct, source: 'rollout', bucket };
  }

  return { key, enabled: def.defaultEnabled, source: 'default' };
}

/** Evaluate every registered feature flag and return a flat boolean map. */
export function evaluateAllFeatureFlags(
  context: FeatureFlagEvaluationContext = {},
  overrides?: FeatureFlagOverrides,
): Record<FeatureFlagKey, boolean> {
  const result = {} as Record<FeatureFlagKey, boolean>;
  for (const key of FEATURE_FLAG_KEYS) {
    result[key] = evaluateFeatureFlag(key, context, overrides).enabled;
  }
  return result;
}

/**
 * Parse feature flag overrides from a JSON string (e.g. env var
 * `CLAVIS_FEATURE_FLAGS='{"chaos_fault_injection":true}'`) or comma-separated
 * `key=true,key2=false` format. Unknown keys are ignored safely.
 */
export function parseFeatureFlagOverrides(raw: string | undefined | null): FeatureFlagOverrides {
  if (!raw || !raw.trim()) return {};
  const trimmed = raw.trim();
  const out: Partial<Record<FeatureFlagKey, boolean | FeatureFlagOverride>> = {};

  if (trimmed.startsWith('{')) {
    try {
      const parsed = JSON.parse(trimmed) as Record<string, unknown>;
      for (const [k, v] of Object.entries(parsed)) {
        if (!isFeatureFlagKey(k)) continue;
        if (typeof v === 'boolean') {
          out[k] = v;
        } else if (v && typeof v === 'object') {
          const obj = v as Record<string, unknown>;
          const ov: { enabled?: boolean; rolloutPercent?: number; killSwitch?: boolean } = {};
          if (typeof obj.enabled === 'boolean') ov.enabled = obj.enabled;
          if (typeof obj.rolloutPercent === 'number' && Number.isFinite(obj.rolloutPercent)) {
            ov.rolloutPercent = Math.max(0, Math.min(100, obj.rolloutPercent));
          }
          if (typeof obj.killSwitch === 'boolean') ov.killSwitch = obj.killSwitch;
          out[k] = ov;
        }
      }
      return out;
    } catch {
      return {};
    }
  }

  for (const pair of trimmed.split(',')) {
    const [k, v] = pair.split('=').map((s) => s.trim());
    if (!k || !isFeatureFlagKey(k)) continue;
    if (v === '1' || v === 'true') out[k] = true;
    else if (v === '0' || v === 'false') out[k] = false;
  }
  return out;
}

export interface FeatureFlagEvaluator {
  isEnabled(key: FeatureFlagKey, context?: FeatureFlagEvaluationContext): boolean;
  evaluate(key: FeatureFlagKey, context?: FeatureFlagEvaluationContext): FeatureFlagEvaluation;
  snapshot(context?: FeatureFlagEvaluationContext): Record<FeatureFlagKey, boolean>;
}

export function createFeatureFlagEvaluator(
  overrides?: FeatureFlagOverrides,
): FeatureFlagEvaluator {
  return {
    isEnabled: (key, context) => evaluateFeatureFlag(key, context, overrides).enabled,
    evaluate: (key, context) => evaluateFeatureFlag(key, context, overrides),
    snapshot: (context) => evaluateAllFeatureFlags(context, overrides),
  };
}
