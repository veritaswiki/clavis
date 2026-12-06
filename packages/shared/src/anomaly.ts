/**
 * Pure behavioral & security anomaly detector for Clavis authentication,
 * vault, and gateway traffic.
 *
 * Detects:
 * - Velocity spikes (event burst within a sliding window)
 * - Auth-failure bursts (credential stuffing / brute force)
 * - Token-spray (single source probing many tokens, or one token across many IPs)
 * - IP / User-Agent session drift
 * - Impossible travel (Haversine distance / elapsed time > plausible speed)
 */

export type AnomalySeverity = 'low' | 'medium' | 'high' | 'critical';

export type AnomalyRuleCode =
  | 'velocity_spike'
  | 'auth_failure_burst'
  | 'token_spray'
  | 'ip_ua_drift'
  | 'impossible_travel';

export interface SecuritySignal {
  readonly timestampMs: number;
  readonly actorId: string;
  readonly eventType: string;
  readonly outcome: 'success' | 'failure';
  readonly ip?: string | null;
  readonly userAgent?: string | null;
  readonly tokenId?: string | null;
  readonly lat?: number | null;
  readonly lon?: number | null;
}

export interface AnomalyFinding {
  readonly code: AnomalyRuleCode;
  readonly score: number;
  readonly detail: string;
}

export interface AnomalyAssessment {
  readonly score: number;
  readonly severity: AnomalySeverity;
  readonly anomalous: boolean;
  readonly findings: readonly AnomalyFinding[];
}

export interface AnomalyDetectorConfig {
  /** Sliding window for velocity & burst checks in ms (default `60_000`). */
  readonly windowMs?: number;
  /** Max events per actor in `windowMs` before flagging velocity spike (default `30`). */
  readonly maxEventsPerWindow?: number;
  /** Auth failures in `windowMs` that trigger a burst finding (default `5`). */
  readonly authFailureBurstThreshold?: number;
  /** Distinct tokens per IP or distinct IPs per token in `windowMs` (default `5`). */
  readonly tokenSprayThreshold?: number;
  /** Window in ms for session IP/UA drift detection (default `300_000`). */
  readonly driftWindowMs?: number;
  /** Max plausible travel speed in km/h before flagging impossible travel (default `900`). */
  readonly maxTravelSpeedKmh?: number;
  /** Minimum distance in km to avoid GPS/GeoIP jitter false positives (default `250`). */
  readonly minTravelDistanceKm?: number;
  /** Score threshold (0..100) at or above which `anomalous` is true (default `40`). */
  readonly alertThreshold?: number;
}

const EARTH_RADIUS_KM = 6_371;
const DEFAULT_MAX_HISTORY = 1_000;

function isValidLatitude(value: unknown): value is number {
  return typeof value === 'number' && Number.isFinite(value) && value >= -90 && value <= 90;
}

function isValidLongitude(value: unknown): value is number {
  return typeof value === 'number' && Number.isFinite(value) && value >= -180 && value <= 180;
}

function positiveFiniteOr(value: number | undefined, fallback: number): number {
  return typeof value === 'number' && Number.isFinite(value) && value > 0 ? value : fallback;
}

function nonNegativeFiniteOr(value: number | undefined, fallback: number): number {
  return typeof value === 'number' && Number.isFinite(value) && value >= 0 ? value : fallback;
}

function sanitizeAlertThreshold(value: number | undefined, fallback: number): number {
  if (typeof value !== 'number' || !Number.isFinite(value)) {
    return fallback;
  }
  return Math.min(100, Math.max(0, value));
}

/** Great-circle distance in kilometers using the Haversine formula. */
export function haversineDistanceKm(
  lat1: number,
  lon1: number,
  lat2: number,
  lon2: number,
): number {
  if (!isValidLatitude(lat1) || !isValidLatitude(lat2)) {
    throw new RangeError('Latitude must be a finite number within [-90, 90]');
  }
  if (!isValidLongitude(lon1) || !isValidLongitude(lon2)) {
    throw new RangeError('Longitude must be a finite number within [-180, 180]');
  }
  const toRad = (deg: number) => (deg * Math.PI) / 180;
  const dLat = toRad(lat2 - lat1);
  const dLon = toRad(lon2 - lon1);
  const rawA =
    Math.sin(dLat / 2) ** 2 +
    Math.cos(toRad(lat1)) * Math.cos(toRad(lat2)) * Math.sin(dLon / 2) ** 2;
  const a = Math.min(1, Math.max(0, rawA));
  return 2 * EARTH_RADIUS_KM * Math.asin(Math.min(1, Math.sqrt(a)));
}

function classifySeverity(score: number): AnomalySeverity {
  if (score >= 80) return 'critical';
  if (score >= 60) return 'high';
  if (score >= 30) return 'medium';
  return 'low';
}

function isAuthEvent(eventType: string): boolean {
  const lower = eventType.toLowerCase();
  return lower.includes('auth') || lower.includes('login') || lower.includes('unlock') || lower.includes('token');
}

/**
 * Pure anomaly evaluator: scores `current` against historical `SecuritySignal`s.
 */
export function evaluateAnomalies(
  history: readonly SecuritySignal[],
  current: SecuritySignal,
  config: AnomalyDetectorConfig = {},
): AnomalyAssessment {
  const windowMs = positiveFiniteOr(config.windowMs, 60_000);
  const maxEvents = positiveFiniteOr(config.maxEventsPerWindow, 30);
  const authBurst = positiveFiniteOr(config.authFailureBurstThreshold, 5);
  const sprayThreshold = positiveFiniteOr(config.tokenSprayThreshold, 5);
  const driftWindowMs = positiveFiniteOr(config.driftWindowMs, 300_000);
  const maxSpeedKmh = positiveFiniteOr(config.maxTravelSpeedKmh, 900);
  const minDistKm = nonNegativeFiniteOr(config.minTravelDistanceKm, 250);
  const alertThreshold = sanitizeAlertThreshold(config.alertThreshold, 40);

  const findings: AnomalyFinding[] = [];
  const hasValidCurrentTimestamp =
    typeof current.timestampMs === 'number' && Number.isFinite(current.timestampMs);
  const windowStart = hasValidCurrentTimestamp ? current.timestampMs - windowMs : Number.NaN;
  const recent = hasValidCurrentTimestamp
    ? history.filter(
        (h) =>
          typeof h.timestampMs === 'number' &&
          Number.isFinite(h.timestampMs) &&
          h.timestampMs >= windowStart &&
          h.timestampMs <= current.timestampMs,
      )
    : [];

  // 1. Velocity spike
  const actorRecent = recent.filter((h) => h.actorId === current.actorId);
  if (actorRecent.length + 1 > maxEvents) {
    const excess = actorRecent.length + 1 - maxEvents;
    const score = Math.min(40, 20 + Math.ceil(excess * 2));
    findings.push({
      code: 'velocity_spike',
      score,
      detail: `Actor velocity ${actorRecent.length + 1} events in ${windowMs}ms exceeds limit ${maxEvents}`,
    });
  }

  // 2. Auth-failure burst
  if (current.outcome === 'failure' && isAuthEvent(current.eventType)) {
    const recentFailures = recent.filter(
      (h) =>
        h.outcome === 'failure' &&
        isAuthEvent(h.eventType) &&
        (h.actorId === current.actorId || (current.ip && h.ip === current.ip)),
    );
    const totalFailures = recentFailures.length + 1;
    if (totalFailures >= authBurst) {
      const score = Math.min(50, 30 + (totalFailures - authBurst) * 5);
      findings.push({
        code: 'auth_failure_burst',
        score,
        detail: `${totalFailures} authentication failures in ${windowMs}ms`,
      });
    }
  }

  // 3. Token spray (many tokens from one IP OR one token across many IPs)
  if (current.ip) {
    const tokensFromIp = new Set<string>();
    for (const h of recent) {
      if (h.ip === current.ip && h.tokenId) tokensFromIp.add(h.tokenId);
    }
    if (current.tokenId) tokensFromIp.add(current.tokenId);
    if (tokensFromIp.size >= sprayThreshold) {
      findings.push({
        code: 'token_spray',
        score: 45,
        detail: `${tokensFromIp.size} distinct tokens observed from a single IP in ${windowMs}ms`,
      });
    }
  }
  if (current.tokenId) {
    const ipsForToken = new Set<string>();
    for (const h of recent) {
      if (h.tokenId === current.tokenId && h.ip) ipsForToken.add(h.ip);
    }
    if (current.ip) ipsForToken.add(current.ip);
    if (ipsForToken.size >= sprayThreshold) {
      findings.push({
        code: 'token_spray',
        score: 45,
        detail: `Single token used across ${ipsForToken.size} distinct IPs in ${windowMs}ms`,
      });
    }
  }

  // 4. IP / User-Agent drift within active session window
  if (hasValidCurrentTimestamp) {
    const driftStart = current.timestampMs - driftWindowMs;
    let prevActorEvent: SecuritySignal | undefined;
    for (const h of history) {
      if (
        h.actorId === current.actorId &&
        typeof h.timestampMs === 'number' &&
        Number.isFinite(h.timestampMs) &&
        h.timestampMs >= driftStart &&
        h.timestampMs <= current.timestampMs &&
        (prevActorEvent === undefined || h.timestampMs >= prevActorEvent.timestampMs)
      ) {
        prevActorEvent = h;
      }
    }
    if (prevActorEvent) {
      const ipChanged = Boolean(current.ip && prevActorEvent.ip && current.ip !== prevActorEvent.ip);
      const uaChanged = Boolean(
        current.userAgent && prevActorEvent.userAgent && current.userAgent !== prevActorEvent.userAgent,
      );
      if (ipChanged && uaChanged) {
        findings.push({
          code: 'ip_ua_drift',
          score: 35,
          detail: 'Both IP address and User-Agent changed within active session window',
        });
      } else if (ipChanged) {
        findings.push({
          code: 'ip_ua_drift',
          score: 15,
          detail: 'IP address changed within active session window',
        });
      } else if (uaChanged) {
        findings.push({
          code: 'ip_ua_drift',
          score: 15,
          detail: 'User-Agent changed within active session window',
        });
      }
    }
  }

  // 5. Impossible travel
  if (hasValidCurrentTimestamp && isValidLatitude(current.lat) && isValidLongitude(current.lon)) {
    let prevGeo: SecuritySignal | undefined;
    for (const h of history) {
      if (
        h.actorId === current.actorId &&
        typeof h.timestampMs === 'number' &&
        Number.isFinite(h.timestampMs) &&
        h.timestampMs < current.timestampMs &&
        isValidLatitude(h.lat) &&
        isValidLongitude(h.lon) &&
        (prevGeo === undefined || h.timestampMs >= prevGeo.timestampMs)
      ) {
        prevGeo = h;
      }
    }
    if (prevGeo && isValidLatitude(prevGeo.lat) && isValidLongitude(prevGeo.lon)) {
      const distKm = haversineDistanceKm(prevGeo.lat, prevGeo.lon, current.lat, current.lon);
      const elapsedHours = Math.max(1 / 3600, (current.timestampMs - prevGeo.timestampMs) / 3_600_000);
      const speedKmh = distKm / elapsedHours;
      if (distKm >= minDistKm && speedKmh > maxSpeedKmh) {
        findings.push({
          code: 'impossible_travel',
          score: 60,
          detail: `Impossible travel detected: ${Math.round(distKm)}km in ${Math.round(elapsedHours * 60)}min (${Math.round(speedKmh)}km/h)`,
        });
      }
    }
  }

  const score = Math.min(
    100,
    findings.reduce((sum, f) => sum + f.score, 0),
  );
  return {
    score,
    severity: classifySeverity(score),
    anomalous: score >= alertThreshold,
    findings,
  };
}

/** Stateful sliding-window wrapper over `evaluateAnomalies`. */
export class AnomalyDetector {
  private readonly history: SecuritySignal[] = [];
  private readonly maxHistory: number;
  private readonly config: AnomalyDetectorConfig;

  constructor(config: AnomalyDetectorConfig = {}, maxHistory = DEFAULT_MAX_HISTORY) {
    this.config = config;
    this.maxHistory = Number.isFinite(maxHistory)
      ? Math.max(10, Math.floor(maxHistory))
      : DEFAULT_MAX_HISTORY;
  }

  observe(signal: SecuritySignal): AnomalyAssessment {
    const assessment = evaluateAnomalies(this.history, signal, this.config);
    this.history.push(signal);
    if (this.history.length > this.maxHistory) {
      this.history.splice(0, this.history.length - this.maxHistory);
    }
    return assessment;
  }

  clear(): void {
    this.history.length = 0;
  }
}
