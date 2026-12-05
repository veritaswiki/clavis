import { describe, expect, it } from 'vitest';
import {
  AUDIT_CHAIN_GENESIS_HASH,
  canonicalAuditCheckpointMessage,
  computeAuditEntryHash,
  verifyAuditHashChain,
  type AuditChainEntry,
  type AuditChainEntryInput,
} from '../src/audit-chain';
import {
  AnomalyDetector,
  evaluateAnomalies,
  haversineDistanceKm,
  type SecuritySignal,
} from '../src/anomaly';
import {
  DeadlineExceededError,
  FencingGuard,
  LockOrderGraph,
  LockOrderViolationError,
  createFencingToken,
  isDeadlineExpired,
  withBoundedDeadline,
  type FencingToken,
} from '../src/invariants';

const HASH_A = 'a'.repeat(128);

async function makeSignedEntry(
  overrides: Partial<AuditChainEntryInput> & { seq: number; prevHash: string },
): Promise<AuditChainEntry> {
  const input: AuditChainEntryInput = {
    seq: overrides.seq,
    prevHash: overrides.prevHash,
    id: overrides.id ?? `item-${overrides.seq}`,
    event: overrides.event ?? 'account.update',
    actor: overrides.actor ?? 'actor-1',
    detailJson: overrides.detailJson ?? '{"ok":true}',
    ip: overrides.ip !== undefined ? overrides.ip : '198.51.100.10',
    createdAt: overrides.createdAt ?? '2026-01-01T00:00:00.000Z',
  };
  const entryHash = await computeAuditEntryHash(input);
  return { ...input, entryHash };
}

describe('audit-chain hardening', () => {
  describe('computeAuditEntryHash', () => {
    it('computes deterministic SHA-512 hashes and distinguishes null ip from empty string', async () => {
      const base: AuditChainEntryInput = {
        seq: 1,
        prevHash: AUDIT_CHAIN_GENESIS_HASH,
        id: 'item-1',
        event: 'vault.read',
        actor: 'actor-1',
        detailJson: '{}',
        ip: null,
        createdAt: '2026-01-01T00:00:00.000Z',
      };
      const hashNull1 = await computeAuditEntryHash(base);
      const hashNull2 = await computeAuditEntryHash({ ...base });
      const hashEmpty = await computeAuditEntryHash({ ...base, ip: '' });

      expect(hashNull1).toMatch(/^[0-9a-f]{128}$/);
      expect(hashNull1).toBe(hashNull2);
      expect(hashNull1).not.toBe(hashEmpty);
    });

    it('rejects invalid prevHash formats', async () => {
      const base: AuditChainEntryInput = {
        seq: 1,
        prevHash: AUDIT_CHAIN_GENESIS_HASH,
        id: 'item-1',
        event: 'vault.read',
        actor: 'actor-1',
        detailJson: '{}',
        ip: null,
        createdAt: '2026-01-01T00:00:00.000Z',
      };

      await expect(computeAuditEntryHash({ ...base, prevHash: '0'.repeat(127) })).rejects.toThrow();
      await expect(computeAuditEntryHash({ ...base, prevHash: 'A'.repeat(128) })).rejects.toThrow();
      await expect(computeAuditEntryHash({ ...base, prevHash: 'g'.repeat(128) })).rejects.toThrow();
      await expect(
        computeAuditEntryHash({ ...base, prevHash: null as unknown as string }),
      ).rejects.toThrow();
    });

    it('rejects malformed field types deterministically', async () => {
      const base: AuditChainEntryInput = {
        seq: 1,
        prevHash: AUDIT_CHAIN_GENESIS_HASH,
        id: 'item-1',
        event: 'vault.read',
        actor: 'actor-1',
        detailJson: '{}',
        ip: '198.51.100.1',
        createdAt: '2026-01-01T00:00:00.000Z',
      };

      await expect(computeAuditEntryHash(null as unknown as AuditChainEntryInput)).rejects.toThrow();
      await expect(
        computeAuditEntryHash({ ...base, id: 123 as unknown as string }),
      ).rejects.toThrow();
      await expect(
        computeAuditEntryHash({ ...base, event: undefined as unknown as string }),
      ).rejects.toThrow();
      await expect(
        computeAuditEntryHash({ ...base, actor: {} as unknown as string }),
      ).rejects.toThrow();
      await expect(
        computeAuditEntryHash({ ...base, detailJson: null as unknown as string }),
      ).rejects.toThrow();
      await expect(
        computeAuditEntryHash({ ...base, createdAt: 42 as unknown as string }),
      ).rejects.toThrow();
      await expect(
        computeAuditEntryHash({ ...base, ip: undefined as unknown as string | null }),
      ).rejects.toThrow();
      await expect(
        computeAuditEntryHash({ ...base, ip: 123 as unknown as string | null }),
      ).rejects.toThrow();
    });
  });

  describe('verifyAuditHashChain', () => {
    it('verifies a valid genesis chain and non-genesis slice with anchor', async () => {
      const e1 = await makeSignedEntry({ seq: 1, prevHash: AUDIT_CHAIN_GENESIS_HASH });
      const e2 = await makeSignedEntry({ seq: 2, prevHash: e1.entryHash });
      const e3 = await makeSignedEntry({ seq: 3, prevHash: e2.entryHash });

      const full = await verifyAuditHashChain([e1, e2, e3]);
      expect(full).toEqual({
        ok: true,
        checkedCount: 3,
        headSeq: 3,
        headHash: e3.entryHash,
        genesisVerified: true,
        brokenAtSeq: null,
        reason: null,
      });

      const slice = await verifyAuditHashChain([e2, e3], {
        requireGenesis: false,
        expectedStartPrevHash: e1.entryHash,
      });
      expect(slice.ok).toBe(true);
      expect(slice.checkedCount).toBe(2);
      expect(slice.headSeq).toBe(3);
      expect(slice.headHash).toBe(e3.entryHash);
      expect(slice.genesisVerified).toBe(false);
    });

    it('returns ok:false cleanly on malformed entry objects and field types', async () => {
      const e1 = await makeSignedEntry({ seq: 1, prevHash: AUDIT_CHAIN_GENESIS_HASH });

      const nullEntryRes = await verifyAuditHashChain([
        null as unknown as AuditChainEntry,
      ]);
      expect(nullEntryRes.ok).toBe(false);
      expect(nullEntryRes.brokenAtSeq).toBeNull();

      const badActorRes = await verifyAuditHashChain([
        { ...e1, actor: 99 as unknown as string },
      ]);
      expect(badActorRes.ok).toBe(false);
      expect(badActorRes.brokenAtSeq).toBe(1);

      const badIpRes = await verifyAuditHashChain([
        { ...e1, ip: undefined as unknown as string | null },
      ]);
      expect(badIpRes.ok).toBe(false);
      expect(badIpRes.brokenAtSeq).toBe(1);
    });

    it('reports brokenAtSeq: null for unsafe integer sequence numbers', async () => {
      const e1 = await makeSignedEntry({ seq: 1, prevHash: AUDIT_CHAIN_GENESIS_HASH });

      const unsafeSeq = await verifyAuditHashChain([
        { ...e1, seq: Number.MAX_SAFE_INTEGER + 1 },
      ]);
      expect(unsafeSeq.ok).toBe(false);
      expect(unsafeSeq.brokenAtSeq).toBeNull();

      const zeroSeq = await verifyAuditHashChain([{ ...e1, seq: 0 }]);
      expect(zeroSeq.ok).toBe(false);
      expect(zeroSeq.brokenAtSeq).toBe(0);
    });

    it('guards against lastSeq === Number.MAX_SAFE_INTEGER overflow', async () => {
      const maxEntry = await makeSignedEntry({
        seq: Number.MAX_SAFE_INTEGER,
        prevHash: HASH_A,
      });
      const nextEntry = await makeSignedEntry({
        seq: Number.MAX_SAFE_INTEGER,
        prevHash: maxEntry.entryHash,
      });

      const res = await verifyAuditHashChain([maxEntry, nextEntry], {
        requireGenesis: false,
        expectedStartPrevHash: HASH_A,
      });
      expect(res.ok).toBe(false);
      expect(res.checkedCount).toBe(1);
      expect(res.headSeq).toBe(Number.MAX_SAFE_INTEGER);
    });

    it('returns ok:false cleanly when expectedStartPrevHash is malformed', async () => {
      const e1 = await makeSignedEntry({ seq: 1, prevHash: AUDIT_CHAIN_GENESIS_HASH });

      const res = await verifyAuditHashChain([e1], {
        requireGenesis: false,
        expectedStartPrevHash: 'not-a-sha512-hash',
      });
      expect(res.ok).toBe(false);
      expect(res.brokenAtSeq).toBeNull();

      const upperRes = await verifyAuditHashChain([e1], {
        requireGenesis: false,
        expectedStartPrevHash: 'A'.repeat(128),
      });
      expect(upperRes.ok).toBe(false);
    });
  });

  describe('canonicalAuditCheckpointMessage', () => {
    const validCheckpoint = {
      issuedAt: '2026-01-01T00:00:00.000Z',
      accountHeadSeq: 10,
      accountHeadHash: HASH_A,
      accountChainedEntries: 10,
      gatewayHeadSeq: 0,
      gatewayHeadHash: AUDIT_CHAIN_GENESIS_HASH,
      gatewayChainedEntries: 0,
    };

    it('produces exact deterministic JSON for valid checkpoint payloads', () => {
      const msg = canonicalAuditCheckpointMessage(validCheckpoint);
      expect(msg).toBe(
        JSON.stringify({
          v: 1,
          domain: 'clv2:audit-checkpoint:v1',
          issuedAt: '2026-01-01T00:00:00.000Z',
          accountHeadSeq: 10,
          accountHeadHash: HASH_A,
          accountChainedEntries: 10,
          gatewayHeadSeq: 0,
          gatewayHeadHash: AUDIT_CHAIN_GENESIS_HASH,
          gatewayChainedEntries: 0,
        }),
      );
    });

    it('rejects non-finite, negative, float, or unsafe integer counts/sequences', () => {
      const badValues = [
        Number.NaN,
        Number.POSITIVE_INFINITY,
        Number.NEGATIVE_INFINITY,
        -1,
        1.5,
        Number.MAX_SAFE_INTEGER + 1,
      ];

      for (const bad of badValues) {
        expect(() =>
          canonicalAuditCheckpointMessage({ ...validCheckpoint, accountHeadSeq: bad }),
        ).toThrow();
        expect(() =>
          canonicalAuditCheckpointMessage({ ...validCheckpoint, accountChainedEntries: bad }),
        ).toThrow();
        expect(() =>
          canonicalAuditCheckpointMessage({ ...validCheckpoint, gatewayHeadSeq: bad }),
        ).toThrow();
        expect(() =>
          canonicalAuditCheckpointMessage({ ...validCheckpoint, gatewayChainedEntries: bad }),
        ).toThrow();
      }
    });

    it('rejects empty issuedAt and malformed head hashes', () => {
      expect(() =>
        canonicalAuditCheckpointMessage({ ...validCheckpoint, issuedAt: '' }),
      ).toThrow();
      expect(() =>
        canonicalAuditCheckpointMessage({
          ...validCheckpoint,
          issuedAt: 123 as unknown as string,
        }),
      ).toThrow();
      expect(() =>
        canonicalAuditCheckpointMessage({ ...validCheckpoint, accountHeadHash: 'bad' }),
      ).toThrow();
      expect(() =>
        canonicalAuditCheckpointMessage({ ...validCheckpoint, gatewayHeadHash: 'B'.repeat(128) }),
      ).toThrow();
    });
  });
});

describe('anomaly hardening', () => {
  describe('haversineDistanceKm', () => {
    it('computes accurate great-circle distance for valid coordinates including antipodes', () => {
      expect(haversineDistanceKm(37.7749, -122.4194, 37.7749, -122.4194)).toBe(0);
      const nycToLondon = haversineDistanceKm(40.7128, -74.006, 51.5074, -0.1278);
      expect(nycToLondon).toBeGreaterThan(5_500);
      expect(nycToLondon).toBeLessThan(5_650);

      const antipodal = haversineDistanceKm(0, 0, 0, 180);
      expect(Number.isFinite(antipodal)).toBe(true);
      expect(antipodal).toBeCloseTo(Math.PI * 6_371, 3);
    });

    it('throws RangeError for non-finite or out-of-bounds coordinates', () => {
      expect(() => haversineDistanceKm(91, 0, 0, 0)).toThrow(RangeError);
      expect(() => haversineDistanceKm(-91, 0, 0, 0)).toThrow(RangeError);
      expect(() => haversineDistanceKm(0, 181, 0, 0)).toThrow(RangeError);
      expect(() => haversineDistanceKm(0, -181, 0, 0)).toThrow(RangeError);
      expect(() => haversineDistanceKm(0, 0, Number.NaN, 0)).toThrow(RangeError);
      expect(() => haversineDistanceKm(0, 0, 0, Number.POSITIVE_INFINITY)).toThrow(RangeError);
      expect(() => haversineDistanceKm(Number.NEGATIVE_INFINITY, 0, 0, 0)).toThrow(RangeError);
    });
  });

  describe('evaluateAnomalies', () => {
    const baseTime = 1_700_000_000_000;

    it('sanitizes non-finite and invalid config values without disabling alerts', () => {
      const history: SecuritySignal[] = Array.from({ length: 4 }, (_, idx) => ({
        timestampMs: baseTime + idx * 1_000,
        actorId: 'actor-1',
        eventType: 'auth.login',
        outcome: 'failure',
        ip: '198.51.100.20',
      }));
      const current: SecuritySignal = {
        timestampMs: baseTime + 5_000,
        actorId: 'actor-1',
        eventType: 'auth.login',
        outcome: 'failure',
        ip: '198.51.100.20',
      };

      // With all config thresholds set to NaN / Infinity / invalid, defaults apply
      // (authFailureBurstThreshold=5, alertThreshold=40; 5 failures -> score 30, not anomalous yet)
      const resDefaultFallback = evaluateAnomalies(history, current, {
        windowMs: Number.NaN,
        maxEventsPerWindow: -5,
        authFailureBurstThreshold: 0,
        tokenSprayThreshold: Number.POSITIVE_INFINITY,
        driftWindowMs: -1,
        maxTravelSpeedKmh: Number.NaN,
        minTravelDistanceKm: -10,
        alertThreshold: Number.NaN,
      });
      expect(resDefaultFallback.findings.some((f) => f.code === 'auth_failure_burst')).toBe(true);
      expect(resDefaultFallback.score).toBe(30);
      expect(resDefaultFallback.anomalous).toBe(false);

      // 7 failures -> score 40 >= default alertThreshold 40; alertThreshold: NaN MUST NOT disable anomalous
      const history7: SecuritySignal[] = Array.from({ length: 6 }, (_, idx) => ({
        timestampMs: baseTime + idx * 1_000,
        actorId: 'actor-1',
        eventType: 'auth.login',
        outcome: 'failure',
        ip: '198.51.100.20',
      }));
      const resNanAlert = evaluateAnomalies(history7, current, {
        alertThreshold: Number.NaN,
      });
      expect(resNanAlert.score).toBe(40);
      expect(resNanAlert.anomalous).toBe(true);

      // Finite alertThreshold clamps into [0, 100]
      const resClampedLow = evaluateAnomalies([], current, { alertThreshold: -50 });
      expect(resClampedLow.score).toBe(0);
      expect(resClampedLow.anomalous).toBe(true);

      const resClampedHigh = evaluateAnomalies(history7, current, { alertThreshold: 500 });
      expect(resClampedHigh.score).toBe(40);
      expect(resClampedHigh.anomalous).toBe(false);
    });

    it('handles non-finite current.timestampMs and non-finite history timestamps safely', () => {
      const history: SecuritySignal[] = [
        {
          timestampMs: Number.NaN,
          actorId: 'actor-1',
          eventType: 'auth.login',
          outcome: 'failure',
          ip: '198.51.100.1',
          userAgent: 'agent-a',
          lat: 37.7749,
          lon: -122.4194,
        },
        {
          timestampMs: Number.POSITIVE_INFINITY,
          actorId: 'actor-1',
          eventType: 'auth.login',
          outcome: 'failure',
          ip: '198.51.100.2',
        },
      ];
      const currentBadTs: SecuritySignal = {
        timestampMs: Number.NaN,
        actorId: 'actor-1',
        eventType: 'vault.read',
        outcome: 'success',
        ip: '198.51.100.3',
        userAgent: 'agent-b',
        lat: 51.5074,
        lon: -0.1278,
      };

      const res = evaluateAnomalies(history, currentBadTs);
      expect(Number.isFinite(res.score)).toBe(true);
      expect(res.score).toBe(0);
      expect(res.anomalous).toBe(false);
      expect(res.findings).toEqual([]);
    });

    it('selects latest valid timestamp deterministically on unsorted history and ignores invalid geo entries', () => {
      // Unsorted history: most recent actor event has SAME ip/ua as current, older one has DIFFERENT ip/ua.
      const unsortedDriftHistory: SecuritySignal[] = [
        {
          timestampMs: baseTime + 20_000,
          actorId: 'actor-1',
          eventType: 'vault.read',
          outcome: 'success',
          ip: '198.51.100.50',
          userAgent: 'client-v2',
        },
        {
          timestampMs: baseTime + 5_000,
          actorId: 'actor-1',
          eventType: 'vault.read',
          outcome: 'success',
          ip: '198.51.100.10',
          userAgent: 'client-v1',
        },
      ];
      const currentNoDrift: SecuritySignal = {
        timestampMs: baseTime + 30_000,
        actorId: 'actor-1',
        eventType: 'vault.read',
        outcome: 'success',
        ip: '198.51.100.50',
        userAgent: 'client-v2',
      };
      const driftRes = evaluateAnomalies(unsortedDriftHistory, currentNoDrift);
      expect(driftRes.findings.some((f) => f.code === 'ip_ua_drift')).toBe(false);

      // Invalid geo entry with newer timestamp MUST NOT shadow earlier valid NYC geo entry
      const geoHistory: SecuritySignal[] = [
        {
          timestampMs: baseTime,
          actorId: 'actor-1',
          eventType: 'vault.read',
          outcome: 'success',
          lat: 40.7128,
          lon: -74.006,
        },
        {
          timestampMs: baseTime + 60_000,
          actorId: 'actor-1',
          eventType: 'vault.read',
          outcome: 'success',
          lat: 999,
          lon: Number.NaN,
        },
      ];
      const currentLondon: SecuritySignal = {
        timestampMs: baseTime + 120_000,
        actorId: 'actor-1',
        eventType: 'vault.read',
        outcome: 'success',
        lat: 51.5074,
        lon: -0.1278,
      };
      const travelRes = evaluateAnomalies(geoHistory, currentLondon);
      expect(travelRes.findings.some((f) => f.code === 'impossible_travel')).toBe(true);
      expect(travelRes.score).toBeGreaterThanOrEqual(60);
      expect(travelRes.anomalous).toBe(true);
    });
  });

  describe('AnomalyDetector', () => {
    it('sanitizes non-finite and fractional maxHistory bounds', () => {
      const detectorNan = new AnomalyDetector({ maxEventsPerWindow: 2_000 }, Number.NaN);
      const detectorInf = new AnomalyDetector({ maxEventsPerWindow: 2_000 }, Number.POSITIVE_INFINITY);
      const detectorSmall = new AnomalyDetector({ maxEventsPerWindow: 15 }, 3.9);

      const t0 = 1_700_000_000_000;
      for (let i = 0; i < 20; i += 1) {
        detectorSmall.observe({
          timestampMs: t0 + i,
          actorId: 'actor-1',
          eventType: 'vault.read',
          outcome: 'success',
        });
      }
      // Because maxHistory clamped to 10, history never exceeds 10 entries, so actorRecent.length + 1 <= 11 <= 15
      const smallAssessment = detectorSmall.observe({
        timestampMs: t0 + 25,
        actorId: 'actor-1',
        eventType: 'vault.read',
        outcome: 'success',
      });
      expect(smallAssessment.findings.some((f) => f.code === 'velocity_spike')).toBe(false);

      // Default 1_000 history bound applies for NaN / Infinity
      for (let i = 0; i < 1_050; i += 1) {
        detectorNan.observe({
          timestampMs: t0 + i,
          actorId: 'actor-1',
          eventType: 'vault.read',
          outcome: 'success',
        });
        detectorInf.observe({
          timestampMs: t0 + i,
          actorId: 'actor-1',
          eventType: 'vault.read',
          outcome: 'success',
        });
      }
      // With history bounded to 1_000, actorRecent.length + 1 = 1_001 (not 1_051)
      const nanCheck = new AnomalyDetector({ maxEventsPerWindow: 1_001 }, Number.NaN);
      for (let i = 0; i < 1_020; i += 1) {
        nanCheck.observe({
          timestampMs: t0 + i,
          actorId: 'actor-1',
          eventType: 'vault.read',
          outcome: 'success',
        });
      }
      const bounded = nanCheck.observe({
        timestampMs: t0 + 1_025,
        actorId: 'actor-1',
        eventType: 'vault.read',
        outcome: 'success',
      });
      expect(bounded.findings.some((f) => f.code === 'velocity_spike')).toBe(false);
    });
  });
});

describe('invariants hardening', () => {
  describe('createFencingToken', () => {
    it('creates a frozen token for valid inputs and rejects invalid scope or non-finite issuedAtMs', () => {
      const token = createFencingToken('item-1', 1, 0, 1_700_000_000_000);
      expect(Object.isFrozen(token)).toBe(true);
      expect(token).toEqual({
        scope: 'item-1',
        epoch: 1,
        revision: 0,
        issuedAtMs: 1_700_000_000_000,
      });

      expect(() => createFencingToken('', 1, 0, 1_000)).toThrow();
      expect(() => createFencingToken(123 as unknown as string, 1, 0, 1_000)).toThrow();
      expect(() => createFencingToken('item-1', 1, 0, Number.NaN)).toThrow();
      expect(() => createFencingToken('item-1', 1, 0, Number.POSITIVE_INFINITY)).toThrow();
      expect(() => createFencingToken('item-1', 1, 0, Number.NEGATIVE_INFINITY)).toThrow();
    });
  });

  describe('FencingGuard', () => {
    it('validates constructor initialEpoch and initialRevision bounds', () => {
      expect(() => new FencingGuard('', 1, 0)).toThrow();
      expect(() => new FencingGuard('item-1', 0, 0)).toThrow();
      expect(() => new FencingGuard('item-1', -1, 0)).toThrow();
      expect(() => new FencingGuard('item-1', 1.5, 0)).toThrow();
      expect(() => new FencingGuard('item-1', Number.NaN, 0)).toThrow();
      expect(() => new FencingGuard('item-1', Number.MAX_SAFE_INTEGER + 1, 0)).toThrow();
      expect(() => new FencingGuard('item-1', 1, -1)).toThrow();
      expect(() => new FencingGuard('item-1', 1, 0.5)).toThrow();
      expect(() => new FencingGuard('item-1', 1, Number.NaN)).toThrow();
      expect(() => new FencingGuard('item-1', 1, Number.POSITIVE_INFINITY)).toThrow();
    });

    it('guards nextEpoch against non-finite timestamps and MAX_SAFE_INTEGER overflow', () => {
      const guard = new FencingGuard('item-1', 1, 0);
      expect(() => guard.nextEpoch(Number.NaN)).toThrow();
      expect(() => guard.nextEpoch(Number.POSITIVE_INFINITY)).toThrow();
      // Epoch must not have been mutated by failed nextEpoch calls
      expect(guard.current().epoch).toBe(1);

      const next = guard.nextEpoch(1_700_000_000_000);
      expect(next.epoch).toBe(2);

      const maxGuard = new FencingGuard('item-1', Number.MAX_SAFE_INTEGER, 0);
      expect(() => maxGuard.nextEpoch(1_700_000_000_000)).toThrow();
      expect(maxGuard.current().epoch).toBe(Number.MAX_SAFE_INTEGER);
    });

    it('rejects malformed epochs and revisions in commit without poisoning guard state', () => {
      const guard = new FencingGuard('item-1', 2, 1);

      for (const badEpoch of [Number.NaN, Number.POSITIVE_INFINITY, 0, -3, 2.5, Number.MAX_SAFE_INTEGER + 1]) {
        const res = guard.commit({
          scope: 'item-1',
          epoch: badEpoch,
          revision: 1,
          issuedAtMs: 1_000,
        } as FencingToken);
        expect(res).toEqual({
          ok: false,
          currentEpoch: 2,
          currentRevision: 1,
          reason: 'stale_epoch',
        });
      }

      for (const badRev of [Number.NaN, Number.POSITIVE_INFINITY, -1, 1.5, Number.MAX_SAFE_INTEGER + 1]) {
        const res = guard.commit({
          scope: 'item-1',
          epoch: 2,
          revision: badRev,
          issuedAtMs: 1_000,
        } as FencingToken);
        expect(res).toEqual({
          ok: false,
          currentEpoch: 2,
          currentRevision: 1,
          reason: 'revision_conflict',
        });
      }

      // Guard state remains clean and accepts a valid commit
      const okRes = guard.commit(createFencingToken('item-1', 3, 1, 2_000));
      expect(okRes).toEqual({
        ok: true,
        currentEpoch: 3,
        currentRevision: 2,
      });

      // Revision overflow guard before incrementing
      const maxRevGuard = new FencingGuard('item-1', 1, Number.MAX_SAFE_INTEGER);
      expect(() =>
        maxRevGuard.commit(createFencingToken('item-1', 2, Number.MAX_SAFE_INTEGER, 3_000)),
      ).toThrow();
      expect(maxRevGuard.current().epoch).toBe(1);
      expect(maxRevGuard.current().revision).toBe(Number.MAX_SAFE_INTEGER);
    });

    it('validates minRevision in satisfiesWatermark', () => {
      const guard = new FencingGuard('item-1', 1, 5);
      expect(guard.satisfiesWatermark(0)).toBe(true);
      expect(guard.satisfiesWatermark(5)).toBe(true);
      expect(guard.satisfiesWatermark(6)).toBe(false);
      expect(guard.satisfiesWatermark(-1)).toBe(false);
      expect(guard.satisfiesWatermark(1.5)).toBe(false);
      expect(guard.satisfiesWatermark(Number.NaN)).toBe(false);
      expect(guard.satisfiesWatermark(Number.POSITIVE_INFINITY)).toBe(false);
      expect(guard.satisfiesWatermark(Number.NEGATIVE_INFINITY)).toBe(false);
      expect(guard.satisfiesWatermark(Number.MAX_SAFE_INTEGER + 1)).toBe(false);
    });
  });

  describe('LockOrderGraph', () => {
    it('enforces non-empty resource names and finite explicit ranks', () => {
      const graph = new LockOrderGraph();
      expect(() => graph.addResource('')).toThrow();
      expect(() => graph.addResource(null as unknown as string)).toThrow();
      expect(() => graph.addEdge('', 'res-b')).toThrow();
      expect(() => graph.addEdge('res-a', '')).toThrow();
      expect(() => graph.addResource('res-a', Number.NaN)).toThrow();
      expect(() => graph.addResource('res-a', Number.POSITIVE_INFINITY)).toThrow();
      expect(() => graph.addResource('res-a', Number.NEGATIVE_INFINITY)).toThrow();

      graph.addResource('res-a', 1);
      graph.addResource('res-b', 2);
      graph.addEdge('res-a', 'res-b');
      const guard = graph.createGuard();
      guard.acquire('res-a');
      guard.acquire('res-b');
      expect(guard.currentHeld()).toEqual(['res-a', 'res-b']);
      expect(() => guard.acquire('res-a')).toThrow(LockOrderViolationError);
    });
  });

  describe('isDeadlineExpired and withBoundedDeadline', () => {
    it('fails closed on non-finite deadlineAtMs or nowMs', () => {
      expect(isDeadlineExpired(1_000, 999)).toBe(false);
      expect(isDeadlineExpired(1_000, 1_000)).toBe(true);
      expect(isDeadlineExpired(Number.NaN, 1_000)).toBe(true);
      expect(isDeadlineExpired(1_000, Number.NaN)).toBe(true);
      expect(isDeadlineExpired(Number.POSITIVE_INFINITY, 1_000)).toBe(true);
      expect(isDeadlineExpired(1_000, Number.NEGATIVE_INFINITY)).toBe(true);
    });

    it('enforces upper 32-bit signed integer timer bound and positive finite timeoutMs', async () => {
      const ok = await withBoundedDeadline(async () => 'done', 500, 'fast-op');
      expect(ok).toBe('done');

      await expect(
        withBoundedDeadline(async () => 'never', 0, 'zero-op'),
      ).rejects.toThrow();
      await expect(
        withBoundedDeadline(async () => 'never', Number.NaN, 'nan-op'),
      ).rejects.toThrow();
      await expect(
        withBoundedDeadline(async () => 'never', 2_147_483_648, 'overflow-op'),
      ).rejects.toThrow();

      await expect(
        withBoundedDeadline(
          (signal) =>
            new Promise<string>((_resolve, reject) => {
              signal.addEventListener('abort', () => reject(signal.reason));
            }),
          15,
          'slow-op',
        ),
      ).rejects.toThrow(DeadlineExceededError);
    });
  });
});
