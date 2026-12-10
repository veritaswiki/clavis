import { describe, expect, it } from 'vitest';
import type { DoSql } from '../src/lib/do-sql';
import type { TransactionStorage } from '../src/lib/kek-wrap';
import { ApprovalService, expireStaleApprovals } from '../src/durable/gateway/approvals';
import type { ApprovalRow, TrustWindowRow, WebAuthnChallengeRow, WebAuthnRow } from '../src/durable/gateway/types';
import { env } from './helpers';

function createMockGatewayStore() {
  const approvals = new Map<string, ApprovalRow>();
  const trustWindows = new Map<string, TrustWindowRow>();
  const challenges = new Map<string, WebAuthnChallengeRow>();
  const credentials = new Map<string, WebAuthnRow>();
  let txCount = 0;

  const sql = {
    exec(query: string, ...params: unknown[]) {
      const q = query.replace(/\s+/g, ' ').trim();
      if (q.startsWith("UPDATE approval_requests SET status = 'expired'")) {
        const [now] = params as [string];
        for (const row of approvals.values()) {
          if (row.status === 'pending' && row.expires_at <= now) row.status = 'expired';
        }
        return;
      }
      if (q.startsWith("UPDATE approval_requests SET status = 'refused'")) {
        const [now, id, exp] = params as [string, string, string];
        const row = approvals.get(id);
        if (row && row.status === 'pending' && row.expires_at > exp) {
          row.status = 'refused';
          row.resolved_at = now;
        }
        return;
      }
      if (q.startsWith("UPDATE approval_requests SET status = 'approved'")) {
        const [mins, bio, now, id, exp] = params as [number | null, number, string, string, string];
        const row = approvals.get(id);
        if (row && row.status === 'pending' && row.expires_at > exp) {
          row.status = 'approved';
          row.trust_window_minutes = mins;
          row.verified_with_biometric = bio;
          row.resolved_at = now;
        }
        return;
      }
      if (q.startsWith('INSERT INTO trust_windows')) {
        const [id, agent_id, credential_id, scope, created_at, expires_at] = params as [
          string, string, string, 'read_only' | 'all_tools', string, string,
        ];
        trustWindows.set(id, { id, agent_id, credential_id, scope, created_at, expires_at });
        return;
      }
      if (q.startsWith('DELETE FROM trust_windows')) {
        trustWindows.delete(params[0] as string);
        return;
      }
      if (q.startsWith('DELETE FROM webauthn_challenges WHERE expires_at <= ?')) {
        const [now] = params as [string];
        for (const [k, v] of challenges.entries()) {
          if (v.expires_at <= now) challenges.delete(k);
        }
        return;
      }
      if (q.startsWith('DELETE FROM webauthn_challenges WHERE id = ?')) {
        challenges.delete(params[0] as string);
        return;
      }
      if (q.startsWith('INSERT INTO webauthn_challenges')) {
        const [id, purpose, challenge, target_id, created_at, expires_at] = params as [
          string, 'login' | 'register' | 'delete', string, string | null, string, string,
        ];
        challenges.set(id, { id, purpose, challenge, target_id, created_at, expires_at });
        return;
      }
      if (q.startsWith('DELETE FROM webauthn_credentials WHERE id = ?')) {
        credentials.delete(params[0] as string);
      }
    },
    one<T>(query: string, ...params: unknown[]): T | null {
      const q = query.replace(/\s+/g, ' ').trim();
      if (q.startsWith('SELECT * FROM approval_requests WHERE id = ?')) {
        return (approvals.get(params[0] as string) ?? null) as T | null;
      }
      if (q.startsWith('SELECT * FROM trust_windows WHERE id = ?')) {
        return (trustWindows.get(params[0] as string) ?? null) as T | null;
      }
      if (q.startsWith('SELECT COUNT(*) as count FROM webauthn_credentials')) {
        return { count: credentials.size } as T;
      }
      if (q.startsWith('SELECT * FROM webauthn_credentials WHERE id = ?')) {
        return (credentials.get(params[0] as string) ?? null) as T | null;
      }
      if (q.startsWith('SELECT * FROM webauthn_challenges WHERE id = ? AND purpose = ? AND expires_at > ?')) {
        const [id, purpose, now] = params as [string, string, string];
        const ch = challenges.get(id);
        return (ch && ch.purpose === purpose && ch.expires_at > now ? ch : null) as T | null;
      }
      return null;
    },
    all<T>(query: string): T[] {
      const q = query.replace(/\s+/g, ' ').trim();
      if (q.startsWith('SELECT * FROM webauthn_credentials')) return [...credentials.values()] as T[];
      if (q.startsWith('SELECT * FROM approval_requests')) return [...approvals.values()] as T[];
      if (q.startsWith('SELECT * FROM trust_windows')) return [...trustWindows.values()] as T[];
      return [];
    },
  } as unknown as DoSql;

  const storage: TransactionStorage = {
    transactionSync<T>(fn: () => T): T {
      txCount += 1;
      return fn();
    },
  };

  return { approvals, trustWindows, challenges, credentials, sql, storage, getTxCount: () => txCount };
}

function seedPendingApproval(id: string, expiresAt: string): ApprovalRow {
  return {
    id,
    agent_id: 'agent-1',
    agent_name: 'Test Agent',
    credential_id: 'cred-1',
    service: 'GitHub',
    tool_name: 'http.request',
    scope_summary: 'POST https://api.github.com/repos',
    scope_digest: 'digest-1',
    challenge: 'chal-1',
    status: 'pending',
    trust_window_minutes: null,
    verified_with_biometric: 0,
    created_at: '2026-01-01T00:00:00.000Z',
    expires_at: expiresAt,
    resolved_at: null,
    consumed_at: null,
  };
}

describe('ApprovalService adversarial & transactionSync invariants', () => {
  it('expires only pending approvals at or past expires_at', () => {
    const store = createMockGatewayStore();
    store.approvals.set('a1', seedPendingApproval('a1', '2026-01-01T00:05:00.000Z'));
    store.approvals.set('a2', seedPendingApproval('a2', '2026-01-01T00:10:00.000Z'));
    expireStaleApprovals(store.sql, '2026-01-01T00:05:00.000Z');
    expect(store.approvals.get('a1')?.status).toBe('expired');
    expect(store.approvals.get('a2')?.status).toBe('pending');
  });

  it('rejects malformed resolveApproval payloads, invalid scopes, and double resolution', async () => {
    const store = createMockGatewayStore();
    const svc = new ApprovalService(store.sql, env, store.storage);
    store.approvals.set('a1', seedPendingApproval('a1', '2099-01-01T00:00:00.000Z'));

    expect((await svc.resolveApproval('a1', null)).status).toBe(400);
    expect((await svc.resolveApproval('a1', [])).status).toBe(400);
    expect((await svc.resolveApproval('a1', { decision: 'maybe' })).status).toBe(400);
    expect((await svc.resolveApproval('a1', { decision: 'approve', trustWindowScope: 'admin' })).status).toBe(400);
    expect((await svc.resolveApproval('missing', { decision: 'refuse' })).status).toBe(404);

    const approveRes = await svc.resolveApproval('a1', {
      decision: 'approve',
      trustWindowMinutes: 9999,
      trustWindowScope: 'read_only',
    });
    expect(approveRes.status).toBe(200);
    expect(store.getTxCount()).toBeGreaterThan(0);
    const body = (await approveRes.json()) as {
      approval: { status: string; trustWindowMinutes: number };
      trustWindow: { id: string };
    };
    expect(body.approval.status).toBe('approved');
    expect(body.approval.trustWindowMinutes).toBe(240);
    expect(store.trustWindows.has(body.trustWindow.id)).toBe(true);

    const replayRes = await svc.resolveApproval('a1', { decision: 'refuse' });
    expect(replayRes.status).toBe(409);
  });

  it('enforces biometric_required when passkeys exist and rejects unauthenticated passkey deletion', async () => {
    const store = createMockGatewayStore();
    const svc = new ApprovalService(store.sql, env, store.storage);
    store.approvals.set('a1', seedPendingApproval('a1', '2099-01-01T00:00:00.000Z'));
    store.credentials.set('pk-1', {
      id: 'pk-1',
      credential_id: 'cred-id-1',
      label: 'Key 1',
      public_key_spki: 'spki',
      algorithm: 'ES256',
      transports_json: '["internal"]',
      sign_count: 1,
      created_at: '2026-01-01T00:00:00.000Z',
      last_used_at: null,
    });

    const bioRes = await svc.resolveApproval('a1', { decision: 'approve' });
    expect(bioRes.status).toBe(403);
    const bioBody = (await bioRes.json()) as { error: { code: string } };
    expect(bioBody.error.code).toBe('biometric_required');

    expect((await svc.deleteWebAuthnCredential('missing', {})).status).toBe(404);
    expect((await svc.deleteWebAuthnCredential('pk-1', {})).status).toBe(403);

    const chalRes = svc.issueWebAuthnChallenge({ purpose: 'delete', targetId: 'pk-other' });
    expect(chalRes.status).toBe(201);
    const { id: challengeId } = (await chalRes.json()) as { id: string };
    const mismatchRes = await svc.deleteWebAuthnCredential('pk-1', {
      challengeId,
      assertion: { credentialId: 'cred-id-1', authenticatorData: 'a', clientDataJSON: 'b', signature: 'c' },
    });
    expect(mismatchRes.status).toBe(403);
  });
});
