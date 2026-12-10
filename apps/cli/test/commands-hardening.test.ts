import { describe, expect, it, vi } from 'vitest';
import type { JitLeaseDTO } from '@clavis/shared/gateway/types';
import { runCli, validateLeaseForChildEnv } from '../src/commands';
import type { CliIO } from '../src/types';

function makeToken(suffix = 'abcdef123456'): string {
  return ['clv', 'ag', 'adv', suffix].join('_');
}

function makeIo(overrides: Partial<CliIO> = {}) {
  let stdout = '';
  let stderr = '';
  const io: CliIO = {
    stdout: (chunk) => {
      stdout += chunk;
    },
    stderr: (chunk) => {
      stderr += chunk;
    },
    sleep: async () => {},
    env: { CLAVIS_URL: 'https://clavis.example.com', CLAVIS_TOKEN: makeToken() },
    ...overrides,
  };
  return { io, getStdout: () => stdout, getStderr: () => stderr };
}

function makeLease(overrides: Partial<JitLeaseDTO> = {}): JitLeaseDTO {
  return {
    leaseId: 'lease-1',
    credentialId: 'cred-1',
    service: 'GitHub',
    envVarName: 'GITHUB_TOKEN',
    secretValue: ['ghp', 'synthetic', 'value', '001'].join('_'),
    expiresAt: new Date(Date.now() + 60_000).toISOString(),
    ...overrides,
  };
}

describe('cli commands adversarial hardening', () => {
  it('rejects malformed, protected, empty, NUL-byte, and expired leases in validateLeaseForChildEnv', () => {
    const now = Date.parse('2026-06-01T12:00:00.000Z');
    expect(validateLeaseForChildEnv(makeLease({ envVarName: '123_BAD' }), now).ok).toBe(false);
    expect(validateLeaseForChildEnv(makeLease({ envVarName: 'BAD=NAME' }), now).ok).toBe(false);
    for (const protectedName of ['path', 'LD_PRELOAD', '__proto__', 'Constructor', 'prototype', 'CLAVIS_TOKEN']) {
      const res = validateLeaseForChildEnv(makeLease({ envVarName: protectedName }), now);
      expect(res.ok).toBe(false);
    }
    expect(validateLeaseForChildEnv(makeLease({ secretValue: '' }), now).ok).toBe(false);
    expect(validateLeaseForChildEnv(makeLease({ secretValue: 'abc\0def' }), now).ok).toBe(false);
    expect(validateLeaseForChildEnv(makeLease({ expiresAt: '2026-06-01T12:00:00.000Z' }), now).ok).toBe(false);
    expect(validateLeaseForChildEnv(makeLease({ expiresAt: '2026-06-01T12:05:00.000Z' }), now)).toEqual({ ok: true });
    expect(validateLeaseForChildEnv(makeLease({ expiresAt: 'not-a-date' }), now)).toEqual({ ok: true });
  });

  it('rejects invalid --header, CRLF header smuggling, invalid --cost, and invalid --limit with exit code 2', async () => {
    for (const args of [
      ['tool', 'http', 'GitHub', 'GET', 'https://api.github.com/user', '--header', 'NoColon'],
      ['tool', 'http', 'GitHub', 'GET', 'https://api.github.com/user', '--header', ': value'],
      ['tool', 'http', 'GitHub', 'GET', 'https://api.github.com/user', '--header', 'X-Test: val\r\nX-Evil: 1'],
      ['tool', 'http', 'GitHub', 'GET', 'https://api.github.com/user', '--cost', '-1'],
      ['tool', 'http', 'GitHub', 'GET', 'https://api.github.com/user', '--cost', 'Infinity'],
      ['tool', 'http', 'GitHub', 'GET', 'https://api.github.com/user', '--cost'],
      ['tool', 'mail-read', '--limit', '0'],
      ['tool', 'mail-read', '--limit', '21'],
      ['tool', 'mail-read', '--limit', '2.5'],
      ['tool', 'mail-manage', 'bogus', '--identity', 'id-1'],
      ['tool', 'mail-manage', 'archive', '--identity', 'id-1'],
      ['run', '--service', 'GitHub', '--ttl', '0', '--', 'echo', 'hi'],
      ['run', '--service', 'GitHub', '--ttl', '999999', '--', 'echo', 'hi'],
      ['run', '--service', 'GitHub', '--ttl', '--', 'echo', 'hi'],
    ]) {
      const { io } = makeIo();
      const code = await runCli(args, io);
      expect(code).toBe(2);
    }
  });

  it('strips CLAVIS_TOKEN variants from child env and rejects duplicate env vars across services', async () => {
    const token = makeToken('stripcheck99');
    let capturedEnv: NodeJS.ProcessEnv | undefined;
    const fetchImpl = vi.fn<typeof fetch>(async (_input, init) => {
      const reqBody = JSON.parse(String(init?.body ?? '{}')) as { service: string };
      return new Response(
        JSON.stringify({ lease: makeLease({ service: reqBody.service, envVarName: 'SHARED_API_KEY' }) }),
        { status: 200, headers: { 'content-type': 'application/json' } },
      );
    });

    const dup = makeIo({
      env: { CLAVIS_URL: 'https://clavis.example.com', CLAVIS_TOKEN: token, clavis_token: token },
      fetchImpl,
      spawnChild: async (_cmd, _args, env) => {
        capturedEnv = env;
        return 0;
      },
    });
    const dupCode = await runCli(['run', '--service', 'GitHub', '--service', 'OpenAI', '--', 'node', '-v'], dup.io);
    expect(dupCode).toBe(1);
    expect(dup.getStderr()).toContain('duplicate environment variable');

    const single = makeIo({
      env: { CLAVIS_URL: 'https://clavis.example.com', CLAVIS_TOKEN: token, clavis_token: token, SAFE_VAR: '1' },
      fetchImpl,
      spawnChild: async (_cmd, _args, env) => {
        capturedEnv = env;
        return 0;
      },
    });
    const singleCode = await runCli(['run', '--service', 'GitHub', '--', 'node', '-v'], single.io);
    expect(singleCode).toBe(0);
    expect(capturedEnv?.CLAVIS_TOKEN).toBeUndefined();
    expect(capturedEnv?.clavis_token).toBeUndefined();
    expect(capturedEnv?.SHARED_API_KEY).toBeDefined();
    expect(capturedEnv?.SAFE_VAR).toBe('1');
  });

  it('scrubs bearer token from thrown errors and preserves exit code 3 on pending_approval', async () => {
    const token = makeToken('scrubme88888');
    const errIo = makeIo({
      env: { CLAVIS_URL: 'https://clavis.example.com', CLAVIS_TOKEN: token },
      fetchImpl: vi.fn<typeof fetch>(async () => {
        throw new Error(`upstream failed with ${token}`);
      }),
    });
    const errCode = await runCli(['status'], errIo.io);
    expect(errCode).toBe(1);
    expect(errIo.getStderr()).not.toContain(token);

    const pendingIo = makeIo({
      env: { CLAVIS_URL: 'https://clavis.example.com', CLAVIS_TOKEN: token },
      fetchImpl: vi.fn<typeof fetch>(async () =>
        new Response(
          JSON.stringify({
            outcome: 'pending_approval',
            approval: { id: 'appr-1', status: 'pending' },
          }),
          { status: 202, headers: { 'content-type': 'application/json' } },
        ),
      ),
    });
    const pendingCode = await runCli(['run', '--service', 'GitHub', '--', 'echo', 'ok'], pendingIo.io);
    expect(pendingCode).toBe(3);
    expect(pendingIo.getStdout()).toContain('pending_approval');
  });
});
