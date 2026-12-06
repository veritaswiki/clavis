import { existsSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { callMcpTool, waitForApproval } from '../src/client';
import { runCli, validateLeaseForChildEnv } from '../src/commands';
import { loadCliConfig, saveCliConfig, validateCliToken } from '../src/config';
import type { ClavisCliConfig, CliIO } from '../src/types';

function makeSyntheticToken(suffix = '9876543210'): string {
  return ['clv', 'ag', 'test', 'token', suffix].join('_');
}

function makeSyntheticSecret(suffix = '99887766'): string {
  return ['sk', 'test', 'secret', suffix].join('-');
}

function createIo(overrides: Partial<CliIO> = {}): {
  io: CliIO;
  getStdout: () => string;
  getStderr: () => string;
} {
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
    ...overrides,
  };
  return {
    io,
    getStdout: () => stdout,
    getStderr: () => stderr,
  };
}

const tempDirs: string[] = [];

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir) rmSync(dir, { recursive: true, force: true });
  }
});

function makeTempConfigPath(): string {
  const dir = mkdtempSync(join(tmpdir(), 'clavis-cli-sec-'));
  tempDirs.push(dir);
  return join(dir, 'config.json');
}

describe('CLI token validation hardening', () => {
  it('trims valid tokens and rejects empty, whitespace, CRLF, and control characters', () => {
    const valid = makeSyntheticToken();
    expect(validateCliToken(`  ${valid}\n`)).toBe(valid);

    expect(() => validateCliToken('')).toThrow(/non-empty/i);
    expect(() => validateCliToken('   \t\n ')).toThrow(/non-empty/i);
    expect(() => validateCliToken(`${valid} extra`)).toThrow(/whitespace|control/i);
    expect(() => validateCliToken(`${valid}\r\nX-Injected: 1`)).toThrow(/whitespace|control/i);
    expect(() => validateCliToken(`${valid}\x00tail`)).toThrow(/whitespace|control/i);
    expect(() => validateCliToken(`${valid}\x7f`)).toThrow(/whitespace|control/i);
  });

  it('rejects invalid tokens in saveCliConfig without writing config file', () => {
    const configPath = makeTempConfigPath();
    const { io } = createIo({ configPath });
    const badToken = `${makeSyntheticToken()}\r\nX-Evil: 1`;

    expect(() =>
      saveCliConfig({ baseUrl: 'https://clavis.example.com', token: badToken }, io),
    ).toThrow(/whitespace|control/i);
    expect(existsSync(configPath)).toBe(false);
  });

  it('throws on invalid CLAVIS_TOKEN env var and fails closed on invalid config file', () => {
    const configPath = makeTempConfigPath();
    const badToken = `${makeSyntheticToken()} injected`;

    const envIo = createIo({
      configPath,
      env: {
        CLAVIS_URL: 'https://clavis.example.com',
        CLAVIS_TOKEN: badToken,
      },
    }).io;
    expect(() => loadCliConfig(envIo)).toThrow(/whitespace|control/i);

    writeFileSync(
      configPath,
      JSON.stringify({
        baseUrl: 'https://clavis.example.com',
        token: `${makeSyntheticToken()}\r\nX-Header: bad`,
      }),
      'utf8',
    );
    const fileIo = createIo({ configPath, env: {} }).io;
    expect(loadCliConfig(fileIo)).toBeNull();
  });
});

describe('CLI MCP and approval client hardening', () => {
  it('scrubs config.token from server error messages in callMcpTool', async () => {
    const token = makeSyntheticToken('echo112233');
    const config: ClavisCliConfig = {
      baseUrl: 'https://clavis.example.com',
      token,
    };
    const fetchMock = vi.fn(async () =>
      new Response(
        JSON.stringify({
          error: { message: `Unauthorized bearer ${token} rejected by gateway` },
        }),
        { status: 401, headers: { 'content-type': 'application/json' } },
      ),
    ) as unknown as typeof fetch;

    const err = await callMcpTool(config, 'clavis_list_services', {}, fetchMock).catch(
      (e: unknown) => e,
    );
    expect(err).toBeInstanceOf(Error);
    const msg = (err as Error).message;
    expect(msg).not.toContain(token);
    expect(msg).toContain('[REDACTED_BY_CLAVIS]');
  });

  it('fails closed with a sanitized error on malformed JSON MCP tool payload', async () => {
    const token = makeSyntheticToken('malformed4455');
    const config: ClavisCliConfig = {
      baseUrl: 'https://clavis.example.com',
      token,
    };
    const fetchMock = vi.fn(async () =>
      new Response(
        JSON.stringify({
          result: {
            content: [{ text: `{not-valid-json ${token}` }],
          },
        }),
        { status: 200, headers: { 'content-type': 'application/json' } },
      ),
    ) as unknown as typeof fetch;

    const err = await callMcpTool(config, 'clavis_list_services', {}, fetchMock).catch(
      (e: unknown) => e,
    );
    expect(err).toBeInstanceOf(Error);
    const msg = (err as Error).message;
    expect(msg).toBe('Malformed MCP tool response payload');
    expect(msg).not.toContain(token);
  });

  it('fails closed in waitForApproval on malformed approval status payload', async () => {
    const token = makeSyntheticToken('appr778899');
    const config: ClavisCliConfig = {
      baseUrl: 'https://clavis.example.com',
      token,
    };
    const { io } = createIo();
    const fetchMock = vi.fn(async () =>
      new Response(
        JSON.stringify({
          result: {
            content: [
              {
                text: JSON.stringify({
                  approval: { id: 'appr_1', status: 'bogus_status' },
                }),
              },
            ],
          },
        }),
        { status: 200, headers: { 'content-type': 'application/json' } },
      ),
    ) as unknown as typeof fetch;

    await expect(
      waitForApproval(
        config,
        {
          id: 'appr_1',
          agentId: 'agent_1',
          agentName: 'cli',
          credentialId: 'cred_1',
          service: 'openai',
          toolName: 'jit.lease',
          scopeSummary: 'openai lease',
          status: 'pending',
          challenge: 'test-challenge',
          trustWindowMinutes: 0,
          verifiedWithBiometric: false,
          expiresAt: new Date(Date.now() + 60_000).toISOString(),
          createdAt: new Date().toISOString(),
          resolvedAt: null,
        },
        io,
        fetchMock,
      ),
    ).rejects.toThrow('Malformed approval status response');
  });
});

describe('clavis run env-var injection, expired lease, and stderr scrubbing defense', () => {
  const futureIso = () => new Date(Date.now() + 120_000).toISOString();
  const pastIso = () => new Date(Date.now() - 10_000).toISOString();

  it('validates dangerous env var names, syntax, NUL bytes, and expiry in validateLeaseForChildEnv', () => {
    const baseLease = {
      leaseId: 'lease_1',
      credentialId: 'cred_1',
      service: 'openai',
      envVarName: 'OPENAI_API_KEY',
      secretValue: makeSyntheticSecret(),
      expiresAt: futureIso(),
    };

    expect(validateLeaseForChildEnv(baseLease)).toEqual({ ok: true });

    for (const badName of [
      'LD_PRELOAD',
      'ld_preload',
      'PATH',
      'NODE_OPTIONS',
      'CLAVIS_TOKEN',
      'CLAVIS_URL',
      '1INVALID',
      'BAD-NAME',
      'FOO=BAR',
    ]) {
      const res = validateLeaseForChildEnv({ ...baseLease, envVarName: badName });
      expect(res.ok).toBe(false);
    }

    const nulRes = validateLeaseForChildEnv({
      ...baseLease,
      secretValue: `${makeSyntheticSecret()}\0tail`,
    });
    expect(nulRes.ok).toBe(false);

    const expiredRes = validateLeaseForChildEnv({
      ...baseLease,
      expiresAt: pastIso(),
    });
    expect(expiredRes).toEqual({ ok: false, reason: 'JIT lease is already expired' });
  });

  it('rejects dangerous envVarName, NUL secretValue, and expired lease in clavis run without spawning child', async () => {
    const token = makeSyntheticToken('run112233');
    const badLeases = [
      {
        leaseId: 'lease_1',
        credentialId: 'cred_1',
        service: 'openai',
        envVarName: 'LD_PRELOAD',
        secretValue: makeSyntheticSecret('1'),
        expiresAt: futureIso(),
      },
      {
        leaseId: 'lease_2',
        credentialId: 'cred_1',
        service: 'openai',
        envVarName: 'PATH',
        secretValue: makeSyntheticSecret('2'),
        expiresAt: futureIso(),
      },
      {
        leaseId: 'lease_3',
        credentialId: 'cred_1',
        service: 'openai',
        envVarName: 'NODE_OPTIONS',
        secretValue: makeSyntheticSecret('3'),
        expiresAt: futureIso(),
      },
      {
        leaseId: 'lease_4',
        credentialId: 'cred_1',
        service: 'openai',
        envVarName: 'CLAVIS_TOKEN',
        secretValue: makeSyntheticSecret('4'),
        expiresAt: futureIso(),
      },
      {
        leaseId: 'lease_5',
        credentialId: 'cred_1',
        service: 'openai',
        envVarName: '9BAD_VAR',
        secretValue: makeSyntheticSecret('5'),
        expiresAt: futureIso(),
      },
      {
        leaseId: 'lease_6',
        credentialId: 'cred_1',
        service: 'openai',
        envVarName: 'OPENAI_API_KEY',
        secretValue: `${makeSyntheticSecret('6')}\0nul`,
        expiresAt: futureIso(),
      },
      {
        leaseId: 'lease_7',
        credentialId: 'cred_1',
        service: 'openai',
        envVarName: 'OPENAI_API_KEY',
        secretValue: makeSyntheticSecret('7'),
        expiresAt: pastIso(),
      },
    ];

    for (const lease of badLeases) {
      const spawnChild = vi.fn(async () => 0);
      const fetchImpl = vi.fn(async () =>
        new Response(JSON.stringify({ outcome: 'worked', lease }), {
          status: 200,
          headers: { 'content-type': 'application/json' },
        }),
      ) as unknown as typeof fetch;

      const { io, getStderr } = createIo({
        env: {
          CLAVIS_URL: 'https://clavis.example.com',
          CLAVIS_TOKEN: token,
        },
        fetchImpl,
        spawnChild,
      });

      const exitCode = await runCli(['run', '--service', 'openai', '--', 'node', '-v'], io);
      expect(exitCode).toBe(1);
      expect(spawnChild).not.toHaveBeenCalled();
      expect(getStderr()).toContain('JIT lease rejected:');
    }
  });

  it('scrubs config.token from stderr when JIT lease is refused', async () => {
    const token = makeSyntheticToken('refuse5566');
    const spawnChild = vi.fn(async () => 0);
    const fetchImpl = vi.fn(async () =>
      new Response(
        JSON.stringify({
          outcome: 'refused',
          error: { message: `Denied lease for bearer ${token}` },
        }),
        { status: 403, headers: { 'content-type': 'application/json' } },
      ),
    ) as unknown as typeof fetch;

    const { io, getStderr } = createIo({
      env: {
        CLAVIS_URL: 'https://clavis.example.com',
        CLAVIS_TOKEN: token,
      },
      fetchImpl,
      spawnChild,
    });

    const exitCode = await runCli(['run', '--service', 'openai', '--', 'node', '-v'], io);
    expect(exitCode).toBe(1);
    expect(spawnChild).not.toHaveBeenCalled();
    expect(getStderr()).not.toContain(token);
    expect(getStderr()).toContain('[REDACTED_BY_CLAVIS]');
  });
});
