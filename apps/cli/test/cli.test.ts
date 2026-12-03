import { mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { normalizeBaseUrl, parseArgs, runCli } from '../src/index';

describe('Clavis unified CLI (v0.1.2)', () => {
  let tempDir: string;
  let configPath: string;

  beforeEach(() => {
    tempDir = mkdtempSync(join(tmpdir(), 'clavis-cli-test-'));
    configPath = join(tempDir, 'config.json');
  });

  afterEach(() => {
    rmSync(tempDir, { recursive: true, force: true });
  });

  it('parses flags and double-dash child commands cleanly', () => {
    const p = parseArgs([
      'run',
      '--service',
      'Tailscale',
      '--ttl=300',
      '--wait',
      '--',
      'tailscale',
      'status',
      '--json',
    ]);
    expect(p.positional).toEqual(['run']);
    expect(p.flags.service).toEqual(['Tailscale']);
    expect(p.flags.ttl).toEqual(['300']);
    expect(p.booleans.has('wait')).toBe(true);
    expect(p.afterDash).toEqual(['tailscale', 'status', '--json']);
  });

  it('saves credentials with login, prints masked mcp-config, and executes custody tool calls with async --wait', async () => {
    const out: string[] = [];
    const err: string[] = [];

    const loginCode = await runCli(
      ['login', '--url', 'https://clavis.example.com/', '--token', 'clv_ag_secret1234567890'],
      { stdout: (s) => out.push(s), stderr: (s) => err.push(s), configPath, env: {} },
    );
    expect(loginCode).toBe(0);
    expect(out.join('')).toContain(configPath);

    out.length = 0;
    const mcpCode = await runCli(['mcp-config'], {
      stdout: (s) => out.push(s),
      stderr: (s) => err.push(s),
      configPath,
      env: {},
    });
    expect(mcpCode).toBe(0);
    expect(out.join('')).toContain('https://clavis.example.com/mcp');
    expect(out.join('')).not.toContain('secret1234567890');

    // Simulate pending_approval -> approved -> worked flow via /mcp
    let calls = 0;
    const fakeFetch: typeof fetch = async (_input, init) => {
      const payload = JSON.parse(String(init?.body)) as {
        params: { name: string; arguments: Record<string, unknown> };
      };
      calls += 1;
      if (payload.params.name === 'clavis_http_request' && !payload.params.arguments.approvalId) {
        return Response.json({
          jsonrpc: '2.0',
          id: 1,
          result: {
            content: [
              {
                text: JSON.stringify({
                  outcome: 'pending_approval',
                  auditId: 'aud-1',
                  approval: {
                    id: 'app-1',
                    service: 'Cloudflare',
                    scopeSummary: 'GET api.cloudflare.com/zones',
                    status: 'pending',
                    expiresAt: new Date(Date.now() + 60_000).toISOString(),
                  },
                }),
              },
            ],
            isError: false,
          },
        });
      }
      if (payload.params.name === 'clavis_check_approval') {
        return Response.json({
          jsonrpc: '2.0',
          id: 1,
          result: {
            content: [
              {
                text: JSON.stringify({
                  approval: { id: 'app-1', status: 'approved' },
                }),
              },
            ],
            isError: false,
          },
        });
      }
      if (payload.params.name === 'clavis_http_request' && payload.params.arguments.approvalId === 'app-1') {
        return Response.json({
          jsonrpc: '2.0',
          id: 1,
          result: {
            content: [
              {
                text: JSON.stringify({
                  outcome: 'worked',
                  auditId: 'aud-2',
                  httpStatus: 200,
                  body: '{"success":true}',
                }),
              },
            ],
            isError: false,
          },
        });
      }
      throw new Error(`Unexpected MCP tool: ${payload.params.name}`);
    };

    out.length = 0;
    err.length = 0;
    const httpCode = await runCli(
      ['tool', 'http', 'Cloudflare', 'GET', 'https://api.cloudflare.com/zones', '--wait'],
      {
        stdout: (s) => out.push(s),
        stderr: (s) => err.push(s),
        configPath,
        env: {},
        fetchImpl: fakeFetch,
        sleep: async () => {},
      },
    );
    expect(httpCode).toBe(0);
    expect(calls).toBe(3);
    expect(err.join('')).toContain('Waiting for Touch ID / Face ID approval');
    expect(out.join('')).toContain('"outcome": "worked"');
  });

  it('injects controlled JIT lease only into child env and strips CLAVIS_TOKEN', async () => {
    const out: string[] = [];
    const err: string[] = [];
    let capturedEnv: Record<string, string | undefined> = {};
    let capturedCmd: string[] = [];

    const code = await runCli(
      ['run', '--service', 'Tailscale', '--ttl', '600', '--', 'tailscale', 'status'],
      {
        stdout: (s) => out.push(s),
        stderr: (s) => err.push(s),
        configPath,
        env: {
          CLAVIS_URL: 'https://clavis.example.com',
          CLAVIS_TOKEN: 'clv_ag_parent_token',
          PATH: '/usr/bin',
        },
        fetchImpl: async () =>
          Response.json({
            outcome: 'worked',
            auditId: 'aud-lease',
            lease: {
              leaseId: 'lease-1',
              service: 'Tailscale',
              envVarName: 'TAILSCALE_API_KEY',
              secretValue: 'tskey-ephemeral-999999',
              expiresAt: new Date(Date.now() + 600_000).toISOString(),
            },
          }),
        spawnChild: async (cmd, args, env) => {
          capturedCmd = [cmd, ...args];
          capturedEnv = env;
          return 0;
        },
      },
    );
    expect(code).toBe(0);
    expect(capturedCmd).toEqual(['tailscale', 'status']);
    expect(capturedEnv?.TAILSCALE_API_KEY).toBe('tskey-ephemeral-999999');
    expect(capturedEnv?.CLAVIS_TOKEN).toBeUndefined();
    expect(out.join('')).not.toContain('tskey-ephemeral-999999');
    expect(err.join('')).not.toContain('tskey-ephemeral-999999');
  });

  it('rejects remote http:// URLs, supports --token-stdin, and tightens config permissions (M4)', async () => {
    expect(() => normalizeBaseUrl('http://remote.example.com')).toThrow(/insecure http/i);
    expect(() => normalizeBaseUrl('http://127.example.com')).toThrow(/insecure http/i);
    expect(normalizeBaseUrl('http://127.0.0.1:8787/')).toBe('http://127.0.0.1:8787');
    expect(normalizeBaseUrl('https://clavis.example.com/')).toBe('https://clavis.example.com');

    const out: string[] = [];
    const err: string[] = [];
    const nestedPath = join(tempDir, 'nested', 'config.json');

    const badCode = await runCli(['login', '--url', 'http://evil.example.com', '--token-stdin'], {
      stdout: (s) => out.push(s),
      stderr: (s) => err.push(s),
      readStdin: async () => 'clv_ag_stdin_token_123456\n',
      configPath: nestedPath,
      env: {},
    });
    expect(badCode).toBe(2);
    expect(err.join('')).toMatch(/insecure http/i);

    err.length = 0;
    const okCode = await runCli(['login', '--url', 'https://clavis.example.com', '--token-stdin'], {
      stdout: (s) => out.push(s),
      stderr: (s) => err.push(s),
      readStdin: async () => 'clv_ag_stdin_token_123456\n',
      configPath: nestedPath,
      env: {},
    });
    expect(okCode).toBe(0);
    expect(statSync(join(tempDir, 'nested')).mode & 0o777).toBe(0o700);
    expect(statSync(nestedPath).mode & 0o777).toBe(0o600);
  });

  it('prints fingerprints in status and structured approval.id on 202 run without --wait (M4)', async () => {
    const out: string[] = [];
    const err: string[] = [];

    const statusCode = await runCli(['status'], {
      stdout: (s) => out.push(s),
      stderr: (s) => err.push(s),
      configPath,
      env: { CLAVIS_URL: 'https://clavis.example.com', CLAVIS_TOKEN: 'clv_ag_tok' },
      fetchImpl: async () =>
        Response.json({
          jsonrpc: '2.0',
          id: 1,
          result: {
            content: [
              {
                text: JSON.stringify({
                  services: [
                    { id: 'c1', service: 'GitHub', label: 'GH', fingerprint: 'sha256:abcd1234' },
                  ],
                }),
              },
            ],
            isError: false,
          },
        }),
    });
    expect(statusCode).toBe(0);
    const statusJson = JSON.parse(out.join('')) as {
      services: Array<{ fingerprint: string | null }>;
    };
    expect(statusJson.services[0].fingerprint).toBe('sha256:abcd1234');

    out.length = 0;
    err.length = 0;
    const pendingCode = await runCli(['run', '--service', 'Tailscale', '--', 'echo', 'hi'], {
      stdout: (s) => out.push(s),
      stderr: (s) => err.push(s),
      configPath,
      env: { CLAVIS_URL: 'https://clavis.example.com', CLAVIS_TOKEN: 'clv_ag_tok' },
      fetchImpl: async () =>
        Response.json(
          {
            outcome: 'pending_approval',
            approval: {
              id: 'app-lease-42',
              service: 'Tailscale',
              scopeSummary: 'JIT env lease for Tailscale',
              status: 'pending',
              expiresAt: new Date(Date.now() + 60_000).toISOString(),
            },
          },
          { status: 202 },
        ),
    });
    expect(pendingCode).toBe(3);
    const pendingJson = JSON.parse(out.join('')) as {
      outcome: string;
      approval: { id: string };
      hint: string;
    };
    expect(pendingJson.outcome).toBe('pending_approval');
    expect(pendingJson.approval.id).toBe('app-lease-42');
    expect(pendingJson.hint).toContain('--approval-id app-lease-42');
  });

  it('enforces JIT lease TTL deadline by terminating long-running child process (H7)', async () => {
    const out: string[] = [];
    const err: string[] = [];

    const code = await runCli(
      ['run', '--service', 'Tailscale', '--ttl', '60', '--', process.execPath, '-e', 'setTimeout(() => {}, 10000)'],
      {
        stdout: (s) => out.push(s),
        stderr: (s) => err.push(s),
        configPath,
        env: {
          CLAVIS_URL: 'https://clavis.example.com',
          CLAVIS_TOKEN: 'clv_ag_parent_token',
          PATH: process.env.PATH,
        },
        fetchImpl: async () =>
          Response.json({
            outcome: 'worked',
            auditId: 'aud-ttl',
            lease: {
              leaseId: 'lease-ttl',
              service: 'Tailscale',
              envVarName: 'TAILSCALE_API_KEY',
              secretValue: 'ephemeral-ttl-secret',
              // Expires in 150ms so the test finishes rapidly while exercising real child termination
              expiresAt: new Date(Date.now() + 150).toISOString(),
            },
          }),
      },
    );
    expect(code).toBe(124);
    expect(err.join('')).toMatch(/TTL expired/i);
  });

  it('prints CLAVIS_VERSION for both --version and version subcommand', async () => {
    const out1: string[] = [];
    const code1 = await runCli(['--version'], {
      stdout: (s) => out1.push(s),
      stderr: () => {},
      configPath,
      env: {},
    });
    expect(code1).toBe(0);
    expect(out1.join('').trim()).toMatch(/^\d+\.\d+\.\d+$/);

    const out2: string[] = [];
    const code2 = await runCli(['version'], {
      stdout: (s) => out2.push(s),
      stderr: () => {},
      configPath,
      env: {},
    });
    expect(code2).toBe(0);
    expect(out2.join('').trim()).toBe(out1.join('').trim());
  });

  it('executes tool list, probe, mail-read, mail-draft and handles MCP failures with exit code 1', async () => {
    const env = { CLAVIS_URL: 'https://clavis.example.com', CLAVIS_TOKEN: 'clv_ag_tok' };
    const seenTools: Array<{ name: string; args: Record<string, unknown> }> = [];
    const fakeFetch: typeof fetch = async (_input, init) => {
      const payload = JSON.parse(String(init?.body)) as {
        params: { name: string; arguments: Record<string, unknown> };
      };
      seenTools.push({ name: payload.params.name, args: payload.params.arguments });
      if (payload.params.name === 'clavis_probe_service' && payload.params.arguments.service === 'Broken') {
        return Response.json({ jsonrpc: '2.0', id: 1, error: { message: 'Gateway unavailable' } }, { status: 503 });
      }
      return Response.json({
        jsonrpc: '2.0',
        id: 1,
        result: {
          content: [{ text: JSON.stringify({ ok: true, tool: payload.params.name }) }],
          isError: false,
        },
      });
    };

    const run = async (args: string[]) => {
      const out: string[] = [];
      const err: string[] = [];
      const code = await runCli(args, {
        stdout: (s) => out.push(s),
        stderr: (s) => err.push(s),
        configPath,
        env,
        fetchImpl: fakeFetch,
      });
      return { code, out: out.join(''), err: err.join('') };
    };

    const listRes = await run(['tool', 'list']);
    expect(listRes.code).toBe(0);
    expect(JSON.parse(listRes.out).tool).toBe('clavis_list_services');

    const probeRes = await run(['tool', 'probe', 'GitHub', '--url', 'https://api.github.com/user']);
    expect(probeRes.code).toBe(0);
    expect(seenTools[1]).toEqual({
      name: 'clavis_probe_service',
      args: { service: 'GitHub', url: 'https://api.github.com/user' },
    });

    const mailReadRes = await run(['tool', 'mail-read', '--identity', 'id-9', '--limit', '5']);
    expect(mailReadRes.code).toBe(0);
    expect(seenTools[2]).toEqual({
      name: 'clavis_mail_read',
      args: { identityId: 'id-9', limit: 5 },
    });

    const mailDraftRes = await run([
      'tool',
      'mail-draft',
      '--identity',
      'id-9',
      '--to',
      'ops@example.com',
      '--subject',
      'Status',
      '--body',
      'All green',
    ]);
    expect(mailDraftRes.code).toBe(0);
    expect(seenTools[3]).toEqual({
      name: 'clavis_mail_draft',
      args: {
        identityId: 'id-9',
        toAddress: 'ops@example.com',
        subject: 'Status',
        body: 'All green',
      },
    });

    const failRes = await run(['tool', 'probe', 'Broken']);
    expect(failRes.code).toBe(1);
    expect(failRes.err).toContain('Gateway unavailable');
  });

  it('generates Varlock .env.schema from clavis_list_services metadata with @proxy, --out, and --plugin', async () => {
    const env = {
      CLAVIS_URL: 'https://clavis.example.com',
      CLAVIS_TOKEN: 'clv_ag_schema_test_tok',
    };
    const fakeFetch: typeof fetch = async (_input, init) => {
      const payload = JSON.parse(String(init?.body)) as {
        params: { name: string };
      };
      expect(payload.params.name).toBe('clavis_list_services');
      return Response.json({
        jsonrpc: '2.0',
        id: 1,
        result: {
          content: [
            {
              text: JSON.stringify({
                services: [
                  {
                    id: 'cred-1',
                    service: 'OpenAI',
                    label: 'OpenAI Production',
                    fingerprint: 'sk-...8a2f',
                    allowedDomains: ['api.openai.com'],
                    allowedMethods: ['GET', 'POST'],
                    allowedPaths: ['/v1/**'],
                  },
                  {
                    id: 'cred-2',
                    service: 'Stripe',
                    label: 'Stripe Billing',
                    fingerprint: 'sk_live_...9910',
                    allowedDomains: ['api.stripe.com', 'files.stripe.com'],
                    allowedMethods: ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD'],
                    deniedPaths: ['/v1/refunds/**', '/v1/payouts/**'],
                  },
                  {
                    id: 'cred-3',
                    service: 'OpenAI',
                    label: 'OpenAI Staging',
                    fingerprint: 'sk-...11aa',
                    allowedDomains: ['api.openai.com'],
                  },
                ],
              }),
            },
          ],
          isError: false,
        },
      });
    };

    const out: string[] = [];
    const err: string[] = [];
    const code = await runCli(
      [
        'varlock-schema',
        '--proxy',
        '--plugin',
        'clavis-varlock-plugin@0.2.0',
        '--ttl',
        '300',
        '--wait',
        '--cache-ttl',
        '5m',
      ],
      {
        stdout: (s) => out.push(s),
        stderr: (s) => err.push(s),
        configPath,
        env,
        fetchImpl: fakeFetch,
      },
    );
    expect(code).toBe(0);
    expect(err.join('')).toBe('');
    const schema = out.join('');
    expect(schema).toContain('# @plugin(clavis-varlock-plugin@0.2.0)');
    expect(schema).toContain(
      '# @initClavis(url=$CLAVIS_URL, token=$CLAVIS_TOKEN, ttl=300, waitForApproval=true, cacheTtl="5m")',
    );
    expect(schema).toContain('# @proxyConfig={egress="strict"}');
    expect(schema).toContain('# @type=clavisUrl @internal');
    expect(schema).toContain('# @type=clavisToken @sensitive @internal');
    expect(schema).toContain('# @proxy(domain="api.openai.com", path="/v1/**", method=[GET, POST])');
    expect(schema).toContain(
      '# @proxy(domain=["api.stripe.com", "files.stripe.com"], rules=[{path="/v1/refunds/**", block=true}, {path="/v1/payouts/**", block=true}])',
    );
    expect(schema).toContain('OPENAI_API_KEY=clavis("OpenAI", credentialId="cred-1")');
    expect(schema).toContain('STRIPE_API_KEY=clavis("Stripe")');
    expect(schema).toContain('OPENAI_STAGING_API_KEY=clavis("OpenAI", credentialId="cred-3")');
    // Never leaks the agent token or plaintext secrets into the schema
    expect(schema).not.toContain('clv_ag_schema_test_tok');

    // Verify --out writes the file cleanly and --no-proxy omits @proxy decorators
    const outFile = join(tempDir, 'nested', '.env.schema');
    const out2: string[] = [];
    const code2 = await runCli(['varlock-schema', '--no-proxy', '--out', outFile], {
      stdout: (s) => out2.push(s),
      stderr: (s) => err.push(s),
      configPath,
      env,
      fetchImpl: fakeFetch,
    });
    expect(code2).toBe(0);
    expect(out2.join('')).toContain(outFile);
    const written = readFileSync(outFile, 'utf8');
    expect(written).toContain('# @plugin(clavis-varlock-plugin)');
    expect(written).not.toContain('@proxy');
    expect(written).toContain('# @sensitive');

    // Verify invalid --ttl (non-integer or out of bounds) fast-fails with exit code 2 without calling MCP
    let mcpCalledOnBadTtl = false;
    for (const badTtl of ['abc', '30', '7200']) {
      const errBad: string[] = [];
      const badCode = await runCli(['varlock-schema', '--ttl', badTtl], {
        stdout: () => {},
        stderr: (s) => errBad.push(s),
        configPath,
        env,
        fetchImpl: async () => {
          mcpCalledOnBadTtl = true;
          throw new Error('should not call MCP');
        },
      });
      expect(badCode).toBe(2);
      expect(errBad.join('')).toMatch(/--ttl/i);
    }
    expect(mcpCalledOnBadTtl).toBe(false);
  });

  it('preserves allowedPaths alongside deniedPaths, emits one @proxy per allowedPath, and refuses to clobber --out on MCP error', async () => {
    const env = {
      CLAVIS_URL: 'https://clavis.example.com',
      CLAVIS_TOKEN: 'clv_ag_schema_path_tok',
    };

    const out: string[] = [];
    const code = await runCli(['varlock-schema', '--proxy'], {
      stdout: (s) => out.push(s),
      stderr: () => {},
      configPath,
      env,
      fetchImpl: async () =>
        Response.json({
          jsonrpc: '2.0',
          id: 1,
          result: {
            content: [
              {
                text: JSON.stringify({
                  services: [
                    {
                      id: 'cred-single',
                      service: 'Stripe',
                      label: 'Stripe Scoped',
                      allowedDomains: ['api.stripe.com'],
                      allowedPaths: ['/v1/charges/**'],
                      deniedPaths: ['/v1/charges/*/refund'],
                    },
                    {
                      id: 'cred-multi',
                      service: 'GitHub',
                      label: 'GitHub Multi-Path',
                      allowedDomains: ['api.github.com'],
                      allowedMethods: ['GET', 'POST'],
                      allowedPaths: ['/repos/org/a/**', '/repos/org/b/**'],
                      deniedPaths: ['/repos/org/a/settings/**'],
                    },
                  ],
                }),
              },
            ],
            isError: false,
          },
        }),
    });
    expect(code).toBe(0);
    const schema = out.join('');
    // Single allowedPath + deniedPaths must keep path= alongside rules=
    expect(schema).toContain(
      '# @proxy(domain="api.stripe.com", path="/v1/charges/**", rules=[{path="/v1/charges/*/refund", block=true}])',
    );
    // Multiple allowedPaths must emit one @proxy per allowed path, with deniedPaths attached once
    expect(schema).toContain(
      '# @proxy(domain="api.github.com", path="/repos/org/a/**", method=[GET, POST], rules=[{path="/repos/org/a/settings/**", block=true}])',
    );
    expect(schema).toContain(
      '# @proxy(domain="api.github.com", path="/repos/org/b/**", method=[GET, POST])',
    );

    // MCP isError=true must fail with exit 1 and NEVER overwrite an existing --out file
    const protectedOut = join(tempDir, 'existing.env.schema');
    writeFileSync(protectedOut, '# sentinel existing schema\n', 'utf8');
    const errOut: string[] = [];
    const errCode = await runCli(['varlock-schema', '--out', protectedOut], {
      stdout: () => {},
      stderr: (s) => errOut.push(s),
      configPath,
      env,
      fetchImpl: async () =>
        Response.json({
          jsonrpc: '2.0',
          id: 1,
          result: {
            content: [{ text: JSON.stringify({ error: 'Agent token suspended' }) }],
            isError: true,
          },
        }),
    });
    expect(errCode).toBe(1);
    expect(errOut.join('')).toContain('Agent token suspended');
    expect(readFileSync(protectedOut, 'utf8')).toBe('# sentinel existing schema\n');
  });

  it('does not falsely expire approval polling when expiresAt is missing or malformed and honors explicit envVarName', async () => {
    const env = {
      CLAVIS_URL: 'https://clavis.example.com',
      CLAVIS_TOKEN: 'clv_ag_nan_expiry_guard_tok',
    };
    let pollCalls = 0;
    const fakeFetch: typeof fetch = async (_input, init) => {
      const payload = JSON.parse(String(init?.body)) as {
        params: { name: string; arguments: Record<string, unknown> };
      };
      if (payload.params.name === 'clavis_http_request' && !payload.params.arguments.approvalId) {
        return Response.json({
          jsonrpc: '2.0',
          id: 1,
          result: {
            content: [
              {
                text: JSON.stringify({
                  outcome: 'pending_approval',
                  auditId: 'aud-nan-1',
                  approval: {
                    id: 'app-nan-1',
                    service: 'Stripe',
                    scopeSummary: 'POST api.stripe.com/v1/charges',
                    status: 'pending',
                    expiresAt: 'not-a-valid-timestamp',
                  },
                }),
              },
            ],
            isError: false,
          },
        });
      }
      if (payload.params.name === 'clavis_check_approval') {
        pollCalls += 1;
        return Response.json({
          jsonrpc: '2.0',
          id: 1,
          result: {
            content: [
              {
                text: JSON.stringify({
                  approval: { id: 'app-nan-1', status: 'approved' },
                }),
              },
            ],
            isError: false,
          },
        });
      }
      if (payload.params.name === 'clavis_http_request' && payload.params.arguments.approvalId === 'app-nan-1') {
        return Response.json({
          jsonrpc: '2.0',
          id: 1,
          result: {
            content: [
              {
                text: JSON.stringify({
                  outcome: 'worked',
                  auditId: 'aud-nan-2',
                  httpStatus: 200,
                }),
              },
            ],
            isError: false,
          },
        });
      }
      if (payload.params.name === 'clavis_list_services') {
        return Response.json({
          jsonrpc: '2.0',
          id: 1,
          result: {
            content: [
              {
                text: JSON.stringify({
                  services: [
                    {
                      id: 'cred-env',
                      service: 'Stripe',
                      label: 'Stripe Billing',
                      authInjection: { envVarName: 'STRIPE_SECRET_KEY' },
                      allowedDomains: ['api.stripe.com'],
                    },
                  ],
                }),
              },
            ],
            isError: false,
          },
        });
      }
      throw new Error(`Unexpected tool: ${payload.params.name}`);
    };

    const out: string[] = [];
    const code = await runCli(
      ['tool', 'http', 'Stripe', 'POST', 'https://api.stripe.com/v1/charges', '--wait'],
      {
        stdout: (s) => out.push(s),
        stderr: () => {},
        configPath,
        env,
        fetchImpl: fakeFetch,
        sleep: async () => {},
      },
    );
    expect(code).toBe(0);
    expect(pollCalls).toBe(1);
    expect(out.join('')).toContain('"outcome": "worked"');

    const schemaOut: string[] = [];
    const schemaCode = await runCli(['varlock-schema'], {
      stdout: (s) => schemaOut.push(s),
      stderr: () => {},
      configPath,
      env,
      fetchImpl: fakeFetch,
    });
    expect(schemaCode).toBe(0);
    expect(schemaOut.join('')).toContain('STRIPE_SECRET_KEY=clavis("Stripe")');
  });
});
