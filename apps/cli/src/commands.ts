import { errorMessage } from '@clavis/shared/format';
import { scrubSecretFromText } from '@clavis/shared/gateway';
import {
  DEFAULT_JIT_LEASE_TTL_SECONDS,
  MAX_JIT_LEASE_TTL_SECONDS,
  MCP_TOOLS,
  MIN_JIT_LEASE_TTL_SECONDS,
  type GatewayInvokeResultDTO,
  type GatewayProbeResultDTO,
  type JitLeaseDTO,
  type ServiceCredentialDTO,
} from '@clavis/shared/gateway/types';
import { API_PATHS, CLAVIS_VERSION } from '@clavis/shared/types';
import { flagValue, hasFlag, parseArgs } from './args';
import { callMcpTool, requestJitLease, waitForApproval } from './client';
import { loadCliConfig, saveCliConfig } from './config';
import { defaultSpawnChild } from './runner';
import type { ClavisCliConfig, CliIO, ParsedFlags } from './types';
import {
  renderVarlockSchema,
  writeVarlockSchemaFile,
  type VarlockSchemaServiceInput,
} from './varlock-schema';

const ENV_VAR_NAME_RE = /^[A-Za-z_][A-Za-z0-9_]*$/;

const PROTECTED_ENV_VARS = new Set([
  'PATH',
  'LD_PRELOAD',
  'LD_LIBRARY_PATH',
  'DYLD_INSERT_LIBRARIES',
  'DYLD_LIBRARY_PATH',
  'NODE_OPTIONS',
  'PYTHONPATH',
  'RUBYOPT',
  'PERL5OPT',
  'BASH_ENV',
  'ENV',
  'IFS',
  'SHELL',
  'HOME',
  'CLAVIS_TOKEN',
  'CLAVIS_URL',
  '__PROTO__',
  'CONSTRUCTOR',
  'PROTOTYPE',
]);

export function validateLeaseForChildEnv(
  lease: JitLeaseDTO,
  nowMs: number = Date.now(),
): { ok: true } | { ok: false; reason: string } {
  if (typeof lease.envVarName !== 'string' || !ENV_VAR_NAME_RE.test(lease.envVarName)) {
    return { ok: false, reason: 'Invalid environment variable name in JIT lease' };
  }
  if (PROTECTED_ENV_VARS.has(lease.envVarName.toUpperCase())) {
    return {
      ok: false,
      reason: `Refusing to inject JIT lease into protected environment variable "${lease.envVarName}"`,
    };
  }
  if (typeof lease.secretValue !== 'string' || lease.secretValue.length === 0) {
    return { ok: false, reason: 'JIT lease secret value is empty' };
  }
  if (lease.secretValue.includes('\0')) {
    return { ok: false, reason: 'JIT lease secret value contains NUL byte' };
  }
  const parsedExpiry = Date.parse(lease.expiresAt);
  if (Number.isFinite(parsedExpiry) && parsedExpiry <= nowMs) {
    return { ok: false, reason: 'JIT lease is already expired' };
  }
  return { ok: true };
}

async function defaultReadStdin(): Promise<string> {
  const chunks: Buffer[] = [];
  for await (const chunk of process.stdin) {
    chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(String(chunk)));
  }
  return Buffer.concat(chunks).toString('utf8');
}

const DEFAULT_IO: CliIO = {
  stdout: (text) => process.stdout.write(text),
  stderr: (text) => process.stderr.write(text),
  readStdin: defaultReadStdin,
};

export function printHelp(io: CliIO): void {
  io.stdout(
    `Clavis CLI v${CLAVIS_VERSION} — No Keys in the AI custody gateway\n\n` +
      `Usage:\n` +
      `  clavis login --url <https://clavis.yourdomain.com> [--token-stdin | --token <token>]\n` +
      `  clavis status\n` +
      `  clavis mcp-config\n` +
      `  clavis tool list\n` +
      `  clavis tool http <service> <method> <url> [--body <str>] [--header K:V] [--wait]\n` +
      `  clavis tool probe <service> [--url <url>]\n` +
      `  clavis tool mail-read [--identity <id>] [--limit <n>]\n` +
      `  clavis tool mail-draft --identity <id> --to <email> --subject <subj> [--body <str>]\n` +
      `  clavis run --service <service> [--ttl <seconds>] [--wait] -- <command> [args...]\n` +
      `  clavis varlock-schema [--out <path>] [--proxy] [--no-proxy] [--plugin <spec>] [--ttl <seconds>] [--wait] [--cache-ttl <dur>]\n`,
  );
}

async function runToolCommand(
  sub: string | undefined,
  rest: string[],
  parsed: ParsedFlags,
  config: ClavisCliConfig,
  io: CliIO,
  fetchImpl: typeof fetch,
): Promise<number> {
  if (sub === 'list') {
    const { data } = await callMcpTool<{ services: ServiceCredentialDTO[] }>(
      config,
      MCP_TOOLS.listServices,
      {},
      fetchImpl,
    );
    io.stdout(`${JSON.stringify(data, null, 2)}\n`);
    return 0;
  }

  if (sub === 'probe') {
    const service = rest[0] ?? flagValue(parsed, 'service');
    const url = flagValue(parsed, 'url');
    if (!service) {
      io.stderr('Error: clavis tool probe <service> [--url <https://...>]\n');
      return 2;
    }
    const { isError, data } = await callMcpTool<{
      ok: boolean;
      probe?: GatewayProbeResultDTO;
      error?: string;
    }>(config, MCP_TOOLS.probeService, { service, ...(url ? { url } : {}) }, fetchImpl);
    io.stdout(`${JSON.stringify(data, null, 2)}\n`);
    return isError ? 1 : 0;
  }

  if (sub === 'http') {
    const service = rest[0] ?? flagValue(parsed, 'service');
    const method = (rest[1] ?? flagValue(parsed, 'method') ?? 'GET').toUpperCase();
    const url = rest[2] ?? flagValue(parsed, 'url');
    if (!service || !url) {
      io.stderr('Error: clavis tool http <service> <method> <url> [--body ...] [--header K:V]\n');
      return 2;
    }
    const headers: Record<string, string> = {};
    for (const h of parsed.flags.header ?? []) {
      const idx = h.indexOf(':');
      if (idx > 0) headers[h.slice(0, idx).trim()] = h.slice(idx + 1).trim();
    }
    const body = flagValue(parsed, 'body');
    const costRaw = flagValue(parsed, 'cost');
    const costEstimateUsd = costRaw !== undefined ? Number(costRaw) : undefined;
    let approvalId = flagValue(parsed, 'approval-id');
    const wait = hasFlag(parsed, 'wait');

    for (let attempt = 0; attempt < 2; attempt += 1) {
      const { data } = await callMcpTool<GatewayInvokeResultDTO>(
        config,
        MCP_TOOLS.httpRequest,
        {
          service,
          method,
          url,
          ...(Object.keys(headers).length ? { headers } : {}),
          ...(body !== undefined ? { body } : {}),
          ...(costEstimateUsd !== undefined && Number.isFinite(costEstimateUsd)
            ? { costEstimateUsd }
            : {}),
          ...(approvalId ? { approvalId } : {}),
        },
        fetchImpl,
      );
      if (data.outcome === 'pending_approval' && data.approval && wait && attempt === 0) {
        const resolved = await waitForApproval(config, data.approval, io, fetchImpl);
        if (resolved.status === 'approved') {
          approvalId = resolved.id;
          continue;
        }
        io.stderr(`Approval ${resolved.status}: ${resolved.id}\n`);
        io.stdout(`${JSON.stringify({ ...data, approval: resolved }, null, 2)}\n`);
        return 1;
      }
      io.stdout(`${JSON.stringify(data, null, 2)}\n`);
      return data.outcome === 'worked' ? 0 : data.outcome === 'pending_approval' ? 3 : 1;
    }
    return 1;
  }

  if (sub === 'mail-read') {
    const identityId = flagValue(parsed, 'identity');
    const limitRaw = flagValue(parsed, 'limit');
    const limit = limitRaw ? Number(limitRaw) : undefined;
    const { isError, data } = await callMcpTool<Record<string, unknown>>(
      config,
      MCP_TOOLS.mailRead,
      {
        ...(identityId ? { identityId } : {}),
        ...(limit && Number.isFinite(limit) ? { limit } : {}),
      },
      fetchImpl,
    );
    io.stdout(`${JSON.stringify(data, null, 2)}\n`);
    return isError ? 1 : 0;
  }

  if (sub === 'mail-draft') {
    const identityId = flagValue(parsed, 'identity');
    const toAddress = flagValue(parsed, 'to');
    const subject = flagValue(parsed, 'subject');
    const body = flagValue(parsed, 'body') ?? '';
    if (!identityId || !toAddress || !subject) {
      io.stderr(
        'Error: clavis tool mail-draft requires --identity <id> --to <email> --subject <subject>\n',
      );
      return 2;
    }
    const { isError, data } = await callMcpTool<Record<string, unknown>>(
      config,
      MCP_TOOLS.mailDraft,
      { identityId, toAddress, subject, body },
      fetchImpl,
    );
    io.stdout(`${JSON.stringify(data, null, 2)}\n`);
    return isError ? 1 : 0;
  }

  io.stderr(`Unknown tool subcommand: ${sub ?? '(none)'}\n`);
  return 2;
}

async function runLeaseCommand(
  parsed: ParsedFlags,
  config: ClavisCliConfig,
  io: CliIO,
  fetchImpl: typeof fetch,
): Promise<number> {
  const service = flagValue(parsed, 'service');
  const ttlRaw = flagValue(parsed, 'ttl');
  const ttlParsed = ttlRaw ? Number(ttlRaw) : DEFAULT_JIT_LEASE_TTL_SECONDS;
  const ttlSeconds = Number.isFinite(ttlParsed) ? ttlParsed : DEFAULT_JIT_LEASE_TTL_SECONDS;
  let approvalId = flagValue(parsed, 'approval-id');
  const wait = hasFlag(parsed, 'wait');
  const childCmd = parsed.afterDash;
  if (!service || childCmd.length === 0) {
    io.stderr('Error: clavis run --service <service> [--ttl <sec>] -- <command> [args...]\n');
    return 2;
  }

  for (let attempt = 0; attempt < 2; attempt += 1) {
    const { status, ok, body } = await requestJitLease(
      config,
      { service, ttlSeconds, ...(approvalId ? { approvalId } : {}) },
      fetchImpl,
    );

    if (status === 202 && body?.approval) {
      if (wait && attempt === 0) {
        const resolved = await waitForApproval(config, body.approval, io, fetchImpl);
        if (resolved.status === 'approved') {
          approvalId = resolved.id;
          continue;
        }
        io.stderr(`JIT lease approval ${resolved.status}: ${resolved.id}\n`);
        return 1;
      }
      // M4: Emit structured JSON including approval.id so callers can retry with --approval-id
      io.stdout(
        `${JSON.stringify(
          {
            outcome: 'pending_approval',
            approval: body.approval,
            hint: `Approve in Clavis Console, then retry with --approval-id ${body.approval.id}`,
          },
          null,
          2,
        )}\n`,
      );
      return 3;
    }

    if (!ok || !body?.lease) {
      const rawDetail = body?.error?.message ?? body?.outcome ?? 'unknown error';
      const safeDetail = scrubSecretFromText(rawDetail, config.token).scrubbed;
      io.stderr(`JIT lease refused (${status}): ${safeDetail}\n`);
      return status === 202 ? 3 : 1;
    }

    const leaseCheck = validateLeaseForChildEnv(body.lease);
    if (!leaseCheck.ok) {
      io.stderr(`JIT lease rejected: ${leaseCheck.reason}\n`);
      return 1;
    }

    // Inject leased secret ONLY into the child process's memory environment.
    // Never print it to stdout/stderr or write it to disk, and strip CLAVIS_TOKEN from child.
    const childEnv: NodeJS.ProcessEnv = { ...(io.env ?? process.env) };
    delete childEnv.CLAVIS_TOKEN;
    childEnv[body.lease.envVarName] = body.lease.secretValue;
    const parsedExpiry = Date.parse(body.lease.expiresAt);
    const deadlineMs = Number.isFinite(parsedExpiry)
      ? parsedExpiry
      : Date.now() + ttlSeconds * 1000;
    const runner = io.spawnChild ?? defaultSpawnChild;
    return await runner(childCmd[0]!, childCmd.slice(1), childEnv, {
      deadlineMs,
      stderr: io.stderr,
    });
  }
  return 1;
}

export async function runCli(argv: string[], ioInput: Partial<CliIO> = {}): Promise<number> {
  const io: CliIO = { ...DEFAULT_IO, ...ioInput };
  const fetchImpl = io.fetchImpl ?? globalThis.fetch;
  const parsed = parseArgs(argv);
  const [cmd, sub, ...rest] = parsed.positional;

  // Check --version / version before empty-cmd fallback so `clavis --version` prints the version
  if (cmd === 'version' || hasFlag(parsed, 'version')) {
    io.stdout(`${CLAVIS_VERSION}\n`);
    return 0;
  }
  if (!cmd || cmd === 'help' || hasFlag(parsed, 'help')) {
    printHelp(io);
    return 0;
  }

  if (cmd === 'login') {
    const url = flagValue(parsed, 'url');
    const env = io.env ?? process.env;
    let token = flagValue(parsed, 'token');
    if (!token && hasFlag(parsed, 'token-stdin')) {
      token = (await (io.readStdin ?? defaultReadStdin)()).trim();
    }
    if (!token && env.CLAVIS_TOKEN) {
      token = env.CLAVIS_TOKEN.trim();
    }
    if (!url || !token) {
      io.stderr(
        'Error: clavis login requires --url <origin> and a token via --token-stdin, CLAVIS_TOKEN, or --token\n',
      );
      return 2;
    }
    try {
      const savedPath = saveCliConfig({ baseUrl: url, token }, io);
      io.stdout(`Saved Clavis gateway credentials to ${savedPath}\n`);
      return 0;
    } catch (error) {
      io.stderr(`Error: ${errorMessage(error, 'Invalid gateway URL')}\n`);
      return 2;
    }
  }

  let config: ClavisCliConfig | null = null;
  try {
    config = loadCliConfig(io);
  } catch (error) {
    io.stderr(`Error: ${errorMessage(error, 'Invalid Clavis configuration')}\n`);
    return 2;
  }
  if (!config) {
    io.stderr(
      'Error: Not logged in. Run `clavis login --url https://your-clavis.domain --token-stdin` or set CLAVIS_URL and CLAVIS_TOKEN.\n',
    );
    return 2;
  }

  if (cmd === 'mcp-config') {
    const snippet = {
      mcpServers: {
        clavis: {
          url: `${config.baseUrl}${API_PATHS.mcp}`,
          headers: {
            Authorization: `Bearer ${config.token.slice(0, 12)}...`,
          },
        },
      },
    };
    io.stdout(`${JSON.stringify(snippet, null, 2)}\n`);
    return 0;
  }

  if (cmd === 'status') {
    try {
      const { data } = await callMcpTool<{
        services: Array<{
          id: string;
          service: string;
          label: string;
          fingerprint?: string;
          secretFingerprint?: string;
        }>;
      }>(config, MCP_TOOLS.listServices, {}, fetchImpl);
      io.stdout(
        JSON.stringify(
          {
            ok: true,
            gateway: `${config.baseUrl}${API_PATHS.mcp}`,
            accessibleServices: data.services.length,
            services: data.services.map((s) => ({
              service: s.service,
              label: s.label,
              fingerprint: s.fingerprint ?? s.secretFingerprint ?? null,
            })),
          },
          null,
          2,
        ) + '\n',
      );
      return 0;
    } catch (error) {
      io.stderr(`Error: ${errorMessage(error, 'Status check failed')}\n`);
      return 1;
    }
  }

  if (cmd === 'tool') {
    try {
      return await runToolCommand(sub, rest, parsed, config, io, fetchImpl);
    } catch (error) {
      io.stderr(`Error: ${errorMessage(error, 'Tool request failed')}\n`);
      return 1;
    }
  }

  if (cmd === 'run') {
    try {
      return await runLeaseCommand(parsed, config, io, fetchImpl);
    } catch (error) {
      io.stderr(`Error: ${errorMessage(error, 'JIT lease command failed')}\n`);
      return 1;
    }
  }

  if (cmd === 'varlock-schema') {
    try {
      const outPath = flagValue(parsed, 'out');
      const pluginSpec = flagValue(parsed, 'plugin');
      const cacheTtl = flagValue(parsed, 'cache-ttl');
      const ttlRaw = flagValue(parsed, 'ttl');
      const ttlSeconds = ttlRaw !== undefined ? Number(ttlRaw) : undefined;
      if (
        ttlRaw !== undefined &&
        (!Number.isInteger(ttlSeconds) ||
          ttlSeconds! < MIN_JIT_LEASE_TTL_SECONDS ||
          ttlSeconds! > MAX_JIT_LEASE_TTL_SECONDS)
      ) {
        io.stderr(
          `Error: --ttl must be an integer between ${MIN_JIT_LEASE_TTL_SECONDS} and ${MAX_JIT_LEASE_TTL_SECONDS} seconds\n`,
        );
        return 2;
      }
      const strictProxy = hasFlag(parsed, 'proxy');
      const includeProxy = !hasFlag(parsed, 'no-proxy');
      const waitForApproval = hasFlag(parsed, 'wait');

      const { isError, data } = await callMcpTool<{
        services?: VarlockSchemaServiceInput[];
        error?: string;
      }>(config, MCP_TOOLS.listServices, {}, fetchImpl);
      if (isError || !Array.isArray(data?.services)) {
        const detail =
          typeof data?.error === 'string' && data.error.trim()
            ? data.error.trim()
            : 'Failed to list Clavis Gateway services';
        io.stderr(`Error: ${detail}\n`);
        return 1;
      }
      const schema = renderVarlockSchema(data.services, {
        pluginSpec,
        strictProxy,
        includeProxy,
        ttlSeconds,
        waitForApproval,
        cacheTtl,
      });
      if (outPath) {
        writeVarlockSchemaFile(outPath, schema);
        io.stdout(`Wrote Varlock schema (${data.services.length} service(s)) to ${outPath}\n`);
      } else {
        io.stdout(schema);
      }
      return 0;
    } catch (error) {
      io.stderr(`Error: ${errorMessage(error, 'Failed to generate Varlock schema')}\n`);
      return 1;
    }
  }

  io.stderr(`Unknown command: ${cmd}\n`);
  printHelp(io);
  return 2;
}
