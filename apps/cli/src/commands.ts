import { errorMessage } from '@clavis/shared/format';
import { MCP_TOOLS } from '@clavis/shared/gateway/types';
import { API_PATHS, CLAVIS_VERSION } from '@clavis/shared/types';
import { flagValue, hasFlag, parseArgs } from './args';
import { callMcpTool } from './client';
import { fail, parseOptionalTtl, scrubError, scrubText, writeJson } from './commands-helpers';
import { runLeaseCommand, validateLeaseForChildEnv } from './commands-lease';
import { runToolCommand } from './commands-tool';
import { loadCliConfig, removeCliConfig, saveCliConfig } from './config';
import type { ClavisCliConfig, CliIO, ParsedFlags } from './types';
import { renderVarlockSchema, writeVarlockSchemaFile, type VarlockSchemaServiceInput } from './varlock-schema';

export { validateLeaseForChildEnv };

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
      `  clavis logout\n` +
      `  clavis status\n` +
      `  clavis mcp-config\n` +
      `  clavis tool list\n` +
      `  clavis tool http <service> <method> <url> [--body <str>] [--header K:V] [--cost <usd>] [--wait]\n` +
      `  clavis tool probe <service> [--url <url>]\n` +
      `  clavis tool mail-read [--identity <id>] [--limit <1..20>]\n` +
      `  clavis tool mail-draft --identity <id> --to <email> --subject <subj> [--body <str>]\n` +
      `  clavis tool mail-manage <action> --identity <id> [--message <id>]\n` +
      `  clavis run --service <service> [--service <service>...] [--ttl <seconds>] [--wait] -- <command> [args...]\n` +
      `  clavis varlock-schema [--out <path>] [--proxy] [--no-proxy] [--plugin <spec>] [--ttl <seconds>] [--wait] [--cache-ttl <dur>]\n`,
  );
}

async function runLogin(parsed: ParsedFlags, io: CliIO): Promise<number> {
  const url = flagValue(parsed, 'url');
  const env = io.env ?? process.env;
  let token = flagValue(parsed, 'token');
  if (!token && hasFlag(parsed, 'token-stdin')) {
    token = (await (io.readStdin ?? defaultReadStdin)()).trim();
  }
  if (!token && env.CLAVIS_TOKEN) token = env.CLAVIS_TOKEN.trim();
  if (!url || !token) {
    return fail(io, 'clavis login requires --url <origin> and a token via --token-stdin, CLAVIS_TOKEN, or --token');
  }
  try {
    const savedPath = saveCliConfig({ baseUrl: url, token }, io);
    io.stdout(`Saved Clavis gateway credentials to ${savedPath}\n`);
    return 0;
  } catch (error) {
    return fail(io, errorMessage(error, 'Invalid gateway URL'));
  }
}

async function fetchListedServices<T>(
  config: ClavisCliConfig,
  io: CliIO,
  fetchImpl: typeof fetch,
  fallbackError: string,
): Promise<T[] | null> {
  const { isError, data } = await callMcpTool<{ services?: T[]; error?: string }>(
    config, MCP_TOOLS.listServices, {}, fetchImpl, io.requestTimeoutMs,
  );
  if (isError || !Array.isArray(data?.services)) {
    const detail = typeof data?.error === 'string' && data.error.trim() ? data.error.trim() : fallbackError;
    fail(io, scrubText(detail, config.token), 1);
    return null;
  }
  return data.services;
}

async function runGuarded(
  io: CliIO,
  token: string,
  fallback: string,
  fn: () => Promise<number>,
): Promise<number> {
  try {
    return await fn();
  } catch (error) {
    return fail(io, scrubError(error, fallback, token), 1);
  }
}

export async function runCli(argv: string[], ioInput: Partial<CliIO> = {}): Promise<number> {
  const io: CliIO = { ...DEFAULT_IO, ...ioInput };
  const fetchImpl = io.fetchImpl ?? globalThis.fetch;
  const parsed = parseArgs(argv);
  const [cmd, sub, ...rest] = parsed.positional;

  if (cmd === 'version' || hasFlag(parsed, 'version')) {
    io.stdout(`${CLAVIS_VERSION}\n`);
    return 0;
  }
  if (!cmd || cmd === 'help' || hasFlag(parsed, 'help')) {
    printHelp(io);
    return 0;
  }
  if (cmd === 'login') return runLogin(parsed, io);
  if (cmd === 'logout') {
    const { removed, path } = removeCliConfig(io);
    io.stdout(
      removed
        ? `Removed Clavis gateway credentials from ${path}\n`
        : `No saved Clavis gateway credentials found at ${path}\n`,
    );
    if ((io.env ?? process.env).CLAVIS_TOKEN) {
      io.stderr('Warning: CLAVIS_TOKEN is still set in your environment.\n');
    }
    return 0;
  }

  let config: ClavisCliConfig | null = null;
  try {
    config = loadCliConfig(io);
  } catch (error) {
    return fail(io, errorMessage(error, 'Invalid Clavis configuration'));
  }
  if (!config) {
    return fail(
      io,
      'Not logged in. Run `clavis login --url https://your-clavis.domain --token-stdin` or set CLAVIS_URL and CLAVIS_TOKEN.',
    );
  }

  if (cmd === 'mcp-config') {
    writeJson(io, {
      mcpServers: {
        clavis: {
          url: `${config.baseUrl}${API_PATHS.mcp}`,
          headers: { Authorization: `Bearer ${config.token.slice(0, 12)}...` },
        },
      },
    });
    return 0;
  }

  if (cmd === 'status') {
    return runGuarded(io, config.token, 'Status check failed', async () => {
      const services = await fetchListedServices<{
        id: string;
        service: string;
        label: string;
        fingerprint?: string;
        secretFingerprint?: string;
      }>(config, io, fetchImpl, 'Failed to retrieve Clavis Gateway status');
      if (!services) return 1;
      writeJson(io, {
        ok: true,
        gateway: `${config.baseUrl}${API_PATHS.mcp}`,
        accessibleServices: services.length,
        services: services.map((s) => ({
          service: s.service,
          label: s.label,
          fingerprint: s.fingerprint ?? s.secretFingerprint ?? null,
        })),
      });
      return 0;
    });
  }

  if (cmd === 'tool') {
    return runGuarded(io, config.token, 'Tool request failed', () =>
      runToolCommand(sub, rest, parsed, config, io, fetchImpl),
    );
  }

  if (cmd === 'run') {
    return runGuarded(io, config.token, 'JIT lease command failed', () =>
      runLeaseCommand(parsed, config, io, fetchImpl),
    );
  }

  if (cmd === 'varlock-schema') {
    return runGuarded(io, config.token, 'Failed to generate Varlock schema', async () => {
      const ttlResult = parseOptionalTtl(parsed);
      if (!ttlResult.ok) return fail(io, ttlResult.error);
      const services = await fetchListedServices<VarlockSchemaServiceInput>(
        config, io, fetchImpl, 'Failed to list Clavis Gateway services',
      );
      if (!services) return 1;
      const schema = renderVarlockSchema(services, {
        pluginSpec: flagValue(parsed, 'plugin'),
        strictProxy: hasFlag(parsed, 'proxy'),
        includeProxy: !hasFlag(parsed, 'no-proxy'),
        ttlSeconds: ttlResult.value,
        waitForApproval: hasFlag(parsed, 'wait'),
        cacheTtl: flagValue(parsed, 'cache-ttl'),
      });
      const outPath = flagValue(parsed, 'out');
      if (outPath) {
        writeVarlockSchemaFile(outPath, schema);
        io.stdout(`Wrote Varlock schema (${services.length} service(s)) to ${outPath}\n`);
      } else {
        io.stdout(schema);
      }
      return 0;
    });
  }

  io.stderr(`Unknown command: ${cmd}\n`);
  printHelp(io);
  return 2;
}
