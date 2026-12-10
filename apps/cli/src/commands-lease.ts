import { DEFAULT_JIT_LEASE_TTL_SECONDS, type JitLeaseDTO } from '@clavis/shared/gateway/types';
import { flagValue, hasFlag } from './args';
import { requestJitLease } from './client';
import { dedupeServices, fail, parseOptionalTtl, resolveApprovalStep, scrubText, writeJson } from './commands-helpers';
import { defaultSpawnChild } from './runner';
import type { ClavisCliConfig, CliIO, ParsedFlags } from './types';

const ENV_VAR_NAME_RE = /^[A-Za-z_][A-Za-z0-9_]*$/;

const PROTECTED_ENV_VARS = new Set([
  'PATH', 'LD_PRELOAD', 'LD_LIBRARY_PATH', 'DYLD_INSERT_LIBRARIES', 'DYLD_LIBRARY_PATH',
  'NODE_OPTIONS', 'PYTHONPATH', 'RUBYOPT', 'PERL5OPT', 'BASH_ENV', 'ENV', 'IFS',
  'SHELL', 'HOME', 'CLAVIS_TOKEN', 'CLAVIS_URL', '__PROTO__', 'CONSTRUCTOR', 'PROTOTYPE',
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

async function acquireServiceLease(
  service: string,
  ttlSeconds: number,
  initialApprovalId: string | undefined,
  wait: boolean,
  config: ClavisCliConfig,
  io: CliIO,
  fetchImpl: typeof fetch,
): Promise<{ ok: true; lease: JitLeaseDTO } | { ok: false; exitCode: number }> {
  let approvalId = initialApprovalId;
  for (let attempt = 0; attempt < 2; attempt += 1) {
    const { status, ok, body } = await requestJitLease(
      config,
      { service, ttlSeconds, ...(approvalId ? { approvalId } : {}) },
      fetchImpl,
      io.requestTimeoutMs,
    );
    if (status === 202 && body?.approval) {
      const step = await resolveApprovalStep(config, body.approval, wait, attempt, io, fetchImpl);
      if (step.action === 'retry') {
        approvalId = step.approvalId;
        continue;
      }
      if (step.action === 'stop') {
        io.stderr(`JIT lease approval ${step.resolved.status}: ${step.resolved.id}\n`);
        return { ok: false, exitCode: 1 };
      }
      writeJson(io, {
        outcome: 'pending_approval',
        approval: body.approval,
        hint: `Approve in Clavis Console, then retry with --approval-id ${body.approval.id}`,
      });
      return { ok: false, exitCode: 3 };
    }
    if (!ok || !body?.lease) {
      const rawDetail = body?.error?.message ?? body?.outcome ?? 'unknown error';
      io.stderr(`JIT lease refused (${status}): ${scrubText(rawDetail, config.token)}\n`);
      return { ok: false, exitCode: status === 202 ? 3 : 1 };
    }
    const leaseCheck = validateLeaseForChildEnv(body.lease);
    if (!leaseCheck.ok) {
      io.stderr(`JIT lease rejected: ${leaseCheck.reason}\n`);
      return { ok: false, exitCode: 1 };
    }
    return { ok: true, lease: body.lease };
  }
  return { ok: false, exitCode: 1 };
}

export async function runLeaseCommand(
  parsed: ParsedFlags,
  config: ClavisCliConfig,
  io: CliIO,
  fetchImpl: typeof fetch,
): Promise<number> {
  const services = dedupeServices(parsed.flags.service ?? []);
  const childCmd = parsed.afterDash;
  if (services.length === 0 || childCmd.length === 0) {
    return fail(io, 'clavis run --service <service> [--service <service>...] [--ttl <sec>] -- <command> [args...]');
  }
  const ttlResult = parseOptionalTtl(parsed);
  if (!ttlResult.ok) return fail(io, ttlResult.error);
  const ttlSeconds = ttlResult.value ?? DEFAULT_JIT_LEASE_TTL_SECONDS;
  const approvalId = flagValue(parsed, 'approval-id');
  const wait = hasFlag(parsed, 'wait');

  const leases: JitLeaseDTO[] = [];
  const seenEnvVars = new Map<string, string>();
  for (let i = 0; i < services.length; i += 1) {
    const acquired = await acquireServiceLease(
      services[i]!, ttlSeconds, i === 0 ? approvalId : undefined, wait, config, io, fetchImpl,
    );
    if (!acquired.ok) return acquired.exitCode;
    const envKey = acquired.lease.envVarName.toUpperCase();
    const prevService = seenEnvVars.get(envKey);
    if (prevService !== undefined) {
      io.stderr(
        `JIT lease rejected: duplicate environment variable "${acquired.lease.envVarName}" across services "${prevService}" and "${acquired.lease.service}"\n`,
      );
      return 1;
    }
    seenEnvVars.set(envKey, acquired.lease.service);
    leases.push(acquired.lease);
  }

  const childEnv: NodeJS.ProcessEnv = { ...(io.env ?? process.env) };
  for (const key of Object.keys(childEnv)) {
    if (key.toUpperCase() === 'CLAVIS_TOKEN') delete childEnv[key];
  }
  let deadlineMs = Number.POSITIVE_INFINITY;
  for (const lease of leases) {
    childEnv[lease.envVarName] = lease.secretValue;
    const parsedExpiry = Date.parse(lease.expiresAt);
    const leaseDeadline = Number.isFinite(parsedExpiry) ? parsedExpiry : Date.now() + ttlSeconds * 1000;
    if (leaseDeadline < deadlineMs) deadlineMs = leaseDeadline;
  }

  const runner = io.spawnChild ?? defaultSpawnChild;
  return await runner(childCmd[0]!, childCmd.slice(1), childEnv, { deadlineMs, stderr: io.stderr });
}
