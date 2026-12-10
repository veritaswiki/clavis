import { errorMessage } from '@clavis/shared/format';
import { scrubSecretFromText } from '@clavis/shared/gateway';
import { MAX_JIT_LEASE_TTL_SECONDS, MIN_JIT_LEASE_TTL_SECONDS, type ApprovalRequestDTO } from '@clavis/shared/gateway/types';
import { flagValue, hasFlag } from './args';
import { waitForApproval } from './client';
import type { ClavisCliConfig, CliIO, ParsedFlags } from './types';

export type ParseResult<T> = { ok: true; value: T } | { ok: false; error: string };
export type ApprovalStep =
  | { action: 'retry'; approvalId: string }
  | { action: 'stop'; resolved: ApprovalRequestDTO }
  | { action: 'pending' };

export function fail(io: CliIO, message: string, code = 2): number {
  io.stderr(`Error: ${message}\n`);
  return code;
}

export function parseOptionalNumber(
  parsed: ParsedFlags,
  name: string,
  isValid: (value: number) => boolean,
  error: string,
): ParseResult<number | undefined> {
  const raw = flagValue(parsed, name);
  if (raw === undefined) return hasFlag(parsed, name) ? { ok: false, error } : { ok: true, value: undefined };
  const value = Number(raw);
  return raw.trim() === '' || !isValid(value) ? { ok: false, error } : { ok: true, value };
}

export function parseOptionalTtl(parsed: ParsedFlags): ParseResult<number | undefined> {
  return parseOptionalNumber(
    parsed,
    'ttl',
    (v) => Number.isInteger(v) && v >= MIN_JIT_LEASE_TTL_SECONDS && v <= MAX_JIT_LEASE_TTL_SECONDS,
    `--ttl must be an integer between ${MIN_JIT_LEASE_TTL_SECONDS} and ${MAX_JIT_LEASE_TTL_SECONDS} seconds`,
  );
}

export function dedupeServices(rawServices: string[]): string[] {
  const services: string[] = [];
  const seen = new Set<string>();
  for (const raw of rawServices) {
    const trimmed = raw.trim();
    if (!trimmed) continue;
    const key = trimmed.toLowerCase();
    if (!seen.has(key)) {
      seen.add(key);
      services.push(trimmed);
    }
  }
  return services;
}

export function writeJson(io: CliIO, data: unknown): void {
  io.stdout(`${JSON.stringify(data, null, 2)}\n`);
}

export function emitJsonResult(io: CliIO, data: unknown, isError: boolean): number {
  writeJson(io, data);
  return isError ? 1 : 0;
}

export function scrubText(text: string, token: string): string {
  return scrubSecretFromText(text, token).scrubbed;
}

export function scrubError(error: unknown, fallback: string, token: string): string {
  return scrubText(errorMessage(error, fallback), token);
}

export async function resolveApprovalStep(
  config: ClavisCliConfig,
  approval: ApprovalRequestDTO,
  wait: boolean,
  attempt: number,
  io: CliIO,
  fetchImpl: typeof fetch,
): Promise<ApprovalStep> {
  if (!wait || attempt !== 0) return { action: 'pending' };
  const resolved = await waitForApproval(config, approval, io, fetchImpl);
  return resolved.status === 'approved'
    ? { action: 'retry', approvalId: resolved.id }
    : { action: 'stop', resolved };
}
