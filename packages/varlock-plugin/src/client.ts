import { errorMessage } from '@clavis/shared/format';
import { scrubSecretFromText } from '@clavis/shared/gateway';
import type { ApprovalRequestDTO, JitLeaseDTO } from '@clavis/shared/gateway/types';
import { API_PATHS } from '@clavis/shared/types';
import {
  DEFAULT_APPROVAL_TIMEOUT_MS,
  DEFAULT_LEASE_TTL_SECONDS,
  DEFAULT_POLL_INTERVAL_MS,
  normalizeClavisUrl,
  validateClavisToken,
} from './config';

export const GATEWAY_LEASE_PATH: string = API_PATHS.gatewayLease;

export function gatewayApprovalStatusPath(approvalId: string): string {
  return API_PATHS.gatewayApprovalStatus(approvalId);
}

// Self-contained published DTO interfaces (zero private workspace imports in `dist/*.d.ts`),
// compile-time asserted against canonical shared `ApprovalRequestDTO` and `JitLeaseDTO` below.
export interface ClavisApprovalDTO {
  id: string;
  service: string;
  scopeSummary?: string;
  status: 'pending' | 'approved' | 'refused' | 'expired';
  expiresAt: string;
}

export interface ClavisLeaseDTO {
  leaseId: string;
  credentialId: string;
  service: string;
  envVarName: string;
  secretValue: string;
  expiresAt: string;
}

type AssertExactLease = ClavisLeaseDTO extends JitLeaseDTO
  ? JitLeaseDTO extends ClavisLeaseDTO
    ? true
    : never
  : never;
type AssertApprovalSubset = ApprovalRequestDTO extends ClavisApprovalDTO ? true : never;
const _dtoParity: [AssertExactLease, AssertApprovalSubset] = [true, true];
void _dtoParity;

const VALID_APPROVAL_STATUSES = new Set<ClavisApprovalDTO['status']>([
  'pending',
  'approved',
  'refused',
  'expired',
]);

export interface ClavisGatewayClientOptions {
  baseUrl: string;
  token: string;
  fetchImpl?: typeof fetch;
  sleep?: (ms: number) => Promise<void>;
  stderr?: (text: string) => void;
  now?: () => number;
  pollIntervalMs?: number;
  approvalTimeoutMs?: number;
}

export interface LeaseRequestParams {
  service: string;
  credentialId?: string;
  ttlSeconds?: number;
  waitForApproval?: boolean;
  approvalTimeoutMs?: number;
}

export class ClavisGatewayError extends Error {
  readonly status?: number;
  readonly code: string;
  readonly approvalId?: string;
  readonly tip?: string;

  constructor(
    message: string,
    opts: { status?: number; code: string; approvalId?: string; tip?: string },
  ) {
    super(message);
    this.name = 'ClavisGatewayError';
    this.status = opts.status;
    this.code = opts.code;
    this.approvalId = opts.approvalId;
    this.tip = opts.tip;
  }
}

interface RawLeaseResponse {
  outcome?: string;
  lease?: ClavisLeaseDTO;
  approval?: ClavisApprovalDTO;
  error?: { code?: string; message?: string };
}

interface RawApprovalStatusResponse {
  approval?: ClavisApprovalDTO;
  error?: { code?: string; message?: string };
}

function defaultSleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function defaultStderr(text: string): void {
  process.stderr.write(text);
}

/**
 * Self-contained HTTPS client for Clavis AI Key-Custody Gateway JIT leases
 * and async Touch ID / Face ID approval polling.
 *
 * Security invariant: never writes or interpolates agent tokens or leased
 * secret values into stderr output or thrown errors.
 */
export class ClavisGatewayClient {
  readonly baseUrl: string;
  private readonly token: string;
  private readonly fetchImpl: typeof fetch;
  private readonly sleep: (ms: number) => Promise<void>;
  private readonly stderr: (text: string) => void;
  private readonly now: () => number;
  private readonly pollIntervalMs: number;
  private readonly approvalTimeoutMs: number;

  constructor(options: ClavisGatewayClientOptions) {
    this.baseUrl = normalizeClavisUrl(options.baseUrl);
    this.token = validateClavisToken(options.token);
    this.fetchImpl = options.fetchImpl ?? globalThis.fetch;
    this.sleep = options.sleep ?? defaultSleep;
    this.stderr = options.stderr ?? defaultStderr;
    this.now = options.now ?? (() => Date.now());
    this.pollIntervalMs = options.pollIntervalMs ?? DEFAULT_POLL_INTERVAL_MS;
    this.approvalTimeoutMs = options.approvalTimeoutMs ?? DEFAULT_APPROVAL_TIMEOUT_MS;
    if (!Number.isFinite(this.pollIntervalMs) || this.pollIntervalMs <= 0) {
      throw new ClavisGatewayError('pollIntervalMs must be a finite positive number', {
        code: 'invalid_options',
      });
    }
    if (!Number.isFinite(this.approvalTimeoutMs) || this.approvalTimeoutMs <= 0) {
      throw new ClavisGatewayError('approvalTimeoutMs must be a finite positive number', {
        code: 'invalid_options',
      });
    }
  }

  async leaseSecret(params: LeaseRequestParams): Promise<ClavisLeaseDTO> {
    const service = params.service.trim();
    if (!service) {
      throw new ClavisGatewayError('Clavis service name must be a non-empty string', {
        code: 'invalid_service',
      });
    }
    const ttlSeconds = params.ttlSeconds ?? DEFAULT_LEASE_TTL_SECONDS;
    const waitForApproval = Boolean(params.waitForApproval);
    const timeoutMs = params.approvalTimeoutMs ?? this.approvalTimeoutMs;
    let approvalId: string | undefined;

    for (let attempt = 0; attempt < 2; attempt += 1) {
      const response = await this.postLease({
        service,
        credentialId: params.credentialId,
        ttlSeconds,
        approvalId,
      });

      if (response.status === 202 && response.body?.approval) {
        const approval = response.body.approval;
        if (!waitForApproval || attempt > 0) {
          throw new ClavisGatewayError(
            `Clavis JIT lease for "${service}" requires Touch ID / Face ID approval (approvalId: ${approval.id})`,
            {
              status: 202,
              code: 'pending_approval',
              approvalId: approval.id,
              tip: [
                `Approve request ${approval.id} in your Clavis Console (${this.baseUrl})`,
                'Or set waitForApproval=true on @initClavis(...) / clavis(...) to pause until approved.',
              ].join('\n'),
            },
          );
        }

        const resolved = await this.waitForApproval(approval, timeoutMs);
        if (resolved.status === 'approved') {
          approvalId = resolved.id;
          continue;
        }
        if (resolved.status === 'refused') {
          throw new ClavisGatewayError(
            `Clavis JIT lease approval "${resolved.id}" for "${service}" was refused`,
            {
              status: 403,
              code: 'approval_refused',
              approvalId: resolved.id,
              tip: `Check approval history and agent permissions in Clavis Console (${this.baseUrl})`,
            },
          );
        }
        throw new ClavisGatewayError(
          `Clavis JIT lease approval "${resolved.id}" for "${service}" expired before approval`,
          {
            status: 408,
            code: 'approval_expired',
            approvalId: resolved.id,
            tip: 'Re-run Varlock and approve the Touch ID / Face ID prompt before the timeout expires.',
          },
        );
      }

      if (!response.ok) {
        this.throwHttpError(response.status, service, response.body?.error);
      }

      const lease = response.body?.lease;
      if (
        !lease ||
        typeof lease.leaseId !== 'string' ||
        !lease.leaseId.trim() ||
        typeof lease.service !== 'string' ||
        !lease.service.trim() ||
        typeof lease.secretValue !== 'string' ||
        !lease.secretValue ||
        lease.secretValue.includes('\0')
      ) {
        throw new ClavisGatewayError(
          `Clavis gateway returned an invalid lease payload for "${service}"`,
          { status: response.status, code: 'invalid_lease_response' },
        );
      }
      const parsedExpiry = Date.parse(lease.expiresAt);
      if (Number.isFinite(parsedExpiry) && parsedExpiry <= this.now()) {
        throw new ClavisGatewayError(
          `Clavis gateway returned an already-expired JIT lease for "${service}"`,
          { status: response.status, code: 'expired_lease_response' },
        );
      }
      return lease;
    }

    throw new ClavisGatewayError(`Clavis JIT lease for "${service}" did not complete`, {
      code: 'lease_incomplete',
    });
  }

  private async postLease(body: {
    service: string;
    credentialId?: string;
    ttlSeconds: number;
    approvalId?: string;
  }): Promise<{ status: number; ok: boolean; body: RawLeaseResponse | null }> {
    let resp: Response;
    try {
      resp = await this.fetchImpl(`${this.baseUrl}${GATEWAY_LEASE_PATH}`, {
        method: 'POST',
        headers: {
          authorization: `Bearer ${this.token}`,
          'content-type': 'application/json',
        },
        body: JSON.stringify({
          service: body.service,
          ttlSeconds: body.ttlSeconds,
          ...(body.credentialId ? { credentialId: body.credentialId } : {}),
          ...(body.approvalId ? { approvalId: body.approvalId } : {}),
        }),
      });
    } catch (err) {
      const msg = scrubSecretFromText(errorMessage(err, String(err)), this.token).scrubbed;
      throw new ClavisGatewayError(
        `Failed to reach Clavis gateway at ${this.baseUrl}: ${msg}`,
        {
          code: 'network_error',
          tip: `Verify CLAVIS_URL (${this.baseUrl}) is reachable and running Clavis.`,
        },
      );
    }

    const parsed = (await resp.json().catch(() => null)) as RawLeaseResponse | null;
    return { status: resp.status, ok: resp.ok, body: parsed };
  }

  private async waitForApproval(
    approval: ClavisApprovalDTO,
    timeoutMs: number,
  ): Promise<ClavisApprovalDTO> {
    if (typeof approval.id !== 'string' || !approval.id.trim()) {
      throw new ClavisGatewayError(
        `Clavis gateway returned an invalid approval payload for "${approval.service}"`,
        { code: 'invalid_approval_response' },
      );
    }
    const safeScope = approval.scopeSummary
      ? scrubSecretFromText(approval.scopeSummary, this.token).scrubbed
      : '';
    const scope = safeScope ? ` — ${safeScope}` : '';
    this.stderr(
      `[clavis] Waiting for Touch ID / Face ID approval (${approval.id}) for "${approval.service}"${scope}. Approve in ${this.baseUrl}\n`,
    );

    const parsedExpiry = Date.parse(approval.expiresAt);
    const deadline = Number.isFinite(parsedExpiry)
      ? Math.min(parsedExpiry, this.now() + timeoutMs)
      : this.now() + timeoutMs;

    while (this.now() < deadline) {
      await this.sleep(this.pollIntervalMs);
      let resp: Response;
      try {
        resp = await this.fetchImpl(
          `${this.baseUrl}${gatewayApprovalStatusPath(approval.id)}`,
          {
            method: 'GET',
            headers: {
              authorization: `Bearer ${this.token}`,
            },
          },
        );
      } catch (err) {
        const msg = scrubSecretFromText(errorMessage(err, String(err)), this.token).scrubbed;
        throw new ClavisGatewayError(
          `Failed while polling Clavis approval "${approval.id}": ${msg}`,
          { code: 'approval_poll_network_error', approvalId: approval.id },
        );
      }

      const payload = (await resp.json().catch(() => null)) as RawApprovalStatusResponse | null;
      if (!resp.ok) {
        this.throwHttpError(resp.status, approval.service, payload?.error);
      }
      if (payload?.approval) {
        if (
          typeof payload.approval.status !== 'string' ||
          !VALID_APPROVAL_STATUSES.has(payload.approval.status)
        ) {
          throw new ClavisGatewayError(
            `Clavis gateway returned an invalid approval status for "${approval.id}"`,
            { status: resp.status, code: 'invalid_approval_response', approvalId: approval.id },
          );
        }
        if (payload.approval.status !== 'pending') {
          return payload.approval;
        }
      }
    }

    return { ...approval, status: 'expired' };
  }

  private throwHttpError(
    status: number,
    service: string,
    error?: { code?: string; message?: string },
  ): never {
    const rawServerMsg = error?.message || `HTTP ${status}`;
    const serverMsg = scrubSecretFromText(rawServerMsg, this.token).scrubbed;
    if (status === 401) {
      throw new ClavisGatewayError(
        `Clavis authentication failed (401): ${serverMsg}`,
        {
          status,
          code: error?.code ?? 'unauthorized',
          tip: [
            'Verify CLAVIS_TOKEN is a valid Clavis Agent token (clv_ag_...)',
            'Or run `clavis login --url <your-clavis-origin> --token-stdin` to refresh ~/.config/clavis/config.json',
          ].join('\n'),
        },
      );
    }
    if (status === 429) {
      throw new ClavisGatewayError(
        `Clavis daily quota or rate limit exceeded for "${service}" (429): ${serverMsg}`,
        {
          status,
          code: error?.code ?? 'quota_exceeded',
          tip: `Check Daily Limits / Circuit Breakers for "${service}" in Clavis Console (${this.baseUrl}).`,
        },
      );
    }
    if (status === 403) {
      throw new ClavisGatewayError(
        `Clavis refused JIT lease for "${service}" (403): ${serverMsg}`,
        {
          status,
          code: error?.code ?? 'forbidden',
          tip: [
            'Verify the agent connection is active (not killed or expired)',
            'Verify JIT Lease is enabled on the permission rule for this service (Confirm or Full tier, not Read-only)',
            `Check Clavis Console (${this.baseUrl}) for details`,
          ].join('\n'),
        },
      );
    }
    if (status === 404) {
      throw new ClavisGatewayError(
        `Clavis service "${service}" was not found (404): ${serverMsg}`,
        {
          status,
          code: error?.code ?? 'not_found',
          tip: 'Run `clavis tool list` to inspect the exact service names visible to this agent token.',
        },
      );
    }
    throw new ClavisGatewayError(
      `Clavis gateway request for "${service}" failed (${status}): ${serverMsg}`,
      {
        status,
        code: error?.code ?? 'gateway_error',
        tip: `Check your Clavis Worker health at ${this.baseUrl}${API_PATHS.health}`,
      },
    );
  }
}
