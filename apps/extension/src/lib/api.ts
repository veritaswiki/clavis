import { scrubSecretFromText } from '@clavis/shared/gateway';
import type {
  AgentConnectionDTO,
  ApprovalRequestDTO,
  ServiceCredentialDTO,
} from '@clavis/shared/gateway/types';
import { normalizeServiceOrigin } from '@clavis/shared/host';
import {
  API_PREFIX,
  type IdentityDTO,
  type IdentityLookupDTO,
  type MailSummaryDTO,
  type PairResponseDTO,
  type VaultBlobDTO,
  type VaultItemDTO,
  type VaultItemKind,
  type VaultKeyDTO,
  type VaultSyncDeltaDTO,
} from '@clavis/shared/types';
import type { CaptureKeyPayload } from './messages';
import type { ClavisConfig } from './storage';

const INVALID_TOKEN_CHAR_RE = /[\s\u0000-\u001F\u007F]/;

export const DEFAULT_EXTENSION_REQUEST_TIMEOUT_MS = 15_000;

export class ExtensionApiError extends Error {
  readonly status: number;
  readonly code: string;

  constructor(status: number, code: string, message: string) {
    super(message);
    this.name = 'ExtensionApiError';
    this.status = status;
    this.code = code;
  }
}

export const normalizeApiBase = normalizeServiceOrigin;

function scrubMessage(rawMessage: string, secretsToScrub?: readonly string[]): string {
  const nonEmptySecrets = (secretsToScrub ?? []).filter((secret) => secret.length > 0);
  return nonEmptySecrets.length > 0
    ? scrubSecretFromText(rawMessage, nonEmptySecrets[0]!, nonEmptySecrets.slice(1)).scrubbed
    : rawMessage;
}

async function fetchJson<T>(
  url: string,
  init: RequestInit,
  fallbackCode: string,
  fallbackMessage?: string,
  secretsToScrub?: readonly string[],
  timeoutMs = DEFAULT_EXTENSION_REQUEST_TIMEOUT_MS,
): Promise<T> {
  const callerSignal = init.signal ?? undefined;
  const controller = new AbortController();
  let timedOut = false;

  const onCallerAbort = () => {
    controller.abort(callerSignal?.reason);
  };

  if (callerSignal) {
    if (callerSignal.aborted) {
      controller.abort(callerSignal.reason);
    } else {
      callerSignal.addEventListener('abort', onCallerAbort, { once: true });
    }
  }

  const timer =
    timeoutMs > 0
      ? setTimeout(() => {
          timedOut = true;
          controller.abort();
        }, timeoutMs)
      : null;

  let response: Response;
  try {
    response = await fetch(url, {
      ...init,
      signal: controller.signal,
      credentials: 'omit',
      cache: 'no-store',
    });
  } catch (error) {
    if (callerSignal?.aborted) {
      throw error;
    }
    if (timedOut) {
      throw new ExtensionApiError(
        408,
        'request_timeout',
        'Request timed out. Check your connection and try again.',
      );
    }
    const rawMessage = error instanceof Error ? error.message : 'Network request failed';
    throw new ExtensionApiError(0, 'network_error', scrubMessage(rawMessage, secretsToScrub));
  } finally {
    if (timer !== null) {
      clearTimeout(timer);
    }
    if (callerSignal) {
      callerSignal.removeEventListener('abort', onCallerAbort);
    }
  }

  if (!response.ok) {
    const body = (await response.json().catch(() => null)) as
      | { error?: { code?: string; message?: string } }
      | null;
    const rawMessage =
      body?.error?.message ?? fallbackMessage ?? `Request failed (${response.status})`;
    const safeMessage = scrubMessage(rawMessage, secretsToScrub);
    throw new ExtensionApiError(response.status, body?.error?.code ?? fallbackCode, safeMessage);
  }
  if (response.status === 204) return undefined as T;
  try {
    return (await response.json()) as T;
  } catch {
    throw new ExtensionApiError(
      response.status,
      'invalid_json',
      'Server returned malformed JSON response',
    );
  }
}

export async function pairExtension(
  apiBaseUrl: string,
  code: string,
  label: string,
): Promise<PairResponseDTO> {
  const base = normalizeApiBase(apiBaseUrl);
  return fetchJson<PairResponseDTO>(
    `${base}${API_PREFIX}/auth/pair`,
    {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        'x-clavis-client': 'extension',
      },
      body: JSON.stringify({ code, label }),
    },
    'pair_failed',
    'Pairing failed',
    [code],
  );
}

async function request<T>(
  config: ClavisConfig,
  path: string,
  init: RequestInit = {},
  extraSecretsToScrub?: readonly string[],
): Promise<T> {
  let apiBaseUrl: string;
  try {
    apiBaseUrl = normalizeApiBase(config.apiBaseUrl);
  } catch (error) {
    throw new ExtensionApiError(
      400,
      'invalid_config',
      error instanceof Error ? error.message : 'Invalid Clavis API base URL',
    );
  }
  if (
    typeof config.token !== 'string' ||
    !config.token ||
    INVALID_TOKEN_CHAR_RE.test(config.token)
  ) {
    throw new ExtensionApiError(400, 'invalid_config', 'Invalid Clavis authentication token');
  }
  const headers = new Headers(init.headers);
  headers.set('authorization', `Bearer ${config.token}`);
  if (init.body !== undefined && !headers.has('content-type')) {
    headers.set('content-type', 'application/json');
  }
  const secretsToScrub = extraSecretsToScrub
    ? [config.token, ...extraSecretsToScrub]
    : [config.token];
  return fetchJson<T>(
    `${apiBaseUrl}${API_PREFIX}${path}`,
    { ...init, headers },
    'request_failed',
    undefined,
    secretsToScrub,
  );
}

export const extensionApi = {
  logout: (config: ClavisConfig, signal?: AbortSignal) =>
    request<{ ok: boolean }>(config, '/auth/logout', {
      method: 'POST',
      signal,
    }),
  getIdentity: (config: ClavisConfig, identityId: string, signal?: AbortSignal) =>
    request<IdentityDTO>(config, `/identities/${encodeURIComponent(identityId)}`, {
      signal,
    }),
  lookup: (config: ClavisConfig, origin: string) =>
    request<IdentityLookupDTO>(
      config,
      `/identities/lookup?origin=${encodeURIComponent(origin)}`,
    ),
  createIdentity: (config: ClavisConfig, origin: string, label?: string) =>
    request<IdentityDTO>(config, '/identities', {
      method: 'POST',
      body: JSON.stringify({ origin, label }),
    }),
  getVaultKey: (config: ClavisConfig) => request<VaultKeyDTO>(config, '/vault/key'),
  vaultDelta: (config: ClavisConfig, identityId: string, since = 0) =>
    request<VaultSyncDeltaDTO>(
      config,
      `/vault/delta?identityId=${encodeURIComponent(identityId)}&since=${encodeURIComponent(String(since))}`,
    ),
  createVaultItem: (
    config: ClavisConfig,
    input: {
      identityId: string;
      id: string;
      kind: VaultItemKind;
      blob: VaultBlobDTO;
      syncCipher?: Record<string, unknown> | null;
    },
  ) =>
    request<{ item: VaultItemDTO; count: number }>(config, '/vault', {
      method: 'POST',
      body: JSON.stringify(input),
    }),
  updateVaultItem: (
    config: ClavisConfig,
    id: string,
    input: {
      identityId: string;
      kind?: VaultItemKind;
      blob: VaultBlobDTO;
      baseRevision: number;
      syncCipher?: Record<string, unknown> | null;
      reconcileOnly?: boolean;
    },
  ) =>
    request<{ item: VaultItemDTO; count: number }>(config, `/vault/${encodeURIComponent(id)}`, {
      method: 'PATCH',
      body: JSON.stringify(input),
    }),
  latestOtp: (config: ClavisConfig, identityId: string) =>
    request<{ message: MailSummaryDTO | null }>(
      config,
      `/mail/latest-otp?identityId=${encodeURIComponent(identityId)}`,
    ),
  realtimeTicket: (config: ClavisConfig) =>
    request<{ ticket: string; expiresAt: string }>(config, '/realtime/ticket', {
      method: 'POST',
    }),
  listGatewayAgents: (config: ClavisConfig) =>
    request<{ items: AgentConnectionDTO[] }>(config, '/gateway/agents'),
  captureGatewayCredential: (config: ClavisConfig, payload: CaptureKeyPayload) =>
    request<ServiceCredentialDTO>(
      config,
      '/gateway/credentials',
      {
        method: 'POST',
        body: JSON.stringify({
          service: payload.service,
          groupName: payload.groupName ?? 'general',
          label: payload.label,
          ownerMode: payload.ownerMode,
          assignedAgentId: payload.assignedAgentId ?? null,
          allowedDomains: payload.allowedDomains,
          authInjection: {
            mode: payload.authInjectionMode ?? 'bearer',
            ...(payload.authHeaderName ? { headerName: payload.authHeaderName } : {}),
            ...(payload.envVarName ? { envVarName: payload.envVarName } : {}),
          },
          secretValue: payload.secretValue,
          source: 'extension_capture',
        }),
      },
      [payload.secretValue],
    ),
  listGatewayApprovals: (config: ClavisConfig) =>
    request<{ items: ApprovalRequestDTO[] }>(config, '/gateway/approvals?status=pending'),
};
