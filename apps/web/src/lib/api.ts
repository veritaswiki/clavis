import type { BwKdfType } from '@clavis/shared';
import {
  API_PATHS,
  API_PREFIX,
  type ActiveSessionDTO,
  type AliasKeyCreatedDTO,
  type AliasKeyDTO,
  type ApiErrorBody,
  type AuditEntryDTO,
  type AuditVerificationDTO,
  type BitwardenKeyMaterialDTO,
  type BitwardenStatusDTO,
  type CustomDomainDnsCheckDTO,
  type CustomDomainSettingsDTO,
  type IdentityDTO,
  type MailDetailDTO,
  type MailRetentionPurgeResultDTO,
  type MailRetentionSettingsDTO,
  type MailSummaryDTO,
  type MailView,
  type MxCheck,
  type OidcAuthorizeContextDTO,
  type OidcClientCreatedDTO,
  type OidcClientDTO,
  type OtpForwardingSettingsDTO,
  type PageDTO,
  type PairedDeviceDTO,
  type PairingCodeDTO,
  type PasskeyLoginOptionsDTO,
  type PushSubscriptionSummaryDTO,
  type PushTestResultDTO,
  type SecurityPostureDTO,
  type SessionDTO,
  type SetupStateDTO,
  type TraceSenderDTO,
  type VaultBlobDTO,
  type VaultItemDTO,
  type VaultItemKind,
  type VaultKdf,
  type VaultKeyDTO,
  type VaultSyncDeltaDTO,
} from '@clavis/shared/types';

export class ApiError extends Error {
  readonly status: number;
  readonly code: string;
  readonly details?: unknown;

  constructor(status: number, code: string, message: string, details?: unknown) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    this.code = code;
    this.details = details;
  }
}

export const DEFAULT_REQUEST_TIMEOUT_MS = 15_000;
export const MAX_REQUEST_TIMEOUT_MS = 120_000;

export interface RequestOptions extends Omit<RequestInit, 'body'> {
  json?: unknown;
  timeoutMs?: number;
}

function resolveTimeoutMs(timeoutMs: number | undefined, fallback: number): number {
  if (typeof timeoutMs === 'number' && Number.isFinite(timeoutMs) && timeoutMs > 0) {
    return Math.min(MAX_REQUEST_TIMEOUT_MS, Math.max(1, Math.trunc(timeoutMs)));
  }
  return fallback;
}

function raceWithAbort<T>(promise: Promise<T>, signal: AbortSignal): Promise<T> {
  if (signal.aborted) {
    return Promise.reject(signal.reason ?? new DOMException('Aborted', 'AbortError'));
  }
  return new Promise<T>((resolve, reject) => {
    const onAbort = () => reject(signal.reason ?? new DOMException('Aborted', 'AbortError'));
    signal.addEventListener('abort', onAbort, { once: true });
    promise.then(
      (value) => {
        signal.removeEventListener('abort', onAbort);
        resolve(value);
      },
      (err) => {
        signal.removeEventListener('abort', onAbort);
        reject(err);
      },
    );
  });
}

function createTimeoutError(): ApiError {
  return new ApiError(
    408,
    'request_timeout',
    'Request timed out. Check your connection and try again.',
  );
}

export async function requestJson<T>(path: string, options: RequestOptions = {}): Promise<T> {
  const { json, timeoutMs, signal: callerSignal, ...init } = options;
  const headers = new Headers(init.headers);
  let body: BodyInit | undefined;
  if (json !== undefined) {
    headers.set('content-type', 'application/json');
    body = JSON.stringify(json);
  }
  const url =
    path === API_PREFIX || path.startsWith(`${API_PREFIX}/`) ? path : `${API_PREFIX}${path}`;
  const controller = new AbortController();
  const effectiveTimeoutMs = resolveTimeoutMs(timeoutMs, DEFAULT_REQUEST_TIMEOUT_MS);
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
  const timer = setTimeout(() => {
    timedOut = true;
    controller.abort();
  }, effectiveTimeoutMs);

  try {
    let response: Response;
    try {
      response = await fetch(url, {
        ...init,
        headers,
        body,
        signal: controller.signal,
        credentials: 'same-origin',
        cache: 'no-store',
      });
    } catch (error) {
      if (callerSignal?.aborted) {
        throw error;
      }
      if (timedOut) {
        throw createTimeoutError();
      }
      throw new ApiError(
        0,
        'network_error',
        error instanceof Error && error.message ? error.message : 'Network error',
      );
    }

    if (!response.ok) {
      let parsed: ApiErrorBody | null = null;
      try {
        parsed = (await raceWithAbort(response.json(), controller.signal)) as ApiErrorBody | null;
      } catch (error) {
        if (callerSignal?.aborted) {
          throw error;
        }
        if (timedOut) {
          void response.body?.cancel().catch((cancelErr) => {
            void cancelErr;
          });
          throw createTimeoutError();
        }
        parsed = null;
      }
      if (
        response.status === 401 &&
        (!parsed?.error?.code || parsed.error.code === 'unauthorized') &&
        typeof window !== 'undefined'
      ) {
        window.dispatchEvent(new Event('clavis:unauthorized'));
      }
      throw new ApiError(
        response.status,
        parsed?.error?.code ?? 'request_failed',
        parsed?.error?.message ?? `Request failed (${response.status})`,
        parsed?.error?.details,
      );
    }
    if (response.status === 204) {
      await response.body?.cancel().catch((cancelErr) => {
        void cancelErr;
      });
      return undefined as T;
    }
    try {
      return (await raceWithAbort(response.json(), controller.signal)) as T;
    } catch (error) {
      if (callerSignal?.aborted) {
        throw error;
      }
      if (timedOut) {
        void response.body?.cancel().catch((cancelErr) => {
          void cancelErr;
        });
        throw createTimeoutError();
      }
      throw new ApiError(response.status, 'invalid_json', 'Server returned malformed JSON response');
    }
  } finally {
    clearTimeout(timer);
    if (callerSignal) {
      callerSignal.removeEventListener('abort', onCallerAbort);
    }
  }
}

export function query(params: Record<string, string | number | undefined>): string {
  const search = new URLSearchParams();
  for (const [key, value] of Object.entries(params)) {
    if (value !== undefined && value !== '') search.set(key, String(value));
  }
  const value = search.toString();
  return value ? `?${value}` : '';
}

export const api = {
  createOwner: (input: {
    email: string;
    secret: string;
    domain?: string;
    vault?: { kdf: VaultKdf; check: VaultBlobDTO };
    complete?: boolean;
  }) => requestJson<{ session: SessionDTO }>('/setup', { method: 'POST', json: input }),
  configureDomain: (domain: string) =>
    requestJson<{ setup: SetupStateDTO; mx: MxCheck }>('/setup/domain', {
      method: 'POST',
      json: { domain },
    }),
  verifyDomain: (domain: string) =>
    requestJson<{ mx: MxCheck }>('/setup/verify-domain', { method: 'POST', json: { domain } }),
  configureVault: (kdf: VaultKdf, check: VaultBlobDTO) =>
    requestJson<{ setup: SetupStateDTO }>('/setup/vault', {
      method: 'POST',
      json: { kdf, check },
    }),
  completeSetup: () =>
    requestJson<{ setup: SetupStateDTO }>('/setup/complete', { method: 'POST' }),

  getSession: () => requestJson<SessionDTO>('/auth/session'),
  login: (email: string, secret: string) =>
    requestJson<{ session: SessionDTO }>('/auth/login', {
      method: 'POST',
      json: { email, secret },
    }),
  getPasskeyLoginOptions: () => requestJson<PasskeyLoginOptionsDTO>('/auth/passkey/options'),
  loginWithPasskey: (input: {
    challengeId: string;
    assertion: {
      credentialId: string;
      authenticatorData: string;
      clientDataJSON: string;
      signature: string;
    };
  }) =>
    requestJson<{ session: SessionDTO }>('/auth/passkey/login', {
      method: 'POST',
      json: input,
    }),
  logout: () => requestJson<{ ok: boolean }>('/auth/logout', { method: 'POST' }),
  changePassword: (currentSecret: string, newSecret: string) =>
    requestJson<{ ok: boolean }>('/auth/password', {
      method: 'POST',
      json: { currentSecret, newSecret },
    }),
  createPairingToken: () =>
    requestJson<PairingCodeDTO>('/auth/pairing-token', { method: 'POST' }),
  listDevices: () => requestJson<{ items: PairedDeviceDTO[] }>('/auth/tokens'),
  revokeDevice: (id: string) =>
    requestJson<{ ok: boolean }>(`/auth/tokens/${encodeURIComponent(id)}`, { method: 'DELETE' }),

  listIdentities: () => requestJson<{ items: IdentityDTO[] }>('/identities'),
  getIdentity: (id: string) => requestJson<IdentityDTO>(`/identities/${encodeURIComponent(id)}`),
  createIdentity: (origin: string, label?: string) =>
    requestJson<IdentityDTO>('/identities', { method: 'POST', json: { origin, label } }),
  updateIdentity: (id: string, input: { status?: IdentityDTO['status']; label?: string }) =>
    requestJson<IdentityDTO>(`/identities/${encodeURIComponent(id)}`, {
      method: 'PATCH',
      json: input,
    }),
  getTrace: (id: string) =>
    requestJson<{ senders: TraceSenderDTO[] }>(`/identities/${encodeURIComponent(id)}/trace`),

  getVaultKey: () => requestJson<VaultKeyDTO>('/vault/key'),
  migrateVaultKdf: (input: {
    kdf: VaultKdf;
    check: VaultBlobDTO;
    expectedRevision: number;
    items: Array<{ id: string; blob: VaultBlobDTO }>;
    bridgeKey?: VaultBlobDTO | null;
  }) =>
    requestJson<{ ok: boolean; revision: number; migratedCount: number; vaultKey: VaultKeyDTO }>(
      '/vault/migrate-kdf',
      { method: 'POST', json: input },
    ),
  vaultDelta: (identityId?: string, since = 0, includePending = false) =>
    requestJson<VaultSyncDeltaDTO>(
      `/vault/delta${query({
        identityId,
        since,
        ...(includePending ? { includePending: '1' } : {}),
      })}`,
    ),
  createVaultItem: (input: {
    identityId: string;
    id: string;
    kind: VaultItemKind;
    blob: VaultBlobDTO;
    syncCipher?: Record<string, unknown> | null;
    reconcileFromCipher?: boolean;
    baseRevision?: number;
  }) => requestJson<{ item: VaultItemDTO; count: number }>('/vault', { method: 'POST', json: input }),
  updateVaultItem: (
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
    requestJson<{ item: VaultItemDTO; count: number }>(`/vault/${encodeURIComponent(id)}`, {
      method: 'PATCH',
      json: input,
    }),
  deleteVaultItem: (id: string, identityId: string, baseRevision: number) =>
    requestJson<{ ok: boolean; count: number }>(
      `/vault/${encodeURIComponent(id)}${query({ identityId, baseRevision })}`,
      { method: 'DELETE' },
    ),

  getBitwardenStatus: () => requestJson<BitwardenStatusDTO>('/bitwarden/status'),
  getBitwardenKeyMaterial: () => requestJson<BitwardenKeyMaterialDTO>('/bitwarden/key-material'),
  configureBitwarden: (input: {
    email?: string;
    name?: string | null;
    masterPasswordHash: string;
    key: string;
    privateKey?: string | null;
    publicKey?: string | null;
    kdf: BwKdfType;
    kdfIterations: number;
    kdfMemory?: number | null;
    kdfParallelism?: number | null;
    bridgeKey?: VaultBlobDTO | null;
  }) => requestJson<BitwardenStatusDTO>('/bitwarden/configure', { method: 'POST', json: input }),
  rotateBitwarden: (input: {
    mode?: 'rewrap' | 'rekey';
    currentMasterPasswordHash: string;
    newMasterPasswordHash: string;
    email?: string;
    name?: string | null;
    key: string;
    privateKey?: string | null;
    publicKey?: string | null;
    kdf: BwKdfType;
    kdfIterations: number;
    kdfMemory?: number | null;
    kdfParallelism?: number | null;
    bridgeKey?: VaultBlobDTO | null;
  }) => requestJson<BitwardenStatusDTO>('/bitwarden/rotate', { method: 'POST', json: input }),
  revokeBitwardenSessions: () =>
    requestJson<{ ok: boolean }>('/bitwarden/revoke-sessions', { method: 'POST' }),

  listAliasKeys: () => requestJson<{ items: AliasKeyDTO[] }>('/alias-keys'),
  createAliasKey: (label: string, expiresInDays?: number | null) =>
    requestJson<AliasKeyCreatedDTO>('/alias-keys', {
      method: 'POST',
      json: { label, expiresInDays: expiresInDays ?? null },
    }),
  revokeAliasKey: (id: string) =>
    requestJson<{ ok: boolean }>(`/alias-keys/${encodeURIComponent(id)}`, { method: 'DELETE' }),

  getDomainSettings: () => requestJson<CustomDomainSettingsDTO>('/settings/domain'),
  updateCustomDomain: (customDomain: string | null) =>
    requestJson<CustomDomainSettingsDTO>('/settings/domain', {
      method: 'PUT',
      json: { customDomain },
    }),
  verifyCustomDomain: (customDomain?: string) =>
    requestJson<{
      customDomain: string;
      activeOnCurrentHost: boolean;
      verification: CustomDomainDnsCheckDTO;
    }>('/settings/domain/verify', {
      method: 'POST',
      json: customDomain ? { customDomain } : {},
    }),

  getOtpForwarding: () => requestJson<OtpForwardingSettingsDTO>('/settings/otp-forwarding'),
  updateOtpForwarding: (input: { enabled: boolean; destination: string | null }) =>
    requestJson<OtpForwardingSettingsDTO>('/settings/otp-forwarding', {
      method: 'PUT',
      json: input,
    }),
  listPushSubscriptions: () =>
    requestJson<{
      items: PushSubscriptionSummaryDTO[];
      vapidPublicKey: string | null;
      webPushConfigured?: boolean;
    }>('/settings/push/subscriptions'),
  savePushSubscription: (input: {
    endpoint: string;
    keys: { p256dh: string; auth: string };
  }) =>
    requestJson<PushSubscriptionSummaryDTO>('/settings/push/subscriptions', {
      method: 'POST',
      json: input,
    }),
  testPushDelivery: () => requestJson<PushTestResultDTO>('/settings/push/test', { method: 'POST' }),
  deletePushSubscription: (id: string) =>
    requestJson<{ ok: boolean }>(`/settings/push/subscriptions/${encodeURIComponent(id)}`, {
      method: 'DELETE',
    }),
  getMailRetention: () => requestJson<MailRetentionSettingsDTO>('/settings/mail-retention'),
  updateMailRetention: (retentionDays: number) =>
    requestJson<MailRetentionSettingsDTO>('/settings/mail-retention', {
      method: 'PUT',
      json: { retentionDays },
    }),
  purgeMailRetention: () =>
    requestJson<MailRetentionPurgeResultDTO>('/settings/mail-retention/purge', {
      method: 'POST',
    }),

  listMail: (identityId: string, cursor?: string, limit = 20, view: MailView = 'inbox') =>
    requestJson<PageDTO<MailSummaryDTO>>(`/mail${query({ identityId, cursor, limit, view })}`),
  getMail: (id: string, identityId: string) =>
    requestJson<MailDetailDTO>(`/mail/${encodeURIComponent(id)}${query({ identityId })}`),
  getMailBody: (id: string, identityId: string, images = false) =>
    requestJson<{ html: string | null; text: string; imagesBlocked: boolean }>(
      `/mail/${encodeURIComponent(id)}/body${query({ identityId, images: images ? '1' : undefined })}`,
    ),
  markMailRead: (id: string, identityId: string) =>
    requestJson<MailSummaryDTO>(`/mail/${encodeURIComponent(id)}/read${query({ identityId })}`, {
      method: 'POST',
    }),
  archiveMail: (id: string, identityId: string, archived: boolean) =>
    requestJson<MailSummaryDTO>(
      `/mail/${encodeURIComponent(id)}/archive${query({ identityId })}`,
      { method: 'POST', json: { archived } },
    ),
  deleteMail: (id: string, identityId: string) =>
    requestJson<{ ok: true; deletedId: string; r2ObjectsDeleted: number; messageCount: number }>(
      `/mail/${encodeURIComponent(id)}${query({ identityId })}`,
      { method: 'DELETE' },
    ),
  rawMailUrl: (id: string, identityId: string) =>
    `${API_PREFIX}/mail/${encodeURIComponent(id)}/raw${query({ identityId })}`,
  mailAttachmentUrl: (id: string, identityId: string, index: number, inline = false) =>
    `${API_PREFIX}/mail/${encodeURIComponent(id)}/attachments/${index}${query({
      identityId,
      inline: inline ? '1' : undefined,
    })}`,

  realtimeTicket: () =>
    requestJson<{ ticket: string; expiresAt: string }>('/realtime/ticket', {
      method: 'POST',
    }),

  listOidcClients: () => requestJson<{ items: OidcClientDTO[]; issuer: string }>('/oidc/clients'),
  createOidcClient: (input: {
    name: string;
    redirectUris: string[];
    confidential?: boolean;
    allowedScopes?: string[];
    identityId?: string | null;
  }) => requestJson<OidcClientCreatedDTO>('/oidc/clients', { method: 'POST', json: input }),
  deleteOidcClient: (clientId: string) =>
    requestJson<{ ok: boolean }>(`/oidc/clients/${encodeURIComponent(clientId)}`, {
      method: 'DELETE',
    }),
  getOidcAuthorizeContext: (params: URLSearchParams) =>
    requestJson<OidcAuthorizeContextDTO>(`/oidc/authorize/context?${params.toString()}`),
  submitOidcDecision: (input: {
    action: 'approve' | 'deny';
    clientId: string;
    redirectUri: string;
    responseType?: string;
    scope: string;
    state?: string | null;
    nonce?: string | null;
    codeChallenge: string;
    codeChallengeMethod: string;
    identityId?: string | null;
  }) =>
    requestJson<{ redirectTo: string }>('/oidc/authorize/decision', {
      method: 'POST',
      json: input,
    }),

  listAudit: (limit = 50) =>
    requestJson<{ items: AuditEntryDTO[] }>(`/audit${query({ limit })}`),

  securityPosture: () => requestJson<SecurityPostureDTO>(API_PATHS.securityPosture),
  verifyAuditLedger: () => requestJson<AuditVerificationDTO>(API_PATHS.auditVerify),
  listActiveSessions: () => requestJson<{ items: ActiveSessionDTO[] }>(API_PATHS.authSessions),
  revokeActiveSession: (id: string) =>
    requestJson<{ ok: true }>(`${API_PATHS.authSessions}/${encodeURIComponent(id)}`, {
      method: 'DELETE',
    }),
  revokeOtherSessions: (includeExtensions = false) =>
    requestJson<{ ok: true; revokedSessions: number; revokedExtensions: number }>(
      API_PATHS.authRevokeOtherSessions,
      {
        method: 'POST',
        json: { includeExtensions },
      },
    ),
};
