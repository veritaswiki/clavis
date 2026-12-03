/** Identity, owner session, pairing, push, alias-key, audit, and generic API envelope contracts. */

export type AliasStatus = 'active' | 'paused' | 'revoked';

export interface IdentityDTO {
  id: string;
  label: string;
  /** Registrable domain, e.g. `github.com`. Used for display and alignment. */
  site: string;
  /** Exact normalized origin, e.g. `https://github.com`. */
  origin: string;
  /** eTLD+1 (private suffixes included), or the hostname for IP/localhost. */
  registrableDomain: string;
  alias: string;
  status: AliasStatus;
  createdAt: string;
  updatedAt: string;
  messageCount: number;
  lastReceivedAt: string | null;
  vaultItemCount: number;
}

export type OriginMatch = 'exact' | 'registrable' | 'none';

export interface IdentityLookupDTO {
  match: OriginMatch;
  identity: IdentityDTO | null;
}

export interface OwnerDTO {
  id?: string;
  email: string;
}

export interface SetupStateDTO {
  ownerCreated: boolean;
  domain: string | null;
  domainMxOk: boolean;
  customDomain?: string | null;
  /** Default suggested mail/owner root domain derived from MAIL_DOMAIN, APP_DOMAIN, or request host. */
  suggestedDomain?: string | null;
  vaultConfigured: boolean;
  completed: boolean;
}

export interface SessionDTO {
  authenticated: boolean;
  owner: OwnerDTO | null;
  setup: SetupStateDTO;
}

export interface PasskeyLoginOptionsDTO {
  enabled: boolean;
  challengeId?: string;
  challenge?: string;
  expiresAt?: string;
  rpId?: string;
  allowCredentialIds?: string[];
}

export interface AliasKeyDTO {
  id: string;
  label: string;
  scope: 'alias_gen';
  createdAt: string;
  lastUsedAt: string | null;
  expiresAt: string | null;
}

export interface AliasKeyCreatedDTO extends AliasKeyDTO {
  /** Shown once upon creation. Scoped strictly to alias creation/listing. */
  token: string;
}

export interface OtpForwardingSettingsDTO {
  enabled: boolean;
  destination: string | null;
}

export interface PushSubscriptionSummaryDTO {
  id: string;
  endpointHost: string;
  userAgent: string | null;
  createdAt: string;
  lastPushAttemptAt?: string | null;
  lastPushSuccessAt?: string | null;
  lastPushError?: string | null;
  /** True when the latest push attempt was accepted (2xx) by the push service with no subsequent error. */
  pushServiceAccepted?: boolean;
  /** Legacy alias for `pushServiceAccepted` (never implies end-device receipt). */
  deliveryVerified?: boolean;
}

export interface PushTestResultDTO {
  attempted: number;
  delivered: number;
  removedExpired: number;
  errors: string[];
}

export interface PairingCodeDTO {
  code: string;
  expiresAt: string;
}

export interface PairResponseDTO {
  token: string;
  expiresAt: string;
  apiBaseUrl: string;
  ownerEmail: string;
}

export interface PairedDeviceDTO {
  id: string;
  label: string;
  createdAt: string;
  lastUsedAt: string | null;
  expiresAt: string;
}

export interface AuditEntryDTO {
  id: string;
  event: string;
  actor: string;
  detail: Record<string, unknown>;
  ip: string | null;
  createdAt: string;
}

export interface ApiErrorBody {
  error: {
    code: string;
    message: string;
    details?: unknown;
  };
}

export interface PageDTO<T> {
  items: T[];
  nextCursor: string | null;
}
