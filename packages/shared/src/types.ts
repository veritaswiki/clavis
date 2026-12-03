/**
 * Clavis shared contracts.
 *
 * These types are the single source of truth for the Worker API, the web
 * console, and the Chrome extension. Nothing in this file is secret: the
 * server never receives plaintext vault material.
 */

import type { BwCipherDTO } from './bitwarden-types';

export const CLAVIS_VERSION = '0.2.2';

export const API_PREFIX = '/api/v1';
export const API_PATHS = {
  realtimeWs: `${API_PREFIX}/realtime/ws`,
  realtimeSse: `${API_PREFIX}/realtime/sse`,
  gatewayLease: `${API_PREFIX}/gateway/lease`,
  mcp: '/mcp',
} as const;
export const SESSION_COOKIE = 'clavis_session';
export const SESSION_TTL_SECONDS = 8 * 60 * 60;
export const EXTENSION_TOKEN_TTL_SECONDS = 30 * 24 * 60 * 60;
export const PAIRING_TTL_SECONDS = 10 * 60;
export const REALTIME_TICKET_TTL_SECONDS = 60;
export const DEFAULT_VAULT_AUTO_LOCK_MINUTES = 15;
export const MAX_VAULT_BLOB_BYTES = 32 * 1024;
export const MAX_RAW_EMAIL_BYTES = 25 * 1024 * 1024;
export const MAX_TEXT_BODY_CHARS = 100_000;

/** Domains owned by Cloudflare Email Routing prepend this authserv-id. */
export const CLOUDFLARE_AUTHSERV_ID = 'mx.cloudflare.net';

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

export interface AuthVerdicts {
  present: boolean;
  trusted: boolean;
  authservId: string | null;
  spf: AuthVerdict;
  spfDomain: string | null;
  dkim: AuthVerdict;
  dkimDomain: string | null;
  dmarc: AuthVerdict;
  dmarcDomain: string | null;
  untrustedHeaderCount: number;
  raw: string | null;
}

export type AuthVerdict =
  | 'pass'
  | 'fail'
  | 'softfail'
  | 'neutral'
  | 'none'
  | 'temperror'
  | 'permerror'
  | 'unknown';

/** How much the server trusts the sender identity of a message. */
export type TrustLevel = 'verified' | 'dkim_only' | 'unverified' | 'untrusted';

/**
 * Sender-domain alignment against the identity's registrable domain.
 * `mismatch` is a phishing signal, never a silent block: the user decides.
 */
export type SenderAlignment = 'aligned' | 'subdomain' | 'mismatch' | 'unknown';

export interface OtpCandidateDTO {
  code: string;
  /** Short human-readable context around the code. */
  context: string;
  /** 0-100 deterministic confidence score. */
  confidence: number;
  source: 'subject' | 'text' | 'html';
}

export interface MagicLinkDTO {
  url: string;
  host: string;
  anchorText: string | null;
  confidence: number;
  source: 'html' | 'text';
  /** Magic links are never opened automatically. */
  requiresUserAction: true;
}

export type MailView = 'inbox' | 'archived' | 'all';

export interface MailAttachmentDTO {
  index: number;
  filename: string;
  mimeType: string;
  size: number;
  contentId: string | null;
  disposition: 'attachment' | 'inline';
}

export interface MailSummaryDTO {
  id: string;
  identityId: string;
  from: { address: string; name: string | null };
  to: string;
  subject: string;
  receivedAt: string;
  trust: TrustLevel;
  auth: AuthVerdicts;
  senderAlignment: SenderAlignment;
  otp: { code: string; confidence: number } | null;
  linkCount: number;
  /** Present on summaries delivered in realtime; list responses may omit it. */
  links?: MagicLinkDTO[];
  snippet: string;
  readAt: string | null;
  archivedAt: string | null;
  hasHtml: boolean;
  attachmentCount: number;
}

export interface MailDetailDTO extends MailSummaryDTO {
  replyTo: string | null;
  textBody: string;
  links: MagicLinkDTO[];
  attachments: MailAttachmentDTO[];
  size: number;
  rfcMessageId: string | null;
}

export interface MailRetentionSettingsDTO {
  /** Number of days to keep stored mail & R2 objects (`0` = keep forever). */
  retentionDays: number;
  lastPurgeAt: string | null;
  lastPurgeDeletedCount: number;
}

export interface MailRetentionPurgeResultDTO {
  retentionDays: number;
  cutoffIso: string | null;
  identitiesScanned: number;
  messagesDeleted: number;
  r2ObjectsDeleted: number;
}

export interface TraceSenderDTO {
  address: string;
  count: number;
  verifiedCount: number;
  firstSeenAt: string;
  lastSeenAt: string;
}

export type VaultItemKind = 'password' | 'passkey';

export interface VaultKdf {
  /** `Argon2id` is supported for client-side KDF descriptors (including Bitwarden sync); Worker never runs heavy KDFs. */
  name: 'PBKDF2-SHA256' | 'Argon2id';
  iterations: number;
  /** Base64-encoded random salt. */
  salt: string;
  /** Argon2id memory in MiB (e.g. 64). */
  memory?: number;
  /** Argon2id parallelism (e.g. 4). */
  parallelism?: number;
}

export type CryptoVersion = 'clv1:aes256gcm' | 'clv2:pq-hybrid';

export interface VaultBlobDTO {
  v: 1;
  alg: 'AES-256-GCM';
  /** Base64-encoded 12-byte IV. */
  iv: string;
  /** Base64-encoded AES-GCM ciphertext. */
  ciphertext: string;
  /** Optional AAD schema version (`1` = identity+item, `2` = account+identity+origin+item+cryptoVersion). */
  aadVersion?: 1 | 2;
  /** Crypto-agile versioned ciphertext envelope (`clv1:aes256gcm:aad2:<iv>.<ct>`). */
  envelope?: string;
}

/** Client-side plaintext shape. It must never be sent to the server. */
export interface VaultItemPlaintext {
  label: string;
  username: string;
  password: string;
  url?: string;
  notes?: string;
  totp?: string;
}

export interface VaultItemDTO {
  id: string;
  identityId: string;
  kind: VaultItemKind;
  blob: VaultBlobDTO;
  /** Monotonic canonical item revision across native and mobile sync APIs (`baseRevision`). */
  revision: number;
  /** True when a mobile Bitwarden-compatible edit advanced this item and native ciphertext awaits client reconciliation. */
  nativeStale?: boolean;
  /** True when this item also has a synchronized mobile cipher record. */
  bwSynced?: boolean;
  /** Present when `nativeStale` is true so an unlocked client with the bridge key can decrypt and reconcile locally. */
  syncCipher?: BwCipherDTO | null;
  createdAt: string;
  updatedAt: string;
}

export interface VaultSyncDeltaDTO {
  revision: number;
  items: VaultItemDTO[];
  deletedIds: string[];
  /** Phone-created mobile ciphers changed since `since` that do not yet have a native vault item. */
  pendingSyncCiphers?: Array<{ cipher: BwCipherDTO; revision: number }>;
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

export interface BitwardenStatusDTO {
  configured: boolean;
  email: string | null;
  kdf: 0 | 1;
  kdfIterations: number;
  kdfMemory: number | null;
  kdfParallelism: number | null;
  cipherCount: number;
  folderCount: number;
  revision: number;
  updatedAt: string | null;
  hasPrivateKey?: boolean;
  hasBridgeKey?: boolean;
}

export interface BitwardenKeyMaterialDTO {
  email: string;
  kdf: 0 | 1;
  kdfIterations: number;
  kdfMemory: number | null;
  kdfParallelism: number | null;
  key: string;
  privateKey: string | null;
  publicKey: string | null;
  cipherCount: number;
  folderCount: number;
  revision: number;
  bridgeKey: VaultBlobDTO | null;
}

export interface VaultKeyDTO {
  accountId?: string;
  kdf: VaultKdf;
  check: VaultBlobDTO;
  createdAt: string;
  bridgeKey?: VaultBlobDTO | null;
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

export type RealtimeEvent =
  | {
      type: 'mail.received';
      identityId: string;
      identityAlias: string;
      message: MailSummaryDTO;
    }
  | {
      type: 'mail.updated';
      identityId: string;
      message: MailSummaryDTO;
    }
  | {
      type: 'mail.deleted';
      identityId: string;
      messageId: string;
    }
  | { type: 'identity.updated'; identity: IdentityDTO }
  | { type: 'vault.changed'; revision: number; scope: 'clavis' | 'bitwarden'; itemId?: string }
  | {
      type: 'gateway.approval_requested';
      approvalId: string;
      agentName: string;
      service: string;
      scopeSummary: string;
      expiresAt: string;
    }
  | {
      type: 'gateway.approval_resolved';
      approvalId: string;
      status: 'approved' | 'refused' | 'expired';
    }
  | {
      type: 'gateway.activity';
      auditId: string;
      outcome: 'worked' | 'refused' | 'pending_approval';
      service: string;
      agentName: string;
      toolName: string;
    }
  | { type: 'ready'; at: string }
  | { type: 'pong'; at: string };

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

export interface SendingDkimCheck {
  /** Whether the DNS query completed cleanly. */
  checked: boolean;
  /** True when a Cloudflare Email Sending DKIM record exists at `cf-bounce._domainkey.<domain>`. */
  configured: boolean;
  /** Queried DKIM hostname (`cf-bounce._domainkey.<domain>`). */
  recordName: string;
  /** Matching TXT/CNAME record values found (if any). */
  records: string[];
  /** Non-blocking guidance when not yet configured or lookup failed. */
  hint: string | null;
}

export interface MxCheck {
  checked: boolean;
  cloudflare: boolean;
  records: string[];
  error: string | null;
  /** Non-blocking check for Cloudflare Email Sending DKIM (`cf-bounce._domainkey.<domain>`). */
  sendingDkim?: SendingDkimCheck;
}

export type CustomDomainSource = 'settings' | 'env';

export type CustomDomainStatusKind = 'unconfigured' | 'active' | 'pending';

export interface CustomDomainDnsCheckDTO {
  checked: boolean;
  resolves: boolean;
  records: string[];
  httpsReachable: boolean | null;
  clavisDetected: boolean | null;
  checkedAt: string;
  error: string | null;
}

export interface CustomDomainSettingsDTO {
  /** Effective bound custom app domain (e.g. `clavis.example.com`), or null. */
  customDomain: string | null;
  /** Full HTTPS origin of the bound custom domain, or null. */
  customOrigin: string | null;
  /** Where the effective custom domain was configured (`settings` vs deploy-time `env`). */
  source: CustomDomainSource | null;
  /** Deploy-time `APP_DOMAIN` / `CUSTOM_DOMAIN` Worker var if set, or null. */
  envDomain: string | null;
  /** Hostname serving the current request. */
  currentHost: string;
  /** Full origin serving the current request. */
  currentOrigin: string;
  /** True when the current request is arriving over `*.workers.dev`. */
  onWorkersDev: boolean;
  /** True when `customDomain` is configured and matches `currentHost`. */
  activeOnCurrentHost: boolean;
  /** High-level domain binding status (`unconfigured`, `active`, or `pending`). */
  status: CustomDomainStatusKind;
  /** Configured mail routing domain for `@domain` aliases (distinct from app custom domain). */
  mailDomain: string | null;
  /** Whether mail domain MX records point to Cloudflare Email Routing. */
  mailDomainMxOk: boolean;
  /** Copy-ready single-command deploy/bind command. */
  deployCommand: string;
  /** Latest DNS / HTTPS reachability verification snapshot, if run. */
  verification: CustomDomainDnsCheckDTO | null;
}

export interface OidcClientDTO {
  clientId: string;
  name: string;
  confidential: boolean;
  redirectUris: string[];
  allowedScopes: string[];
  identityId: string | null;
  createdAt: string;
  updatedAt: string;
}

export interface OidcClientCreatedDTO extends OidcClientDTO {
  /** Shown once upon creation for confidential clients; null for public PKCE clients. */
  clientSecret: string | null;
}

export interface OidcAuthorizeContextDTO {
  client: {
    clientId: string;
    name: string;
    confidential: boolean;
    defaultIdentityId: string | null;
  };
  redirectUri: string;
  redirectHost: string;
  scopes: string[];
  state: string | null;
  nonce: string | null;
  codeChallenge: string;
  codeChallengeMethod: 'S256';
  ownerEmail: string;
  identities: Array<{
    id: string;
    label: string;
    site: string;
    alias: string;
    status: AliasStatus;
  }>;
}

// ---------------------------------------------------------------- Cloudflare One-Click Domain & Mail Connect

export interface CloudflareZoneOptionDTO {
  id: string;
  name: string;
  accountId: string;
  accountName: string;
  emailRoutingEnabled: boolean;
}

export interface CloudflareWorkerOptionDTO {
  id: string;
  accountId: string;
}

export interface CloudflareDiscoverResponseDTO {
  zones: CloudflareZoneOptionDTO[];
  workers: CloudflareWorkerOptionDTO[];
  suggestedWorkerName: string;
}

export type CloudflareConnectStepName =
  | 'custom_domain'
  | 'email_routing'
  | 'email_catch_all'
  | 'email_sending'
  | 'clavis_settings';

export type CloudflareConnectStepStatus = 'ok' | 'skipped' | 'warning' | 'error';

export interface CloudflareConnectStepDTO {
  step: CloudflareConnectStepName;
  status: CloudflareConnectStepStatus;
  detail: string;
}

export interface CloudflareConnectResponseDTO {
  ok: boolean;
  customDomain: string;
  customOrigin: string;
  mailDomain: string;
  workerName: string;
  steps: CloudflareConnectStepDTO[];
}
