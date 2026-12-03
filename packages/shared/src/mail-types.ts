/** Inbound mail authentication, trust classification, OTP/link extraction, and retention contracts. */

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
