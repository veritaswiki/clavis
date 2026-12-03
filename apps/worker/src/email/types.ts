import type {
  AuthVerdicts,
  MagicLinkDTO,
  MailAttachmentDTO,
  SenderAlignment,
  TrustLevel,
} from '@clavis/shared';

export interface InboundMailRecord {
  id: string;
  identityId: string;
  messageIdHash: string;
  rfcMessageId: string | null;
  fromAddress: string;
  fromName: string | null;
  replyTo: string | null;
  toAddress: string;
  subject: string;
  receivedAt: string;
  auth: AuthVerdicts;
  trust: TrustLevel;
  senderAlignment: SenderAlignment;
  otpCode: string | null;
  otpConfidence: number | null;
  links: MagicLinkDTO[];
  attachments: MailAttachmentDTO[];
  r2Key: string;
  imagesKey: string | null;
  size: number;
  snippet: string;
  hasHtml: boolean;
  textBody: string;
}
