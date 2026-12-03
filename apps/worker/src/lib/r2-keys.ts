/**
 * Canonical R2 object key builders for `MAIL_BUCKET`.
 * Single source of truth across inbound email storage, IdentityDO deletion/purge,
 * mail read routes, and Bitwarden encrypted attachment storage.
 */

export interface MailR2Keys {
  raw: string;
  html: string;
  imagesHtml: string;
}

export function mailR2Keys(identityId: string, messageId: string): MailR2Keys {
  const base = `mail/${identityId}/${messageId}`;
  return {
    raw: `${base}.eml`,
    html: `${base}.html`,
    imagesHtml: `${base}.images.html`,
  };
}

export function bwAttachmentR2Key(cipherId: string, attachmentId: string): string {
  return `bw-attachments/${cipherId}/${attachmentId}`;
}
