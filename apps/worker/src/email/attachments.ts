import PostalMime, { type Attachment } from 'postal-mime';
import type { MailAttachmentDTO } from '@clavis/shared';

const MAX_ATTACHMENTS = 50;

/**
 * Strict safe MIME allowlist for sandboxed inline previews.
 * Never allows HTML, SVG, scripts, or active content inline.
 */
const SAFE_INLINE_PREVIEW_MIMES = new Set([
  'image/png',
  'image/jpeg',
  'image/gif',
  'image/webp',
  'text/plain',
  'application/pdf',
]);

export function sanitizeFilename(raw: string | null | undefined, index: number): string {
  const cleaned = (raw ?? '')
    .replace(/[\u0000-\u001f\u007f]/g, '')
    .replace(/[\\/]+/g, '_')
    .replace(/\s+/g, ' ')
    .trim()
    .slice(0, 180);
  if (!cleaned || cleaned === '.' || cleaned === '..') {
    return `attachment-${index + 1}`;
  }
  return cleaned;
}

export function normalizeMimeType(raw: string | null | undefined): string {
  const value = (raw ?? '').split(';')[0]?.trim().toLowerCase() ?? '';
  if (!value || !/^[a-z0-9.+-]+\/[a-z0-9.+-]+$/.test(value)) {
    return 'application/octet-stream';
  }
  return value;
}

export function isInlinePreviewableMime(mimeType: string): boolean {
  return SAFE_INLINE_PREVIEW_MIMES.has(normalizeMimeType(mimeType));
}

export function toAttachmentBytes(content: Attachment['content']): Uint8Array {
  if (content instanceof Uint8Array) return content;
  if (content instanceof ArrayBuffer) return new Uint8Array(content);
  if (typeof content === 'string') return new TextEncoder().encode(content);
  return new Uint8Array(0);
}

export function extractAttachmentMetadata(attachments: Attachment[] | undefined): MailAttachmentDTO[] {
  if (!Array.isArray(attachments) || attachments.length === 0) return [];
  return attachments.slice(0, MAX_ATTACHMENTS).map((att, index) => {
    const bytes = toAttachmentBytes(att.content);
    const disposition = att.disposition === 'inline' ? 'inline' : 'attachment';
    return {
      index,
      filename: sanitizeFilename(att.filename, index),
      mimeType: normalizeMimeType(att.mimeType),
      size: bytes.byteLength,
      contentId: att.contentId ? att.contentId.trim().slice(0, 200) : null,
      disposition,
    };
  });
}

export async function parseAttachmentsFromRawEmail(
  raw: ArrayBuffer,
): Promise<Array<{ meta: MailAttachmentDTO; content: Uint8Array }>> {
  const parsed = await PostalMime.parse(raw);
  const rawList = Array.isArray(parsed.attachments) ? parsed.attachments.slice(0, MAX_ATTACHMENTS) : [];
  return rawList.map((att, index) => {
    const content = toAttachmentBytes(att.content);
    const disposition = att.disposition === 'inline' ? 'inline' : 'attachment';
    return {
      meta: {
        index,
        filename: sanitizeFilename(att.filename, index),
        mimeType: normalizeMimeType(att.mimeType),
        size: content.byteLength,
        contentId: att.contentId ? att.contentId.trim().slice(0, 200) : null,
        disposition,
      },
      content,
    };
  });
}

export function buildContentDisposition(
  mode: 'attachment' | 'inline',
  filename: string,
): string {
  const asciiFallback = filename.replace(/[^\x20-\x7e]/g, '_').replace(/["\\]/g, '_');
  const encoded = encodeURIComponent(filename);
  return `${mode}; filename="${asciiFallback}"; filename*=UTF-8''${encoded}`;
}
