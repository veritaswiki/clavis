import { useState } from 'react';
import {
  isSuspiciousSender,
  type MailAttachmentDTO,
  type MailDetailDTO,
  type MailSummaryDTO,
} from '@clavis/shared';
import { api } from '../lib/api';
import { formatBytes, formatDateTime, truncate } from '../lib/format';
import { useI18n } from '../lib/i18n';
import { useCopyFeedback } from '../lib/use-copy-feedback';
import {
  ArchiveIcon,
  ArrowUpRightIcon,
  CheckIcon,
  ChevronLeftIcon,
  CopyIcon,
  DownloadIcon,
  EyeIcon,
  LinkIcon,
  MailIcon,
  PaperclipIcon,
  ShieldAlertIcon,
  ShieldIcon,
  TrashIcon,
} from './icons';
import { AuthBadge, TrustBadge } from './clavis-widgets';
import { Badge, Button, Callout, Card, EmptyState, Skeleton, buttonClass, cn } from './ui';

export interface MailBody {
  html: string | null;
  text: string;
  imagesBlocked: boolean;
}

const PREVIEWABLE_IMAGE_MIMES = new Set(['image/png', 'image/jpeg', 'image/gif', 'image/webp']);
const PREVIEWABLE_MIMES = new Set([...PREVIEWABLE_IMAGE_MIMES, 'text/plain', 'application/pdf']);

interface MailDetailPaneProps {
  identityId: string;
  mobileView: 'list' | 'detail';
  onBackToList: () => void;
  selected: MailSummaryDTO | null;
  detail: MailDetailDTO | null;
  detailLoading: boolean;
  body: MailBody | null;
  bodyUrl: string | null;
  images: boolean;
  loadingImages: boolean;
  onLoadImages: () => void;
  archiving: boolean;
  onToggleArchive: (archived: boolean) => void;
  onRequestDelete: () => void;
}

export function MailDetailPane({
  identityId,
  mobileView,
  onBackToList,
  selected,
  detail,
  detailLoading,
  body,
  bodyUrl,
  images,
  loadingImages,
  onLoadImages,
  archiving,
  onToggleArchive,
  onRequestDelete,
}: MailDetailPaneProps) {
  const { locale, t } = useI18n();
  const { isCopied, copy } = useCopyFeedback(1500);
  const [previewAttachment, setPreviewAttachment] = useState<MailAttachmentDTO | null>(null);
  const isArchived = Boolean(detail?.archivedAt ?? selected?.archivedAt);

  return (
    <Card
      className={cn(
        'min-h-[480px] overflow-hidden',
        mobileView === 'list' ? 'hidden lg:block' : 'animate-slide-in-right lg:animate-none',
      )}
    >
      {mobileView === 'detail' ? (
        <div className="flex items-center border-b border-edge-subtle px-4 py-2.5 lg:hidden">
          <Button type="button" variant="ghost" size="sm" className="-ml-1.5" onClick={onBackToList}>
            <ChevronLeftIcon className="h-4 w-4" />
            {t('mail.backToInbox')}
          </Button>
        </div>
      ) : null}
      {!selected ? (
        <div className="flex h-full min-h-[480px] items-center justify-center p-6">
          <EmptyState
            icon={<MailIcon className="h-5 w-5" />}
            title={t('mail.selectMessageTitle')}
            description={t('mail.selectMessageDesc')}
            className="border-0 bg-transparent"
          />
        </div>
      ) : detailLoading ? (
        <div className="space-y-4 p-6">
          <Skeleton className="h-6 w-2/3" />
          <Skeleton className="h-4 w-1/2" />
          <Skeleton className="h-24 w-full" />
          <Skeleton className="h-64 w-full" />
        </div>
      ) : detail ? (
        <div key={detail.id} className="animate-panel-swap">
          <div className="border-b border-edge-subtle px-5 py-4">
            <div className="flex flex-wrap items-start justify-between gap-3">
              <div className="min-w-0">
                <h2 className="font-display text-2xl leading-tight text-fg-primary">
                  {detail.subject}
                </h2>
                <div className="mt-2 flex flex-wrap items-center gap-x-2 gap-y-1 text-xs text-fg-muted">
                  <span className="text-fg-secondary">{detail.from.name || detail.from.address}</span>
                  <span className="font-mono text-fg-subtle">&lt;{detail.from.address}&gt;</span>
                  <span className="text-fg-subtle">{t('mail.toRecipient', { to: detail.to })}</span>
                </div>
              </div>
              <div className="flex flex-wrap items-center gap-1.5">
                <TrustBadge trust={detail.trust} />
                <Button
                  type="button"
                  variant="secondary"
                  size="sm"
                  loading={archiving}
                  onClick={() => onToggleArchive(!isArchived)}
                >
                  <ArchiveIcon className="h-3.5 w-3.5" />
                  {isArchived ? t('mail.unarchiveBtn') : t('mail.archiveBtn')}
                </Button>
                <Button
                  type="button"
                  variant="danger"
                  size="sm"
                  onClick={onRequestDelete}
                  aria-label={t('mail.deleteBtn')}
                >
                  <TrashIcon className="h-3.5 w-3.5" />
                  {t('common.delete')}
                </Button>
                <a
                  href={api.rawMailUrl(detail.id, identityId)}
                  className={buttonClass('secondary', 'sm')}
                  download
                >
                  <DownloadIcon className="h-3.5 w-3.5" />
                  .eml
                </a>
              </div>
            </div>
            <div className="mt-3 flex flex-wrap items-center gap-1.5">
              <AuthBadge method="spf" verdict={detail.auth.spf} />
              <AuthBadge method="dkim" verdict={detail.auth.dkim} />
              <AuthBadge method="dmarc" verdict={detail.auth.dmarc} />
              {isArchived ? <Badge tone="neutral">{t('mail.archivedBadge')}</Badge> : null}
              <span className="mx-1 h-3 w-px bg-surface-active" />
              <span className="text-[11px] text-fg-subtle">
                {formatDateTime(detail.receivedAt, locale)} · {formatBytes(detail.size)}
              </span>
              {detail.auth.untrustedHeaderCount > 0 ? (
                <Badge tone="red">
                  {detail.auth.untrustedHeaderCount === 1
                    ? t('mail.forgedHeadersOne')
                    : t('mail.forgedHeadersMany', { count: detail.auth.untrustedHeaderCount })}
                </Badge>
              ) : null}
            </div>
          </div>

          {isSuspiciousSender(detail.trust, detail.senderAlignment) ? (
            <div className="px-5 pt-4">
              <Callout tone="warning" title={t('mail.senderWarningTitle')}>
                <div className="flex items-start gap-2">
                  <ShieldAlertIcon className="mt-0.5 h-4 w-4 shrink-0" />
                  <div>
                    {detail.senderAlignment === 'mismatch'
                      ? t('mail.senderMismatch', { from: detail.from.address })
                      : t('mail.senderUnverified')}
                  </div>
                </div>
              </Callout>
            </div>
          ) : null}

          <div className="space-y-4 px-5 py-5">
            {detail.otp ? (
              <button
                type="button"
                onClick={() =>
                  void copy(detail.otp!.code, {
                    key: `detail-${detail.id}`,
                    sensitive: true,
                    toastMessage: t('mail.toastOtpCopied'),
                  })
                }
                className="interactive-lift w-full rounded-xl border border-brass-300/25 bg-brass-300/[0.06] p-4 text-left hover:border-brass-300/45"
              >
                <div className="flex flex-wrap items-center justify-between gap-3">
                  <div>
                    <div className="text-[10px] uppercase tracking-[0.18em] text-brass-400">
                      {t('mail.otpLabel')}
                    </div>
                    <div className="mt-1 font-mono text-3xl tracking-[0.18em] text-brass-100 tabular-nums">
                      {detail.otp.code}
                    </div>
                    <div className="mt-1 text-[11px] text-fg-subtle">
                      {t('mail.otpConfidence', { confidence: detail.otp.confidence })}
                    </div>
                  </div>
                  <span className={buttonClass('secondary', 'sm')}>
                    {isCopied(`detail-${detail.id}`) ? (
                      <>
                        <CheckIcon className="animate-check-draw h-3.5 w-3.5 text-mint-400" />
                        {t('common.copied')}
                      </>
                    ) : (
                      <>
                        <CopyIcon className="h-3.5 w-3.5" />
                        {t('mail.copyCode')}
                      </>
                    )}
                  </span>
                </div>
              </button>
            ) : null}

            {detail.links.length > 0 ? (
              <div className="rounded-xl border border-sky-400/20 bg-sky-400/[0.04] p-4">
                <div className="mb-3 flex items-center gap-2 text-xs font-medium text-sky-200">
                  <LinkIcon className="h-4 w-4" />
                  {t('mail.magicLinksHeading')}
                </div>
                <div className="space-y-2">
                  {detail.links.map((link) => (
                    <div
                      key={link.url}
                      className="flex flex-col gap-2 rounded-lg border border-edge bg-surface-sunken p-2.5 sm:flex-row sm:items-center"
                    >
                      <div className="min-w-0 flex-1">
                        <div className="truncate text-xs text-fg-secondary">
                          {link.anchorText || link.host}
                        </div>
                        <div className="truncate font-mono text-[10px] text-fg-subtle">
                          {truncate(link.url, 110)}
                        </div>
                      </div>
                      <a
                        href={link.url}
                        target="_blank"
                        rel="noopener noreferrer nofollow"
                        className={buttonClass('secondary', 'sm', 'shrink-0')}
                      >
                        {t('common.open')}
                        <ArrowUpRightIcon className="h-3.5 w-3.5" />
                      </a>
                    </div>
                  ))}
                </div>
                <p className="mt-2 text-[11px] leading-relaxed text-fg-subtle">
                  {t('mail.magicLinksDisclaimer')}
                </p>
              </div>
            ) : null}

            {detail.attachments && detail.attachments.length > 0 ? (
              <div className="rounded-xl border border-edge bg-surface-subtle p-4">
                <div className="mb-3 flex items-center justify-between gap-2">
                  <div className="flex items-center gap-2 text-xs font-medium text-fg-secondary">
                    <PaperclipIcon className="h-4 w-4 text-brass-300" />
                    {t('mail.attachmentsHeading', { count: detail.attachments.length })}
                  </div>
                  <span className="text-[10px] text-fg-subtle">{t('mail.attachmentsHint')}</span>
                </div>
                <div className="space-y-2">
                  {detail.attachments.map((att) => {
                    const canPreview = PREVIEWABLE_MIMES.has(att.mimeType);
                    const isPreviewOpen = previewAttachment?.index === att.index;
                    return (
                      <div
                        key={att.index}
                        className="rounded-lg border border-edge bg-surface-sunken p-2.5"
                      >
                        <div className="flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between">
                          <div className="min-w-0 flex-1">
                            <div className="truncate text-xs font-medium text-fg-secondary">
                              {att.filename}
                            </div>
                            <div className="mt-0.5 flex flex-wrap items-center gap-2 text-[10px] text-fg-subtle">
                              <span className="font-mono">{att.mimeType}</span>
                              <span>· {formatBytes(att.size)}</span>
                            </div>
                          </div>
                          <div className="flex shrink-0 items-center gap-1.5">
                            {canPreview ? (
                              <Button
                                type="button"
                                variant="ghost"
                                size="sm"
                                onClick={() =>
                                  setPreviewAttachment(isPreviewOpen ? null : att)
                                }
                              >
                                <EyeIcon className="h-3.5 w-3.5" />
                                {isPreviewOpen ? t('mail.hidePreview') : t('mail.previewBtn')}
                              </Button>
                            ) : null}
                            <a
                              href={api.mailAttachmentUrl(detail.id, identityId, att.index, false)}
                              download={att.filename}
                              className={buttonClass('secondary', 'sm')}
                            >
                              <DownloadIcon className="h-3.5 w-3.5" />
                              {t('mail.downloadBtn')}
                            </a>
                          </div>
                        </div>
                        {isPreviewOpen ? (
                          <div className="mt-3 overflow-hidden rounded-lg border border-edge bg-surface-sunken p-2">
                            {PREVIEWABLE_IMAGE_MIMES.has(att.mimeType) ? (
                              <img
                                src={api.mailAttachmentUrl(detail.id, identityId, att.index, true)}
                                alt={att.filename}
                                className="max-h-72 w-auto rounded object-contain"
                              />
                            ) : (
                              <iframe
                                title={att.filename}
                                src={api.mailAttachmentUrl(detail.id, identityId, att.index, true)}
                                sandbox=""
                                referrerPolicy="no-referrer"
                                className="h-72 w-full rounded border-0 bg-white"
                              />
                            )}
                          </div>
                        ) : null}
                      </div>
                    );
                  })}
                </div>
              </div>
            ) : null}

            <div className="overflow-hidden rounded-xl border border-edge bg-white">
              <div className="flex flex-wrap items-center justify-between gap-2 border-b border-black/10 bg-[#f3f2ee] px-3 py-2">
                <div className="flex items-center gap-2 text-[10px] uppercase tracking-wide text-[#6b6a66]">
                  <ShieldIcon className="h-3.5 w-3.5" />
                  {t('mail.sandboxedHeader')}
                </div>
                {detail.hasHtml ? (
                  images ? (
                    <Badge tone="green">{t('mail.remoteImagesLoaded')}</Badge>
                  ) : (
                    <button
                      type="button"
                      onClick={onLoadImages}
                      disabled={loadingImages}
                      className="inline-flex items-center gap-1 text-[11px] text-[#55534e] underline decoration-black/20 underline-offset-2 transition-colors hover:text-black disabled:opacity-50"
                    >
                      <EyeIcon className="h-3.5 w-3.5" />
                      {loadingImages ? t('mail.loadingImages') : t('mail.loadRemoteImages')}
                    </button>
                  )
                ) : null}
              </div>
              {body?.html && bodyUrl ? (
                <iframe
                  title={t('mail.iframeTitle')}
                  src={bodyUrl}
                  sandbox=""
                  referrerPolicy="no-referrer"
                  className="h-[520px] w-full border-0 bg-white"
                />
              ) : (
                <pre className="max-h-[520px] overflow-auto whitespace-pre-wrap p-5 font-sans text-sm leading-relaxed text-[#24231f]">
                  {body?.text || detail.textBody || t('mail.noBodyContent')}
                </pre>
              )}
            </div>
          </div>
        </div>
      ) : null}
    </Card>
  );
}
