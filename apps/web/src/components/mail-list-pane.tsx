import type { MailSummaryDTO } from '@clavis/shared';
import { formatRelative } from '../lib/format';
import { useI18n } from '../lib/i18n';
import { TrustBadge } from './clavis-widgets';
import { CheckIcon, CopyIcon, LinkIcon, MailIcon, PaperclipIcon } from './icons';
import { Badge, Button, Card, EmptyState, Skeleton, cn } from './ui';

export function MailListPane({
  mobileView,
  loading,
  messages,
  selectedId,
  copiedOtpId,
  cursor,
  loadingMore,
  onSelectMessage,
  onQuickCopyOtp,
  onLoadMore,
}: {
  mobileView: 'list' | 'detail';
  loading: boolean;
  messages: ReadonlyArray<MailSummaryDTO>;
  selectedId: string | null;
  copiedOtpId: string | null;
  cursor: string | null;
  loadingMore: boolean;
  onSelectMessage: (message: MailSummaryDTO) => void;
  onQuickCopyOtp: (code: string, marker: string) => void;
  onLoadMore: () => void;
}) {
  const { locale, t } = useI18n();

  return (
    <Card
      className={cn(
        'overflow-hidden',
        mobileView === 'detail' ? 'hidden lg:block' : 'animate-slide-in-left lg:animate-none',
      )}
    >
      <div className="flex items-center justify-between border-b border-white/[0.06] px-4 py-3">
        <span className="text-xs font-medium text-mist-200">{t('mail.inboxHeading')}</span>
        <span className="text-[10px] uppercase tracking-wide text-mist-500 tabular-nums">
          {t('mail.loadedCount', { count: messages.length })}
        </span>
      </div>
      <div className="max-h-[640px] overflow-y-auto scrollbar-thin">
        {loading ? (
          <div className="space-y-2 p-3">
            {[0, 1, 2, 3].map((item) => (
              <Skeleton key={item} className="h-20 w-full" />
            ))}
          </div>
        ) : messages.length === 0 ? (
          <div className="p-4">
            <EmptyState
              icon={<MailIcon className="h-5 w-5" />}
              title={t('mail.inboxZeroTitle')}
              description={t('mail.inboxZeroDesc')}
              className="border-0 bg-transparent px-2 py-10"
            />
          </div>
        ) : (
          <>
            {messages.map((message) => {
              const isSelected = selectedId === message.id;
              const otpCopiedHere = copiedOtpId === `row-${message.id}`;
              return (
                <div
                  key={message.id}
                  className={cn(
                    'border-b border-white/[0.04] px-4 py-3 text-left transition-[background-color,box-shadow] duration-150 ease-[var(--ease-apple)] last:border-0',
                    isSelected
                      ? 'bg-brass-300/[0.08] shadow-[inset_2px_0_0_var(--color-brass-300)]'
                      : 'hover:bg-white/[0.035]',
                  )}
                >
                  <button
                    type="button"
                    onClick={() => onSelectMessage(message)}
                    className="block w-full rounded-md text-left focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-brass-300/60"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <div className="flex min-w-0 items-center gap-2">
                        <span
                          className={cn(
                            'h-1.5 w-1.5 shrink-0 rounded-full bg-brass-300 transition-[transform,opacity] duration-200 ease-[var(--ease-apple)]',
                            message.readAt ? 'scale-0 opacity-0' : 'scale-100 opacity-100',
                          )}
                          aria-hidden="true"
                        />
                        <span
                          className={cn(
                            'truncate text-xs',
                            message.readAt ? 'font-normal text-mist-300' : 'font-semibold text-mist-50',
                          )}
                        >
                          {message.from.name || message.from.address}
                        </span>
                      </div>
                      <span className="shrink-0 text-[10px] text-mist-500">
                        {formatRelative(message.receivedAt, locale)}
                      </span>
                    </div>
                    <div className="mt-1 truncate text-xs text-mist-300">{message.subject}</div>
                    <div className="mt-1 truncate text-[11px] text-mist-500">{message.snippet}</div>
                  </button>
                  <div className="mt-2 flex flex-wrap items-center gap-1.5">
                    <TrustBadge trust={message.trust} />
                    {message.otp ? (
                      <button
                        type="button"
                        onClick={() => onQuickCopyOtp(message.otp!.code, `row-${message.id}`)}
                        title={t('mail.clickToCopyOtp')}
                        className="interactive-lift inline-flex items-center gap-1 rounded-full border border-brass-300/30 bg-brass-300/12 px-2 py-0.5 font-mono text-[11px] font-medium text-brass-200 hover:border-brass-300/55"
                      >
                        {otpCopiedHere ? (
                          <CheckIcon className="animate-check-draw h-3 w-3 text-mint-400" />
                        ) : (
                          <CopyIcon className="h-3 w-3 opacity-75" />
                        )}
                        {otpCopiedHere ? t('common.copied') : message.otp.code}
                      </button>
                    ) : null}
                    {message.linkCount > 0 ? (
                      <Badge tone="blue">
                        <LinkIcon className="h-3 w-3" />
                        {message.linkCount}
                      </Badge>
                    ) : null}
                    {message.attachmentCount > 0 ? (
                      <Badge tone="neutral">
                        <PaperclipIcon className="h-3 w-3" />
                        {message.attachmentCount}
                      </Badge>
                    ) : null}
                  </div>
                </div>
              );
            })}
            {cursor ? (
              <div className="p-3">
                <Button
                  variant="secondary"
                  size="sm"
                  className="w-full"
                  onClick={onLoadMore}
                  loading={loadingMore}
                >
                  {t('mail.loadOlder')}
                </Button>
              </div>
            ) : null}
          </>
        )}
      </div>
    </Card>
  );
}
