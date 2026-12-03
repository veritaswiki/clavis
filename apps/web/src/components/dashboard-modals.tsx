import type { FormEvent } from 'react';
import type { IdentityDTO, TraceSenderDTO, normalizeUserOrigin } from '@clavis/shared';
import { formatRelative } from '../lib/format';
import { useI18n } from '../lib/i18n';
import { Avatar, CopyButton } from './clavis-widgets';
import { ArrowRightIcon, MailIcon, PlusIcon } from './icons';
import { Modal } from './modal';
import { Badge, Button, Callout, EmptyState, Field, Input, Skeleton } from './ui';

export function CreateAliasModal({
  open,
  onClose,
  origin,
  onOriginChange,
  label,
  onLabelChange,
  parsedOrigin,
  domainDisplay,
  creating,
  onSubmit,
}: {
  open: boolean;
  onClose: () => void;
  origin: string;
  onOriginChange: (value: string) => void;
  label: string;
  onLabelChange: (value: string) => void;
  parsedOrigin: ReturnType<typeof normalizeUserOrigin>;
  domainDisplay: string;
  creating: boolean;
  onSubmit: (event: FormEvent) => void;
}) {
  const { t } = useI18n();
  return (
    <Modal
      open={open}
      onClose={onClose}
      title={t('dashModal.createTitle')}
      description={t('dashModal.createDesc')}
      footer={
        <>
          <Button variant="ghost" onClick={onClose}>
            {t('common.cancel')}
          </Button>
          <Button type="submit" form="create-alias-form" loading={creating}>
            <PlusIcon className="h-4 w-4" />
            {t('dashModal.createSubmit')}
          </Button>
        </>
      }
    >
      <form id="create-alias-form" className="space-y-4" onSubmit={onSubmit}>
        <Field
          label={t('dashModal.websiteLabel')}
          htmlFor="alias-origin"
          hint={
            parsedOrigin?.cleaned ? (
              <span>
                {t('dashModal.willBindPrefix')}
                <code className="font-mono text-fg-secondary">{parsedOrigin.origin}</code>
              </span>
            ) : (
              t('dashModal.websiteHint')
            )
          }
        >
          <Input
            id="alias-origin"
            value={origin}
            onChange={(event) => onOriginChange(event.target.value)}
            placeholder="github.com"
            autoFocus
            required
          />
        </Field>
        <Field
          label={t('dashModal.labelField')}
          htmlFor="alias-label"
          hint={
            parsedOrigin
              ? t('dashModal.labelHintSuggested', { label: parsedOrigin.suggestedLabel })
              : t('dashModal.labelHintDefault')
          }
        >
          <Input
            id="alias-label"
            value={label}
            onChange={(event) => onLabelChange(event.target.value)}
            placeholder={parsedOrigin?.suggestedLabel ?? 'GitHub'}
          />
        </Field>
        <Callout tone="info">
          {t('dashModal.previewPrefix')}
          <span className="font-mono">
            {(parsedOrigin?.site.split('.')[0] || 'github').toLowerCase()}.k7m4q9xz2a@
            {domainDisplay}
          </span>
          {t('dashModal.previewMid')}
          <span className="font-mono">
            {parsedOrigin?.origin ?? t('dashModal.previewFallbackOrigin')}
          </span>
          .
        </Callout>
      </form>
    </Modal>
  );
}

export function CreatedAliasModal({
  created,
  autoCopied,
  hasPairedDevice,
  onClose,
  onPairExtension,
}: {
  created: IdentityDTO | null;
  autoCopied: boolean;
  hasPairedDevice: boolean | null;
  onClose: () => void;
  onPairExtension: () => void;
}) {
  const { t } = useI18n();
  return (
    <Modal
      open={created !== null}
      onClose={onClose}
      title={t('dashModal.createdTitle')}
      description={
        autoCopied ? t('dashModal.createdDescCopied') : t('dashModal.createdDescManual')
      }
      footer={
        <>
          {hasPairedDevice === false ? (
            <Button variant="secondary" onClick={onPairExtension}>
              {t('dashModal.pairExtensionBtn')}
              <ArrowRightIcon className="h-4 w-4" />
            </Button>
          ) : null}
          <Button onClick={onClose}>{t('dashModal.doneBtn')}</Button>
        </>
      }
    >
      {created ? (
        <div className="space-y-4">
          <div className="flex items-center gap-3 rounded-xl border border-brass-300/20 bg-brass-300/[0.05] p-4">
            <Avatar name={created.site} />
            <div className="min-w-0">
              <div className="text-sm font-medium text-fg-primary">{created.label}</div>
              <div className="truncate text-xs text-fg-subtle">{created.origin}</div>
            </div>
          </div>
          <div className="rounded-xl border border-edge bg-surface-sunken p-4">
            <div className="flex items-center justify-between gap-2">
              <div className="text-[10px] uppercase tracking-[0.18em] text-fg-subtle">
                {t('dashModal.aliasHeading')}
              </div>
              <CopyButton value={created.alias} label={t('dashModal.copyAlias')} variant="secondary" />
            </div>
            <div className="mt-2 select-all break-all font-mono text-sm text-brass-200">
              {created.alias}
            </div>
          </div>
          {hasPairedDevice === false ? (
            <Callout tone="info" title={t('dashModal.oneTapTitle')}>
              {t('dashModal.oneTapBody', { site: created.site })}
            </Callout>
          ) : null}
        </div>
      ) : null}
    </Modal>
  );
}

export function TraceAliasModal({
  traceFor,
  trace,
  loading,
  onClose,
}: {
  traceFor: IdentityDTO | null;
  trace: TraceSenderDTO[] | null;
  loading: boolean;
  onClose: () => void;
}) {
  const { locale, t } = useI18n();
  return (
    <Modal
      open={traceFor !== null}
      onClose={onClose}
      title={
        traceFor ? t('dashModal.traceTitle', { label: traceFor.label }) : t('dashModal.traceTitleDefault')
      }
      description={t('dashModal.traceDesc')}
      width="max-w-2xl"
    >
      {loading ? (
        <div className="space-y-2">
          {[0, 1, 2].map((item) => (
            <Skeleton key={item} className="h-12 w-full" />
          ))}
        </div>
      ) : trace && trace.length > 0 ? (
        <div className="overflow-hidden rounded-xl border border-edge">
          <div className="grid grid-cols-[1fr_auto_auto] gap-3 border-b border-edge-subtle bg-surface-subtle px-3 py-2 text-[10px] uppercase tracking-wide text-fg-subtle">
            <span>{t('dashModal.traceColSender')}</span>
            <span>{t('dashModal.traceColMail')}</span>
            <span>{t('dashModal.traceColLastSeen')}</span>
          </div>
          {trace.map((sender) => (
            <div
              key={sender.address}
              className="grid grid-cols-[1fr_auto_auto] items-center gap-3 border-b border-edge-subtle px-3 py-2.5 last:border-0"
            >
              <div className="min-w-0">
                <div className="truncate font-mono text-xs text-fg-secondary">{sender.address}</div>
                <div className="mt-0.5 flex items-center gap-1.5">
                  <Badge tone={sender.verifiedCount === sender.count ? 'green' : 'amber'}>
                    {t('dashModal.traceVerifiedRatio', {
                      verified: sender.verifiedCount,
                      total: sender.count,
                    })}
                  </Badge>
                </div>
              </div>
              <span className="text-xs text-fg-muted tabular-nums">{sender.count}</span>
              <span className="text-[11px] text-fg-subtle">
                {formatRelative(sender.lastSeenAt, locale)}
              </span>
            </div>
          ))}
        </div>
      ) : (
        <EmptyState
          icon={<MailIcon className="h-5 w-5" />}
          title={t('dashModal.traceEmptyTitle')}
          description={t('dashModal.traceEmptyDesc')}
          className="py-10"
        />
      )}
    </Modal>
  );
}
