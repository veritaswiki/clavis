import { memo } from 'react';
import type { IdentityDTO } from '@clavis/shared/types';
import { formatCount, formatRelative } from '../lib/format';
import { useI18n } from '../lib/i18n';
import { Avatar, CopyButton, StatusPill } from './clavis-widgets';
import { BanIcon, MailIcon, PauseIcon, PlayIcon, SearchIcon } from './icons';
import { Button, Card } from './ui';

export const IdentityCard = memo(function IdentityCard({
  identity,
  busy,
  onOpenMail,
  onOpenTrace,
  onToggleStatus,
  onRequestRevoke,
}: {
  identity: IdentityDTO;
  busy: boolean;
  onOpenMail: (identity: IdentityDTO) => void;
  onOpenTrace: (identity: IdentityDTO) => void | Promise<void>;
  onToggleStatus: (identity: IdentityDTO) => void;
  onRequestRevoke: (identity: IdentityDTO) => void;
}) {
  const { locale, t } = useI18n();

  return (
    <Card className="cv-row group relative p-5 transition-colors duration-150 ease-[var(--ease-apple)] hover:border-edge-strong">
      <div className="flex items-start justify-between gap-3">
        <div className="flex min-w-0 items-center gap-3">
          <Avatar name={identity.site} />
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-2">
              <h3 className="truncate text-base font-semibold leading-[1.32] tracking-[-0.012em] text-fg-primary">
                {identity.label}
              </h3>
              <StatusPill status={identity.status} />
            </div>
            <a
              href={identity.origin}
              target="_blank"
              rel="noopener noreferrer"
              className="mt-0.5 block truncate text-xs text-fg-subtle transition-colors duration-150 hover:text-fg-secondary"
            >
              {identity.origin}
            </a>
          </div>
        </div>
      </div>

      <div className="mt-3.5 flex items-center gap-2 rounded-lg border border-edge bg-surface-sunken px-3 py-2 transition-colors duration-150 hover:border-edge-strong">
        <code className="min-w-0 flex-1 select-all font-mono text-[12px] text-brass-200 [overflow-wrap:anywhere]">
          {identity.alias}
        </code>
        <CopyButton
          value={identity.alias}
          label={t('common.copy')}
          toastLabel={t('dash.aliasToastLabel')}
        />
      </div>

      <div className="mt-3.5 grid grid-cols-3 gap-3 border-t border-edge-subtle pt-3 text-xs">
        <div className="min-w-0">
          <div className="text-[11px] text-fg-subtle">{t('dash.received')}</div>
          <div className="mt-0.5 font-medium text-fg-secondary tabular-nums">
            {formatCount(identity.messageCount, locale)}
          </div>
        </div>
        <div className="min-w-0">
          <div className="text-[11px] text-fg-subtle">{t('dash.lastMail')}</div>
          <div className="mt-0.5 truncate font-medium text-fg-secondary tabular-nums">
            {formatRelative(identity.lastReceivedAt, locale)}
          </div>
        </div>
        <div className="min-w-0">
          <div className="text-[11px] text-fg-subtle">{t('dash.vault')}</div>
          <div className="mt-0.5 font-medium text-fg-secondary tabular-nums">
            {identity.vaultItemCount}
          </div>
        </div>
      </div>

      <div className="mt-3 grid grid-cols-2 gap-1.5 border-t border-edge-subtle pt-3 sm:flex sm:flex-wrap sm:items-center">
        <Button
          type="button"
          variant="ghost"
          size="sm"
          className="min-h-[36px] justify-start px-2.5 sm:min-h-[32px] sm:justify-center sm:px-2"
          onClick={() => onOpenMail(identity)}
        >
          <MailIcon className="h-3.5 w-3.5" />
          {t('dash.actionMail')}
        </Button>
        <Button
          type="button"
          variant="ghost"
          size="sm"
          className="min-h-[36px] justify-start px-2.5 sm:min-h-[32px] sm:justify-center sm:px-2"
          onClick={() => onOpenTrace(identity)}
        >
          <SearchIcon className="h-3.5 w-3.5" />
          {t('dash.actionTrace')}
        </Button>
        {identity.status !== 'revoked' ? (
          <Button
            type="button"
            variant="ghost"
            size="sm"
            className="min-h-[36px] justify-start px-2.5 sm:min-h-[32px] sm:justify-center sm:px-2"
            onClick={() => onToggleStatus(identity)}
            disabled={busy}
          >
            {identity.status === 'active' ? (
              <PauseIcon className="h-3.5 w-3.5" />
            ) : (
              <PlayIcon className="h-3.5 w-3.5" />
            )}
            {identity.status === 'active' ? t('dash.actionPause') : t('dash.actionResume')}
          </Button>
        ) : null}
        {identity.status !== 'revoked' ? (
          <Button
            type="button"
            variant="ghost"
            size="sm"
            className="min-h-[36px] justify-start px-2.5 text-fg-subtle hover:bg-coral-500/10 hover:text-coral-300 sm:ml-auto sm:min-h-[32px] sm:justify-center sm:px-2"
            onClick={() => onRequestRevoke(identity)}
          >
            <BanIcon className="h-3.5 w-3.5" />
            {t('common.revoke')}
          </Button>
        ) : (
          <span className="col-span-2 text-right font-mono text-[10px] uppercase tracking-wide text-coral-300 sm:col-span-1 sm:ml-auto">
            {t('dash.permDisabled')}
          </span>
        )}
      </div>
    </Card>
  );
});
