import { memo } from 'react';
import { formatRelative } from '../lib/format';
import { useI18n } from '../lib/i18n';
import { Link } from '../lib/router';
import type { DecryptedVaultItem } from '../lib/vault-sync';
import { Avatar, CopyButton } from './clavis-widgets';
import { EyeIcon, EyeOffIcon, TrashIcon } from './icons';
import { Badge, Button, Card, buttonClass, cn } from './ui';

export const VaultItemRow = memo(function VaultItemRow({
  entry,
  isRevealed,
  onToggleReveal,
  onEdit,
  onDelete,
}: {
  entry: DecryptedVaultItem;
  isRevealed: boolean;
  onToggleReveal: (id: string) => void;
  onEdit: (entry: DecryptedVaultItem) => void;
  onDelete: (entry: DecryptedVaultItem) => void;
}) {
  const { locale, t } = useI18n();
  return (
    <Card className="cv-row p-4 transition-[border-color,box-shadow] duration-150 ease-[var(--ease-apple)] hover:border-edge-strong">
      <div className="flex flex-col gap-3 sm:flex-row sm:items-center">
        <Avatar name={entry.identity.site} />
        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-center gap-2">
            <span className="font-medium text-fg-primary">
              {entry.plaintext?.label ??
                (entry.item.nativeStale
                  ? t('vaultRow.reconcileNeeded')
                  : t('vaultRow.undecryptable'))}
            </span>
            <Badge tone="neutral">
              <span className="font-mono">{entry.identity.site}</span>
            </Badge>
            {entry.error ? (
              <Badge tone={entry.item.nativeStale ? 'amber' : 'red'}>
                {entry.item.nativeStale ? t('vaultRow.bridgeRequired') : t('vaultRow.decryptError')}
              </Badge>
            ) : null}
          </div>
          <div className="mt-1 flex flex-wrap items-center gap-x-3 gap-y-1 text-xs text-fg-subtle">
            {entry.error ? (
              <span className="text-amber-300/90">{entry.error}</span>
            ) : (
              <span className="font-mono text-fg-muted">
                {entry.plaintext?.username || t('vaultRow.noUsername')}
              </span>
            )}
            {entry.plaintext?.url ? (
              <a
                href={entry.plaintext.url}
                target="_blank"
                rel="noopener noreferrer"
                className="truncate transition-colors duration-150 hover:text-fg-secondary"
              >
                {entry.plaintext.url}
              </a>
            ) : null}
            <span className="text-fg-subtle">
              {t('vaultRow.updated', { time: formatRelative(entry.item.updatedAt, locale) })}
            </span>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-1.5">
          {entry.plaintext ? (
            <>
              {entry.plaintext.username ? (
                <CopyButton
                  value={entry.plaintext.username}
                  label={t('vaultRow.username')}
                  toastLabel={t('vaultRow.username')}
                  variant="ghost"
                />
              ) : null}
              <div className="flex items-center gap-1 rounded-lg border border-edge bg-surface-sunken px-2 py-1">
                <code className="max-w-[160px] truncate font-mono text-xs text-fg-secondary">
                  {isRevealed ? entry.plaintext.password : '••••••••••••'}
                </code>
                <button
                  type="button"
                  onClick={() => onToggleReveal(entry.item.id)}
                  className="rounded p-1 text-fg-subtle transition-[color,transform] duration-150 hover:text-fg-primary active:scale-90"
                  aria-label={
                    isRevealed ? t('vaultRow.hidePasswordAria') : t('vaultRow.revealPasswordAria')
                  }
                  aria-pressed={isRevealed}
                >
                  <span className="relative block h-3.5 w-3.5">
                    <EyeIcon
                      className={cn(
                        'absolute inset-0 h-3.5 w-3.5 transition-[opacity,transform] duration-150',
                        isRevealed ? 'scale-75 opacity-0' : 'scale-100 opacity-100',
                      )}
                    />
                    <EyeOffIcon
                      className={cn(
                        'absolute inset-0 h-3.5 w-3.5 transition-[opacity,transform] duration-150',
                        isRevealed ? 'scale-100 opacity-100' : 'scale-75 opacity-0',
                      )}
                    />
                  </span>
                </button>
              </div>
              <CopyButton
                value={entry.plaintext.password}
                label={t('vaultRow.password')}
                toastLabel={t('vaultRow.password')}
                variant="secondary"
                sensitive
              />
              <Button type="button" variant="ghost" size="sm" onClick={() => onEdit(entry)}>
                {t('vaultRow.edit')}
              </Button>
            </>
          ) : entry.item.nativeStale ? (
            <Link to="/settings" className={buttonClass('secondary', 'sm')}>
              {t('nav.settings')}
            </Link>
          ) : null}
          <Button
            type="button"
            variant="ghost"
            size="sm"
            onClick={() => onDelete(entry)}
            className="text-fg-subtle hover:bg-coral-500/10 hover:text-coral-300"
            aria-label={t('vaultRow.deleteAria', {
              label: entry.plaintext?.label ?? t('vaultRow.credentialFallback'),
            })}
          >
            <TrashIcon className="h-3.5 w-3.5" />
          </Button>
        </div>
      </div>
    </Card>
  );
});
