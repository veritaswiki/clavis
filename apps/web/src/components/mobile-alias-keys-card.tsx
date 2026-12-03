import { useCallback, useEffect, useState, type FormEvent } from 'react';
import { errorMessage, type AliasKeyCreatedDTO, type AliasKeyDTO } from '@clavis/shared';
import { api } from '../lib/api';
import { formatDateTime } from '../lib/format';
import { useI18n } from '../lib/i18n';
import { useToast } from '../lib/toast';
import { CopyButton } from './clavis-widgets';
import { KeyIcon, PlusIcon, TrashIcon } from './icons';
import { ConfirmModal } from './modal';
import { Badge, Button, Callout, Card, Input } from './ui';

export function MobileAliasKeysCard({ onAuditChange }: { onAuditChange: () => void }) {
  const { locale, t } = useI18n();
  const toast = useToast();
  const serverOrigin = window.location.origin;

  const [aliasKeys, setAliasKeys] = useState<AliasKeyDTO[]>([]);
  const [newKeyLabel, setNewKeyLabel] = useState('');
  const [createdKey, setCreatedKey] = useState<AliasKeyCreatedDTO | null>(null);
  const [creatingKey, setCreatingKey] = useState(false);
  const [revokeTarget, setRevokeTarget] = useState<AliasKeyDTO | null>(null);
  const [revoking, setRevoking] = useState(false);

  const load = useCallback(async () => {
    try {
      const keys = await api.listAliasKeys();
      setAliasKeys(keys.items);
    } catch {
      // Degrade gracefully when offline.
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  const handleCreateAliasKey = async (event: FormEvent) => {
    event.preventDefault();
    const label = newKeyLabel.trim();
    if (!label) return;
    setCreatingKey(true);
    try {
      const created = await api.createAliasKey(label);
      setCreatedKey(created);
      setAliasKeys((prev) => [created, ...prev]);
      setNewKeyLabel('');
      onAuditChange();
      toast.push(t('aliasKey.toastCreated'), 'success');
    } catch (error) {
      toast.push(errorMessage(error), 'error');
    } finally {
      setCreatingKey(false);
    }
  };

  const confirmRevokeAliasKey = async () => {
    if (!revokeTarget) return;
    setRevoking(true);
    try {
      await api.revokeAliasKey(revokeTarget.id);
      setAliasKeys((prev) => prev.filter((item) => item.id !== revokeTarget.id));
      if (createdKey?.id === revokeTarget.id) setCreatedKey(null);
      setRevokeTarget(null);
      onAuditChange();
      toast.push(t('aliasKey.toastRevoked'), 'success');
    } catch (error) {
      toast.push(errorMessage(error), 'error');
    } finally {
      setRevoking(false);
    }
  };

  return (
    <>
      <Card className="p-6">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <KeyIcon className="h-4 w-4 text-brass-300" />
            <h2 className="font-display text-xl text-fg-primary">{t('aliasKey.title')}</h2>
          </div>
          <Badge tone="neutral">{t('aliasKey.badge')}</Badge>
        </div>
        <p className="mt-1 text-xs leading-relaxed text-fg-subtle">
          {t('aliasKey.descPrefix')}
          <code className="font-mono text-fg-secondary">alias_gen</code>
          {t('aliasKey.descMid')}
          <span className="font-mono text-fg-secondary">{serverOrigin}</span>
          {t('aliasKey.descSuffix')}
        </p>

        <form className="mt-4 flex flex-wrap items-center gap-2 sm:flex-nowrap" onSubmit={handleCreateAliasKey}>
          <Input
            value={newKeyLabel}
            onChange={(event) => setNewKeyLabel(event.target.value)}
            placeholder={t('aliasKey.placeholder')}
            aria-label={t('aliasKey.labelAria')}
            className="min-w-[180px] flex-1 sm:min-w-0"
          />
          <Button type="submit" loading={creatingKey} disabled={!newKeyLabel.trim()} className="shrink-0">
            <PlusIcon className="h-3.5 w-3.5" />
            {t('aliasKey.createBtn')}
          </Button>
        </form>

        {createdKey ? (
          <div className="animate-panel-swap mt-4">
            <Callout tone="warning" title={t('aliasKey.copyOnceTitle')}>
              <div className="mt-2 flex flex-wrap items-center justify-between gap-2 rounded border border-edge bg-surface-sunken px-2.5 py-2">
                <code className="break-all font-mono text-[11px] text-brass-200">
                  {createdKey.token}
                </code>
                <CopyButton
                  value={createdKey.token}
                  label={t('aliasKey.copyKey')}
                  toastLabel={t('aliasKey.keyToast')}
                  sensitive
                />
              </div>
            </Callout>
          </div>
        ) : null}

        {aliasKeys.length > 0 ? (
          <div className="mt-4 divide-y divide-edge-subtle rounded-lg border border-edge-subtle">
            {aliasKeys.map((item) => (
              <div key={item.id} className="flex items-center justify-between gap-3 px-3 py-2.5">
                <div className="min-w-0">
                  <div className="flex items-center gap-2">
                    <span className="truncate text-xs text-fg-secondary">{item.label}</span>
                    <Badge tone="neutral">{item.scope}</Badge>
                  </div>
                  <div className="mt-0.5 text-[10px] text-fg-subtle">
                    {item.lastUsedAt
                      ? t('aliasKey.metaUsed', {
                          created: formatDateTime(item.createdAt, locale),
                          lastUsed: formatDateTime(item.lastUsedAt, locale),
                        })
                      : t('aliasKey.metaNever', {
                          created: formatDateTime(item.createdAt, locale),
                        })}
                  </div>
                </div>
                <Button
                  type="button"
                  variant="ghost"
                  size="sm"
                  onClick={() => setRevokeTarget(item)}
                  aria-label={t('aliasKey.revokeAria', { label: item.label })}
                  className="text-fg-subtle hover:bg-coral-500/10 hover:text-coral-300"
                >
                  <TrashIcon className="h-3.5 w-3.5" />
                </Button>
              </div>
            ))}
          </div>
        ) : null}
      </Card>

      <ConfirmModal
        open={revokeTarget !== null}
        onClose={() => setRevokeTarget(null)}
        onConfirm={confirmRevokeAliasKey}
        title={t('aliasKey.revokeModalTitle')}
        description={t('aliasKey.revokeModalDesc')}
        confirmLabel={t('aliasKey.revokeConfirm')}
        loading={revoking}
      >
        {revokeTarget ? (
          <div className="rounded-lg border border-edge bg-surface-sunken p-3 text-xs">
            <div className="font-medium text-fg-primary">{revokeTarget.label}</div>
            <div className="mt-1 text-fg-subtle">
              {t('aliasKey.createdAt', { created: formatDateTime(revokeTarget.createdAt, locale) })}
            </div>
          </div>
        ) : null}
      </ConfirmModal>
    </>
  );
}
