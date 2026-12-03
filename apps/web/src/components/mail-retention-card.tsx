import { useCallback, useEffect, useState, type FormEvent } from 'react';
import { errorMessage, type MailRetentionSettingsDTO } from '@clavis/shared';
import { api } from '../lib/api';
import { formatDateTime } from '../lib/format';
import { useI18n } from '../lib/i18n';
import { useToast } from '../lib/toast';
import { ClockIcon, TrashIcon } from './icons';
import { ConfirmModal } from './modal';
import { Badge, Button, Card, Select, Skeleton } from './ui';

const PRESET_DAYS = [0, 7, 30, 90, 180, 365] as const;

export function MailRetentionCard({ onAuditChange }: { onAuditChange?: () => void }) {
  const { locale, t } = useI18n();
  const toast = useToast();
  const [settings, setSettings] = useState<MailRetentionSettingsDTO | null>(null);
  const [days, setDays] = useState<number>(0);
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [purging, setPurging] = useState(false);
  const [confirmOpen, setConfirmOpen] = useState(false);

  const load = useCallback(async () => {
    try {
      const data = await api.getMailRetention();
      setSettings(data);
      setDays(data.retentionDays);
    } catch (error) {
      toast.push(errorMessage(error), 'error');
    } finally {
      setLoading(false);
    }
  }, [toast]);

  useEffect(() => {
    void load();
  }, [load]);

  const save = async (event: FormEvent) => {
    event.preventDefault();
    setSaving(true);
    try {
      const updated = await api.updateMailRetention(days);
      setSettings(updated);
      toast.push(t('retention.toastSaved'), 'success');
      onAuditChange?.();
    } catch (error) {
      toast.push(errorMessage(error), 'error');
    } finally {
      setSaving(false);
    }
  };

  const purgeNow = async () => {
    setPurging(true);
    try {
      const result = await api.purgeMailRetention();
      toast.push(
        t('retention.toastPurged', {
          messages: result.messagesDeleted,
          objects: result.r2ObjectsDeleted,
        }),
        'success',
      );
      setConfirmOpen(false);
      await load();
      onAuditChange?.();
    } catch (error) {
      toast.push(errorMessage(error), 'error');
    } finally {
      setPurging(false);
    }
  };

  return (
    <Card className="p-6">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <ClockIcon className="h-4 w-4 text-brass-300" />
          <h2 className="font-display text-xl text-fg-primary">{t('retention.title')}</h2>
        </div>
        <Badge tone={settings && settings.retentionDays > 0 ? 'brass' : 'neutral'}>
          {settings && settings.retentionDays > 0
            ? t('retention.badgeDays', { days: settings.retentionDays })
            : t('retention.badgeForever')}
        </Badge>
      </div>
      <p className="mt-1 text-xs leading-relaxed text-fg-subtle">{t('retention.desc')}</p>

      {loading ? (
        <div className="mt-4 space-y-2">
          <Skeleton className="h-9 w-full" />
        </div>
      ) : (
        <>
          <form className="mt-4 flex flex-wrap items-center gap-2 sm:flex-nowrap" onSubmit={save}>
            <div className="min-w-[180px] flex-1 sm:min-w-0">
              <Select
                value={String(days)}
                onChange={(e) => setDays(Number(e.target.value))}
                aria-label={t('retention.selectAria')}
              >
                {PRESET_DAYS.map((option) => (
                  <option key={option} value={String(option)}>
                    {option === 0
                      ? t('retention.optForever')
                      : t('retention.optDays', { days: option })}
                  </option>
                ))}
              </Select>
            </div>
            <div className="flex shrink-0 items-center gap-2">
              <Button
                type="submit"
                loading={saving}
                disabled={settings?.retentionDays === days}
              >
                {t('common.save')}
              </Button>
              <Button
                type="button"
                variant="secondary"
                disabled={!settings || settings.retentionDays <= 0}
                onClick={() => setConfirmOpen(true)}
              >
                <TrashIcon className="h-3.5 w-3.5" />
                {t('retention.purgeNowBtn')}
              </Button>
            </div>
          </form>

          {settings?.lastPurgeAt ? (
            <p className="mt-3 text-[11px] text-fg-subtle">
              {t('retention.lastPurge', {
                at: formatDateTime(settings.lastPurgeAt, locale),
                count: settings.lastPurgeDeletedCount,
              })}
            </p>
          ) : null}
        </>
      )}

      <ConfirmModal
        open={confirmOpen}
        onClose={() => setConfirmOpen(false)}
        onConfirm={() => void purgeNow()}
        title={t('retention.purgeModalTitle')}
        description={t('retention.purgeModalDesc', { days: settings?.retentionDays ?? 0 })}
        confirmLabel={t('retention.purgeConfirmBtn')}
        loading={purging}
      >
        <p className="text-xs leading-relaxed text-fg-muted">{t('retention.purgeModalNote')}</p>
      </ConfirmModal>
    </Card>
  );
}
