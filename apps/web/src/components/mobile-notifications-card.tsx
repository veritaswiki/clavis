import { useCallback, useEffect, useState } from 'react';
import {
  base64UrlToBytes,
  errorMessage,
  type OtpForwardingSettingsDTO,
  type PushSubscriptionSummaryDTO,
} from '@clavis/shared';
import { api } from '../lib/api';
import { formatDateTime } from '../lib/format';
import { useI18n } from '../lib/i18n';
import { useToast } from '../lib/toast';
import { MailIcon, ShieldIcon, TrashIcon } from './icons';
import { Badge, Button, Card, Field, Input } from './ui';

export function MobileNotificationsCard({ onAuditChange }: { onAuditChange: () => void }) {
  const { locale, t } = useI18n();
  const toast = useToast();

  const [otpForward, setOtpForward] = useState<OtpForwardingSettingsDTO>({
    enabled: false,
    destination: null,
  });
  const [forwardDest, setForwardDest] = useState('');
  const [savingForward, setSavingForward] = useState(false);
  const [pushSubs, setPushSubs] = useState<PushSubscriptionSummaryDTO[]>([]);
  const [vapidPublicKey, setVapidPublicKey] = useState<string | null>(null);
  const [webPushConfigured, setWebPushConfigured] = useState(false);
  const [subscribingPush, setSubscribingPush] = useState(false);
  const [testingPush, setTestingPush] = useState(false);

  const pushBrowserSupported =
    typeof window !== 'undefined' && 'serviceWorker' in navigator && 'PushManager' in window;

  const load = useCallback(async () => {
    try {
      const [fwd, push] = await Promise.all([
        api.getOtpForwarding(),
        api.listPushSubscriptions(),
      ]);
      setOtpForward(fwd);
      setForwardDest(fwd.destination ?? '');
      setPushSubs(push.items);
      setVapidPublicKey(push.vapidPublicKey);
      setWebPushConfigured(Boolean(push.webPushConfigured));
    } catch {
      // Degrade gracefully when offline.
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  const handleSaveForwarding = async (enabled: boolean) => {
    setSavingForward(true);
    try {
      const updated = await api.updateOtpForwarding({
        enabled,
        destination: forwardDest.trim() || null,
      });
      setOtpForward(updated);
      setForwardDest(updated.destination ?? '');
      onAuditChange();
      toast.push(enabled ? t('notif.toastForwardOn') : t('notif.toastForwardOff'), 'success');
    } catch (error) {
      toast.push(errorMessage(error), 'error');
    } finally {
      setSavingForward(false);
    }
  };

  const handleEnablePush = async () => {
    if (!pushBrowserSupported) {
      toast.push(t('notif.pushErrUnsupported'), 'error');
      return;
    }
    if (!vapidPublicKey) return;
    setSubscribingPush(true);
    try {
      const permission = await Notification.requestPermission();
      if (permission !== 'granted') {
        toast.push(t('notif.pushErrPermission'), 'error');
        return;
      }
      const registration = await navigator.serviceWorker.ready;
      const sub = await registration.pushManager.subscribe({
        userVisibleOnly: true,
        applicationServerKey: base64UrlToBytes(vapidPublicKey),
      });
      const json = sub.toJSON();
      if (!json.endpoint || !json.keys?.p256dh || !json.keys?.auth) {
        throw new Error(t('notif.pushErrIncomplete'));
      }
      const saved = await api.savePushSubscription({
        endpoint: json.endpoint,
        keys: { p256dh: json.keys.p256dh, auth: json.keys.auth },
      });
      setPushSubs((prev) => [saved, ...prev.filter((p) => p.id !== saved.id)]);
      toast.push(t('notif.toastSubscribed'), 'success');
    } catch (error) {
      toast.push(errorMessage(error), 'error');
    } finally {
      setSubscribingPush(false);
    }
  };

  const handleTestPush = async () => {
    setTestingPush(true);
    try {
      const result = await api.testPushDelivery();
      await load();
      if (result.delivered > 0) {
        toast.push(
          t('notif.toastTestAccepted', {
            delivered: result.delivered,
            attempted: result.attempted,
          }),
          'success',
        );
      } else if (result.errors.length > 0) {
        toast.push(result.errors[0]!, 'error');
      } else {
        toast.push(t('notif.toastNoDevices'), 'info');
      }
    } catch (error) {
      toast.push(errorMessage(error), 'error');
    } finally {
      setTestingPush(false);
    }
  };

  const handleDeletePush = async (id: string) => {
    try {
      await api.deletePushSubscription(id);
      setPushSubs((prev) => prev.filter((item) => item.id !== id));
      toast.push(t('notif.toastDeviceRemoved'), 'success');
    } catch (error) {
      toast.push(errorMessage(error), 'error');
    }
  };

  return (
    <Card className="p-6">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <MailIcon className="h-4 w-4 text-brass-300" />
          <h2 className="font-display text-xl text-fg-primary">{t('notif.title')}</h2>
        </div>
        <Badge tone={otpForward.enabled ? 'green' : 'neutral'}>
          {otpForward.enabled ? t('notif.badgeOn') : t('notif.badgeOff')}
        </Badge>
      </div>
      <p className="mt-1 text-xs leading-relaxed text-fg-subtle">{t('notif.desc')}</p>

      <div className="mt-4 space-y-3">
        <Field label={t('notif.forwardLabel')} hint={t('notif.forwardHint')}>
          <div className="flex flex-wrap items-center gap-2 sm:flex-nowrap">
            <Input
              type="email"
              value={forwardDest}
              onChange={(event) => setForwardDest(event.target.value)}
              placeholder="you@icloud.com"
              className="min-w-[180px] flex-1 font-mono sm:min-w-0"
            />
            <div className="flex shrink-0 items-center gap-2">
              <Button
                type="button"
                variant={otpForward.enabled ? 'secondary' : 'primary'}
                loading={savingForward}
                disabled={!forwardDest.trim()}
                onClick={() => void handleSaveForwarding(true)}
              >
                {otpForward.enabled ? t('notif.updateBtn') : t('notif.enableBtn')}
              </Button>
              {otpForward.enabled ? (
                <Button
                  type="button"
                  variant="ghost"
                  loading={savingForward}
                  onClick={() => void handleSaveForwarding(false)}
                >
                  {t('notif.disableBtn')}
                </Button>
              ) : null}
            </div>
          </div>
        </Field>

        <div className="rounded-lg border border-edge-subtle bg-surface-subtle p-3.5">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2 text-xs text-fg-secondary">
              <ShieldIcon className="h-3.5 w-3.5 text-brass-300" />
              {pushSubs.length === 1
                ? t('notif.pushTitleOne')
                : t('notif.pushTitleMany', { count: pushSubs.length })}
              <Badge tone={webPushConfigured ? 'green' : 'neutral'}>
                {webPushConfigured ? t('notif.vapidReady') : t('notif.vapidNeeded')}
              </Badge>
            </div>
            {webPushConfigured && pushBrowserSupported ? (
              <div className="flex flex-wrap gap-2">
                {pushSubs.length > 0 ? (
                  <Button
                    type="button"
                    size="sm"
                    variant="ghost"
                    loading={testingPush}
                    onClick={() => void handleTestPush()}
                  >
                    {t('notif.sendTest')}
                  </Button>
                ) : null}
                <Button
                  type="button"
                  size="sm"
                  variant="secondary"
                  loading={subscribingPush}
                  onClick={handleEnablePush}
                >
                  {t('notif.enableDevice')}
                </Button>
              </div>
            ) : null}
          </div>
          {!webPushConfigured ? (
            <p className="mt-2 text-[11px] text-fg-subtle">
              {t('notif.vapidHelpPrefix')}
              <code className="font-mono text-fg-muted">VAPID_PUBLIC_KEY</code>
              {t('notif.vapidHelpMid')}
              <code className="font-mono text-fg-muted">VAPID_PRIVATE_KEY</code>
              {t('notif.vapidHelpSuffix')}
            </p>
          ) : !pushBrowserSupported ? (
            <p className="mt-2 text-[11px] text-fg-subtle">{t('notif.unsupportedBrowser')}</p>
          ) : null}
          {pushSubs.length > 0 ? (
            <div className="mt-3 space-y-1.5">
              {pushSubs.map((sub) => (
                <div
                  key={sub.id}
                  className="flex items-center justify-between gap-2 rounded border border-edge-subtle px-2.5 py-1.5 text-[11px]"
                >
                  <div className="min-w-0">
                    <div className="flex items-center gap-2">
                      <span className="truncate font-mono text-fg-secondary">{sub.endpointHost}</span>
                      <Badge
                        tone={
                          sub.lastPushError
                            ? 'red'
                            : sub.pushServiceAccepted || sub.deliveryVerified
                              ? 'green'
                              : 'neutral'
                        }
                      >
                        {sub.lastPushError
                          ? t('notif.statusError')
                          : sub.pushServiceAccepted || sub.deliveryVerified
                            ? t('notif.statusAccepted')
                            : t('notif.statusNotTested')}
                      </Badge>
                    </div>
                    <div className="text-[10px] text-fg-subtle">
                      {t('notif.addedMeta', { created: formatDateTime(sub.createdAt, locale) })}
                      {sub.lastPushError
                        ? t('notif.lastErrorMeta', { error: sub.lastPushError })
                        : sub.lastPushSuccessAt
                          ? t('notif.acceptedMeta', {
                              time: formatDateTime(sub.lastPushSuccessAt, locale),
                            })
                          : ''}
                    </div>
                  </div>
                  <Button
                    type="button"
                    variant="ghost"
                    size="sm"
                    onClick={() => void handleDeletePush(sub.id)}
                    aria-label={t('notif.removeDeviceAria')}
                  >
                    <TrashIcon className="h-3 w-3" />
                  </Button>
                </div>
              ))}
            </div>
          ) : null}
        </div>
      </div>
    </Card>
  );
}
