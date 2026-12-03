import { useCallback, useEffect, useMemo, useState } from 'react';
import {
  PAIRING_TTL_SECONDS,
  errorMessage,
  type PairedDeviceDTO,
  type PairingCodeDTO,
} from '@clavis/shared';
import { api } from '../lib/api';
import { formatDateTime, formatRelative } from '../lib/format';
import { useI18n } from '../lib/i18n';
import { useSession } from '../lib/session';
import { useToast } from '../lib/toast';
import {
  BanIcon,
  ChromeIcon,
  ClockIcon,
  KeyIcon,
  LockIcon,
  RefreshIcon,
  ShieldIcon,
} from '../components/icons';
import { CopyButton } from '../components/clavis-widgets';
import { ConfirmModal } from '../components/modal';
import {
  Badge,
  Button,
  Callout,
  Card,
  DisclosureSection,
  EmptyState,
  PageHeader,
  ProgressBar,
  Skeleton,
  cn,
} from '../components/ui';

export function PairPage() {
  const { locale, t } = useI18n();
  const { session } = useSession();
  const toast = useToast();
  const [pairing, setPairing] = useState<PairingCodeDTO | null>(null);
  const [creating, setCreating] = useState(false);
  const [now, setNow] = useState(Date.now());
  const [devices, setDevices] = useState<PairedDeviceDTO[]>([]);
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [revokeTarget, setRevokeTarget] = useState<PairedDeviceDTO | null>(null);
  const [revoking, setRevoking] = useState(false);
  const [installGuideOpen, setInstallGuideOpen] = useState<boolean | null>(null);

  const loadDevices = useCallback(
    async (options: { showSpinner?: boolean } = {}) => {
      if (options.showSpinner) setRefreshing(true);
      try {
        const result = await api.listDevices();
        setDevices(result.items);
      } catch (error) {
        toast.push(errorMessage(error), 'error');
      } finally {
        setLoading(false);
        setRefreshing(false);
      }
    },
    [toast],
  );

  useEffect(() => {
    void loadDevices();
  }, [loadDevices]);

  useEffect(() => {
    if (!pairing) return;
    const timer = window.setInterval(() => setNow(Date.now()), 1000);
    return () => window.clearInterval(timer);
  }, [pairing]);

  const remaining = useMemo(() => {
    if (!pairing) return 0;
    return Math.max(0, Math.floor((new Date(pairing.expiresAt).getTime() - now) / 1000));
  }, [pairing, now]);

  useEffect(() => {
    if (pairing && remaining <= 0) setPairing(null);
  }, [pairing, remaining]);

  const generate = async () => {
    setCreating(true);
    try {
      const result = await api.createPairingToken();
      setPairing(result);
      setNow(Date.now());
      toast.push(t('pair.toastGenerated'), 'success');
    } catch (error) {
      toast.push(errorMessage(error), 'error');
    } finally {
      setCreating(false);
    }
  };

  const confirmRevoke = async () => {
    if (!revokeTarget) return;
    setRevoking(true);
    try {
      await api.revokeDevice(revokeTarget.id);
      setDevices((current) => current.filter((item) => item.id !== revokeTarget.id));
      toast.push(t('pair.toastRevoked', { label: revokeTarget.label }), 'success');
      setRevokeTarget(null);
    } catch (error) {
      toast.push(errorMessage(error), 'error');
    } finally {
      setRevoking(false);
    }
  };

  const workerUrl = window.location.origin;
  const previewDomain = session?.setup.domain ?? 'yourdomain.com';
  const showInstallGuide = installGuideOpen ?? (!loading && devices.length === 0);

  return (
    <>
      <PageHeader
        eyebrow={t('pair.eyebrow')}
        title={t('pair.title')}
        description={t('pair.desc')}
        actions={
          pairing ? (
            <Button onClick={generate} loading={creating} variant="secondary">
              <KeyIcon className="h-4 w-4" />
              {t('pair.newCodeBtn')}
            </Button>
          ) : undefined
        }
      />

      <div className="grid gap-5 lg:grid-cols-[minmax(0,1fr)_360px]">
        <div className="space-y-5">
          <Card className="p-6">
            <div>
              <div className="flex items-center gap-2 text-xs font-medium text-fg-secondary">
                <ChromeIcon className="h-4 w-4 text-brass-300" />
                {t('pair.cardTitle')}
              </div>
              <p className="mt-1 text-xs leading-relaxed text-fg-subtle">{t('pair.cardDesc')}</p>
            </div>
            <div className="mt-4 flex flex-wrap items-center justify-between gap-2 rounded-lg border border-edge bg-surface-sunken px-3 py-2">
              <code
                title={workerUrl}
                className="min-w-0 flex-1 select-all truncate font-mono text-xs text-fg-secondary"
              >
                {workerUrl}
              </code>
              <CopyButton
                value={workerUrl}
                label={t('pair.copyUrl')}
                toastLabel={t('pair.workerUrlToast')}
              />
            </div>

            <div className="mt-5 rounded-2xl border border-brass-300/20 bg-gradient-to-br from-brass-300/[0.08] to-transparent p-5">
              {pairing ? (
                <div className="animate-panel-swap flex flex-col items-center gap-4 text-center">
                  <div className="text-[10px] uppercase tracking-[0.22em] text-brass-400">
                    {t('pair.oneTimeHeading')}
                  </div>
                  <div className="select-all font-mono text-4xl tracking-[0.22em] text-brass-100 tabular-nums sm:text-5xl">
                    {pairing.code}
                  </div>
                  <ProgressBar
                    percent={(remaining / PAIRING_TTL_SECONDS) * 100}
                    tone={remaining < 60 ? 'red' : 'brass'}
                    className="max-w-xs"
                  />
                  <div className="flex flex-wrap items-center justify-center gap-2">
                    <Badge tone={remaining < 60 ? 'red' : 'green'}>
                      <ClockIcon className="h-3 w-3" />
                      <span className="tabular-nums">
                        {t('pair.remaining', { time: formatTimer(remaining) })}
                      </span>
                    </Badge>
                    <CopyButton
                      value={pairing.code}
                      label={t('pair.copyCode')}
                      toastLabel={t('pair.codeToast')}
                      variant="secondary"
                      sensitive
                    />
                    <CopyButton
                      value={`${workerUrl} ${pairing.code}`}
                      label={t('pair.copyUrlAndCode')}
                      toastLabel={t('pair.detailsToast')}
                      variant="ghost"
                      sensitive
                    />
                  </div>
                  <p className="max-w-sm text-[11px] leading-relaxed text-fg-subtle">
                    {t('pair.pasteTip')}
                  </p>
                </div>
              ) : (
                <div className="flex flex-col items-center gap-3 py-4 text-center">
                  <div className="flex h-12 w-12 items-center justify-center rounded-2xl border border-brass-300/20 bg-brass-300/[0.07] text-brass-300">
                    <KeyIcon className="h-5 w-5" />
                  </div>
                  <div className="font-display text-xl text-fg-primary">{t('pair.readyTitle')}</div>
                  <p className="max-w-sm text-xs leading-relaxed text-fg-subtle">
                    {t('pair.readyDesc')}
                  </p>
                  <Button onClick={generate} loading={creating}>
                    <KeyIcon className="h-4 w-4" />
                    {t('pair.generateBtn')}
                  </Button>
                </div>
              )}
            </div>
          </Card>

          <Card className="p-6">
            <div className="flex items-center justify-between gap-3">
              <div>
                <h2 className="font-display text-xl text-fg-primary">{t('pair.devicesTitle')}</h2>
                <p className="mt-1 text-xs text-fg-subtle">{t('pair.devicesDesc')}</p>
              </div>
              <Button
                variant="secondary"
                size="sm"
                onClick={() => void loadDevices({ showSpinner: true })}
                disabled={refreshing}
              >
                <RefreshIcon className={cn('h-3.5 w-3.5', refreshing && 'animate-spin')} />
                {t('common.refresh')}
              </Button>
            </div>
            <div className="mt-4">
              {loading ? (
                <div className="space-y-2">
                  {[0, 1].map((item) => (
                    <Skeleton key={item} className="h-14 w-full" />
                  ))}
                </div>
              ) : devices.length === 0 ? (
                <EmptyState
                  icon={<ChromeIcon className="h-5 w-5" />}
                  title={t('pair.noDevicesTitle')}
                  description={t('pair.noDevicesDesc')}
                  className="border-0 bg-transparent px-2 py-8"
                />
              ) : (
                <div className="space-y-2">
                  {devices.map((device) => (
                    <div
                      key={device.id}
                      className="flex flex-col gap-2 rounded-xl border border-edge bg-surface-subtle px-3 py-3 sm:flex-row sm:items-center sm:justify-between"
                    >
                      <div className="flex items-center gap-3">
                        <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg border border-edge bg-surface-hover text-fg-secondary">
                          <ChromeIcon className="h-4 w-4" />
                        </div>
                        <div>
                          <div className="text-xs font-medium text-fg-primary">{device.label}</div>
                          <div className="mt-0.5 text-[10px] text-fg-subtle">
                            {t('pair.deviceMeta', {
                              created: formatDateTime(device.createdAt, locale),
                              lastUsed: formatRelative(device.lastUsedAt, locale),
                            })}
                          </div>
                        </div>
                      </div>
                      <Button
                        variant="ghost"
                        size="sm"
                        onClick={() => setRevokeTarget(device)}
                        className="text-fg-muted hover:bg-coral-500/10 hover:text-coral-300"
                      >
                        <BanIcon className="h-3.5 w-3.5" />
                        {t('common.revoke')}
                      </Button>
                    </div>
                  ))}
                </div>
              )}
            </div>
          </Card>

          <Card className="overflow-hidden">
            <DisclosureSection
              open={showInstallGuide}
              onToggle={() => setInstallGuideOpen(!showInstallGuide)}
              buttonClassName="gap-3 px-6 py-4 hover:bg-surface-subtle"
              bodyClassName="border-t border-edge-subtle px-6 py-5"
              header={
                <div>
                  <h2 className="font-display text-xl text-fg-primary">{t('pair.installTitle')}</h2>
                  {!showInstallGuide ? (
                    <p className="mt-0.5 text-xs text-fg-subtle">
                      {t('pair.installCollapsedPrefix')}
                      <code className="font-mono">apps/extension/dist</code>
                      {t('pair.installCollapsedSuffix')}
                    </p>
                  ) : null}
                </div>
              }
            >
              <ol className="space-y-3 text-sm text-fg-secondary">
                {[
                  {
                    title: t('pair.step1Title'),
                    body: (
                      <code className="rounded border border-edge bg-surface-sunken px-1.5 py-0.5 font-mono text-[11px]">
                        pnpm install &amp;&amp; pnpm build:extension
                      </code>
                    ),
                  },
                  {
                    title: t('pair.step2Title'),
                    body: (
                      <span>
                        {t('pair.step2Prefix')}
                        <code className="rounded border border-edge bg-surface-sunken px-1.5 py-0.5 font-mono text-[11px]">
                          chrome://extensions
                        </code>
                        {t('pair.step2Suffix')}
                      </span>
                    ),
                  },
                  {
                    title: t('pair.step3Title'),
                    body: (
                      <span>
                        {t('pair.step3Prefix')}
                        <span className="text-fg-primary">{t('pair.step3Action')}</span>
                        {t('pair.step3Mid')}
                        <code className="rounded border border-edge bg-surface-sunken px-1.5 py-0.5 font-mono text-[11px]">
                          apps/extension/dist
                        </code>
                        .
                      </span>
                    ),
                  },
                  {
                    title: t('pair.step4Title'),
                    body: t('pair.step4Body'),
                  },
                ].map((step, index) => (
                  <li key={step.title} className="flex gap-3">
                    <span className="mt-0.5 flex h-6 w-6 shrink-0 items-center justify-center rounded-full border border-edge bg-surface-subtle font-mono text-[10px] text-brass-300">
                      {index + 1}
                    </span>
                    <div>
                      <div className="text-fg-primary">{step.title}</div>
                      <div className="mt-1 text-xs leading-relaxed text-fg-subtle">{step.body}</div>
                    </div>
                  </li>
                ))}
              </ol>
            </DisclosureSection>
          </Card>
        </div>

        <div className="space-y-4">
          <Card className="p-5">
            <div className="text-[10px] uppercase tracking-[0.2em] text-brass-400">
              {t('pair.previewEyebrow')}
            </div>
            <div className="surface-card mt-3 overflow-hidden rounded-xl border p-3">
              <div className="flex items-center gap-2">
                <div className="flex h-7 w-7 items-center justify-center rounded-lg border border-brass-300/30 bg-brass-300/10 text-brass-300">
                  <KeyIcon className="h-3.5 w-3.5" />
                </div>
                <div>
                  <div className="text-[11px] font-medium text-fg-primary">
                    {t('pair.previewTitle')}
                  </div>
                  <div className="text-[9px] text-fg-subtle">
                    {t('pair.previewSub', { domain: previewDomain })}
                  </div>
                </div>
              </div>
              <div className="mt-3 truncate rounded-md border border-edge bg-surface-subtle px-2 py-1.5 font-mono text-[9px] text-fg-muted">
                github.k7m4q9xz2a@{previewDomain}
              </div>
              <div className="mt-2 flex items-center gap-1 text-[8px] text-fg-subtle">
                <ShieldIcon className="h-2.5 w-2.5 text-mint-400" />
                {t('pair.previewVerified')}
              </div>
            </div>
            <p className="mt-3 text-[11px] leading-relaxed text-fg-subtle">
              {t('pair.previewNote')}
            </p>
          </Card>

          <Callout tone="info" title={t('pair.scopeTitle')}>
            {t('pair.scopeBody')}
          </Callout>
          <Callout tone="success" title={t('pair.noSecretTitle')}>
            {t('pair.noSecretBody')}
          </Callout>
          <div className="flex items-start gap-2 px-1 text-[11px] leading-relaxed text-fg-subtle">
            <LockIcon className="mt-0.5 h-3.5 w-3.5 shrink-0" />
            {t('pair.replayNote')}
          </div>
        </div>
      </div>

      <ConfirmModal
        open={revokeTarget !== null}
        onClose={() => setRevokeTarget(null)}
        onConfirm={confirmRevoke}
        title={t('pair.revokeModalTitle')}
        description={t('pair.revokeModalDesc')}
        confirmLabel={t('pair.revokeConfirmBtn')}
        loading={revoking}
      >
        {revokeTarget ? (
          <div className="rounded-lg border border-edge bg-surface-sunken p-3 text-xs">
            <div className="font-medium text-fg-primary">{revokeTarget.label}</div>
            <div className="mt-1 text-fg-subtle">
              {t('pair.deviceMeta', {
                created: formatDateTime(revokeTarget.createdAt, locale),
                lastUsed: formatRelative(revokeTarget.lastUsedAt, locale),
              })}
            </div>
          </div>
        ) : null}
      </ConfirmModal>
    </>
  );
}

function formatTimer(seconds: number): string {
  const minutes = Math.floor(seconds / 60);
  const rest = seconds % 60;
  return `${minutes}:${String(rest).padStart(2, '0')}`;
}
