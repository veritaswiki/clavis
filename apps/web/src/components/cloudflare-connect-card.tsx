import { useMemo, useState } from 'react';
import {
  buildCloudflareTokenTemplateUrl,
  composeSubdomainHostname,
  errorMessage,
  suggestSubdomainPrefixForZone,
  type CloudflareConnectResponseDTO,
  type CloudflareDiscoverResponseDTO,
} from '@clavis/shared';
import { api } from '../lib/api';
import { useI18n } from '../lib/i18n';
import { useToast } from '../lib/toast';
import {
  AlertIcon,
  ArrowUpRightIcon,
  CheckIcon,
  GlobeIcon,
  ShieldIcon,
  SparkIcon,
} from './icons';
import {
  Badge,
  Button,
  Callout,
  Checkbox,
  DisclosureSection,
  Field,
  Input,
  PasswordInput,
  Select,
} from './ui';

export interface CloudflareConnectCardProps {
  mode: 'setup' | 'settings';
  defaultOpen?: boolean;
  onConnected?: (result: CloudflareConnectResponseDTO) => void | Promise<void>;
}

const TOKEN_TEMPLATE_URL = buildCloudflareTokenTemplateUrl();

function defaultPrefixForZone(zoneName: string, currentHost: string): string {
  if (currentHost === zoneName) return '@';
  if (currentHost.endsWith(`.${zoneName}`)) {
    return currentHost.slice(0, -(zoneName.length + 1));
  }
  return suggestSubdomainPrefixForZone(zoneName);
}

export function CloudflareConnectCard({
  mode,
  defaultOpen = false,
  onConnected,
}: CloudflareConnectCardProps) {
  const { t } = useI18n();
  const toast = useToast();

  const [open, setOpen] = useState(defaultOpen);
  const [cfToken, setCfToken] = useState('');
  const [discovering, setDiscovering] = useState(false);
  const [connecting, setConnecting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [discovered, setDiscovered] = useState<CloudflareDiscoverResponseDTO | null>(null);
  const [selectedZoneId, setSelectedZoneId] = useState('');
  const [subdomainPrefix, setSubdomainPrefix] = useState('clavis');
  const [subdomainTouched, setSubdomainTouched] = useState(false);
  const [workerName, setWorkerName] = useState('clavis');
  const [configureEmailRouting, setConfigureEmailRouting] = useState(true);
  const [configureEmailSending, setConfigureEmailSending] = useState(true);
  const [result, setResult] = useState<CloudflareConnectResponseDTO | null>(null);

  const selectedZone = useMemo(
    () => discovered?.zones.find((z) => z.id === selectedZoneId) ?? discovered?.zones[0] ?? null,
    [discovered, selectedZoneId],
  );

  const accountWorkers = useMemo(() => {
    if (!discovered || !selectedZone) return [];
    return discovered.workers.filter((w) => w.accountId === selectedZone.accountId);
  }, [discovered, selectedZone]);

  const previewHostname = useMemo(() => {
    if (!selectedZone) return null;
    return composeSubdomainHostname(subdomainPrefix, selectedZone.name);
  }, [selectedZone, subdomainPrefix]);

  const handleDiscover = async () => {
    const trimmed = cfToken.trim();
    if (!trimmed) return;
    setError(null);
    setResult(null);
    setDiscovering(true);
    try {
      const data = await api.discoverCloudflare(trimmed);
      if (data.zones.length === 0) {
        setDiscovered(null);
        setError(t('cfConnect.noZonesError'));
        return;
      }
      setDiscovered(data);
      const currentHost =
        typeof window !== 'undefined' ? window.location.hostname.toLowerCase() : '';
      const matchedZone = data.zones.find(
        (z) => currentHost === z.name || currentHost.endsWith(`.${z.name}`),
      );
      const initialZone = matchedZone ?? data.zones[0]!;
      setSelectedZoneId(initialZone.id);
      if (!subdomainTouched) {
        setSubdomainPrefix(defaultPrefixForZone(initialZone.name, currentHost));
      }
      setWorkerName(data.suggestedWorkerName || 'clavis');
    } catch (cause) {
      setDiscovered(null);
      setError(errorMessage(cause));
    } finally {
      setDiscovering(false);
    }
  };

  const handleConnect = async () => {
    if (!selectedZone || !previewHostname || !previewHostname.ok) return;
    const trimmed = cfToken.trim();
    if (!trimmed) return;
    setError(null);
    setConnecting(true);
    try {
      const res = await api.connectCloudflareDomain({
        cfToken: trimmed,
        accountId: selectedZone.accountId,
        zoneId: selectedZone.id,
        zoneName: selectedZone.name,
        subdomainPrefix: subdomainPrefix.trim(),
        workerName: workerName.trim() || 'clavis',
        configureEmailRouting,
        configureEmailSending,
      });
      setResult(res);
      if (res.ok) {
        // Immediately discard the ephemeral token from browser memory once applied
        setCfToken('');
        toast.push(t('cfConnect.toastConnected'), 'success');
        await onConnected?.(res);
      }
    } catch (cause) {
      setError(errorMessage(cause));
    } finally {
      setConnecting(false);
    }
  };

  const hasWarnings = Boolean(result?.steps.some((s) => s.status === 'warning' || s.status === 'error'));
  const targetJumpUrl = result
    ? mode === 'setup'
      ? `${result.customOrigin}/setup`
      : result.customOrigin
    : null;

  return (
    <DisclosureSection
      open={open}
      onToggle={() => setOpen((prev) => !prev)}
      className="rounded-xl border border-brass-300/20 bg-brass-300/[0.04]"
      buttonClassName="gap-3 px-4 py-3.5"
      bodyClassName="space-y-4 border-t border-edge-subtle px-4 py-4"
      header={
        <div className="flex min-w-0 items-center gap-2.5">
          <div className="flex h-7 w-7 shrink-0 items-center justify-center rounded-lg border border-brass-300/25 bg-brass-300/10 text-brass-300">
            <SparkIcon className="h-3.5 w-3.5" />
          </div>
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-2">
              <span className="text-xs font-semibold text-fg-primary">{t('cfConnect.toggleTitle')}</span>
              <Badge tone="brass">{t('cfConnect.toggleBadge')}</Badge>
            </div>
            <p className="mt-0.5 text-[11px] leading-relaxed text-fg-muted">
              {t('cfConnect.toggleDesc')}
            </p>
          </div>
        </div>
      }
    >
      {error ? <Callout tone="danger">{error}</Callout> : null}

          {result && result.ok ? (
            <div className="space-y-3">
              <Callout
                tone={hasWarnings ? 'warning' : 'success'}
                title={hasWarnings ? t('cfConnect.resultPartialTitle') : t('cfConnect.resultReadyTitle')}
              >
                <ul className="mt-1 space-y-1.5 text-xs">
                  {result.steps.map((step) => (
                    <li key={step.step} className="flex items-start gap-2">
                      {step.status === 'ok' ? (
                        <CheckIcon className="mt-0.5 h-3.5 w-3.5 shrink-0 text-mint-400" />
                      ) : step.status === 'warning' ? (
                        <AlertIcon className="mt-0.5 h-3.5 w-3.5 shrink-0 text-amber-300" />
                      ) : (
                        <GlobeIcon className="mt-0.5 h-3.5 w-3.5 shrink-0 text-fg-subtle" />
                      )}
                      <span>{step.detail}</span>
                    </li>
                  ))}
                </ul>
              </Callout>

              {targetJumpUrl ? (
                <a
                  href={targetJumpUrl}
                  className="btn-primary-elevated inline-flex w-full items-center justify-center gap-2 rounded-xl bg-brass-300 px-4 py-2.5 text-sm font-semibold text-on-accent transition-colors hover:bg-brass-200"
                >
                  <span>
                    {t(mode === 'setup' ? 'cfConnect.jumpSetupBtn' : 'cfConnect.jumpConsoleBtn', {
                      origin: result.customOrigin,
                    })}
                  </span>
                  <ArrowUpRightIcon className="h-4 w-4" />
                </a>
              ) : null}
            </div>
          ) : (
            <>
              <div className="space-y-2.5">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <a
                    href={TOKEN_TEMPLATE_URL}
                    target="_blank"
                    rel="noreferrer"
                    className="inline-flex items-center gap-1.5 rounded-lg border border-brass-300/30 bg-brass-300/10 px-3 py-1.5 text-xs font-medium text-brass-200 transition-colors hover:border-brass-300/50 hover:bg-brass-300/15"
                  >
                    <span>{t('cfConnect.step1Link')}</span>
                    <ArrowUpRightIcon className="h-3.5 w-3.5" />
                  </a>
                </div>

                <div className="flex flex-col gap-2 sm:flex-row sm:items-center">
                  <div className="min-w-0 flex-1">
                    <PasswordInput
                      value={cfToken}
                      onChange={(e) => setCfToken(e.target.value)}
                      onKeyDown={(e) => {
                        if (e.key === 'Enter' && cfToken.trim().length >= 20 && !discovering && !connecting) {
                          e.preventDefault();
                          void handleDiscover();
                        }
                      }}
                      placeholder={t('cfConnect.tokenPlaceholder')}
                      autoComplete="off"
                      spellCheck={false}
                      className="font-mono text-xs"
                    />
                  </div>
                  <Button
                    type="button"
                    variant="secondary"
                    loading={discovering}
                    onClick={() => void handleDiscover()}
                    disabled={cfToken.trim().length < 20 || connecting}
                    className="shrink-0"
                  >
                    {t('cfConnect.discoverBtn')}
                  </Button>
                </div>

                <div className="flex items-start gap-1.5 text-[11px] text-fg-subtle">
                  <ShieldIcon className="mt-0.5 h-3.5 w-3.5 shrink-0 text-brass-300" />
                  <span>{t('cfConnect.tokenPrivacyNote')}</span>
                </div>
              </div>

              {discovered && selectedZone ? (
                <div className="space-y-3 border-t border-edge-subtle pt-3">
                  <div className="grid gap-3 sm:grid-cols-2">
                    <Field label={t('cfConnect.zoneLabel')} htmlFor={`cf-zone-${mode}`}>
                      <Select
                        id={`cf-zone-${mode}`}
                        value={selectedZone.id}
                        onChange={(e) => {
                          const nextId = e.target.value;
                          setSelectedZoneId(nextId);
                          if (!subdomainTouched) {
                            const nextZone = discovered.zones.find((z) => z.id === nextId);
                            if (nextZone) {
                              const currentHost =
                                typeof window !== 'undefined'
                                  ? window.location.hostname.toLowerCase()
                                  : '';
                              setSubdomainPrefix(defaultPrefixForZone(nextZone.name, currentHost));
                            }
                          }
                        }}
                        className="font-mono text-xs"
                      >
                        {discovered.zones.map((zone) => (
                          <option key={zone.id} value={zone.id}>
                            {zone.name}
                          </option>
                        ))}
                      </Select>
                    </Field>

                    <Field
                      label={t('cfConnect.subdomainLabel')}
                      htmlFor={`cf-sub-${mode}`}
                      hint={t('cfConnect.subdomainHint')}
                    >
                      <div className="flex items-stretch overflow-hidden rounded-xl border border-edge bg-surface-sunken focus-within:border-brass-300/60 focus-within:ring-2 focus-within:ring-brass-300/20">
                        <input
                          id={`cf-sub-${mode}`}
                          type="text"
                          value={subdomainPrefix}
                          onChange={(e) => {
                            setSubdomainTouched(true);
                            setSubdomainPrefix(e.target.value);
                          }}
                          placeholder={suggestSubdomainPrefixForZone(selectedZone.name)}
                          className="min-w-0 flex-1 bg-transparent px-3 py-2 font-mono text-xs text-fg-primary placeholder:text-fg-subtle focus:outline-none"
                        />
                        <span className="flex items-center border-l border-edge bg-surface-subtle px-2.5 font-mono text-[11px] text-fg-muted">
                          .{selectedZone.name}
                        </span>
                      </div>
                    </Field>
                  </div>

                  {accountWorkers.length > 1 ? (
                    <Field label={t('cfConnect.workerLabel')} htmlFor={`cf-worker-${mode}`}>
                      <Select
                        id={`cf-worker-${mode}`}
                        value={workerName}
                        onChange={(e) => setWorkerName(e.target.value)}
                        className="font-mono text-xs"
                      >
                        {accountWorkers.map((w) => (
                          <option key={w.id} value={w.id}>
                            {w.id}
                          </option>
                        ))}
                      </Select>
                    </Field>
                  ) : accountWorkers.length === 0 ? (
                    <Field label={t('cfConnect.workerLabel')} htmlFor={`cf-worker-input-${mode}`}>
                      <Input
                        id={`cf-worker-input-${mode}`}
                        value={workerName}
                        onChange={(e) => setWorkerName(e.target.value)}
                        placeholder="clavis"
                        className="font-mono text-xs"
                      />
                    </Field>
                  ) : null}

                  {previewHostname && !previewHostname.ok ? (
                    <p className="text-xs text-coral-300" role="alert">
                      {previewHostname.error}
                    </p>
                  ) : previewHostname?.ok ? (
                    <div className="grid gap-2 rounded-xl border border-edge bg-surface-sunken p-3 text-xs sm:grid-cols-2">
                      <div>
                        <div className="text-[10px] uppercase tracking-[0.14em] text-fg-subtle">
                          {t('cfConnect.previewConsole')}
                        </div>
                        <div className="mt-0.5 truncate font-mono text-brass-200">
                          {previewHostname.value.origin}
                        </div>
                      </div>
                      <div>
                        <div className="text-[10px] uppercase tracking-[0.14em] text-fg-subtle">
                          {t('cfConnect.previewMail')}
                        </div>
                        <div className="mt-0.5 truncate font-mono text-fg-secondary">
                          *@{selectedZone.name}
                        </div>
                      </div>
                    </div>
                  ) : null}

                  <div className="space-y-2">
                    <Checkbox
                      checked={configureEmailRouting}
                      onChange={setConfigureEmailRouting}
                      label={t('cfConnect.optEmailRouting')}
                      align="start"
                      size="sm"
                    />
                    <Checkbox
                      checked={configureEmailSending}
                      onChange={setConfigureEmailSending}
                      label={t('cfConnect.optEmailSending')}
                      align="start"
                      size="sm"
                    />
                  </div>

                  <Button
                    type="button"
                    className="w-full"
                    loading={connecting}
                    onClick={() => void handleConnect()}
                    disabled={!previewHostname?.ok || !workerName.trim()}
                  >
                    {t('cfConnect.applyBtn')}
                  </Button>
                </div>
              ) : null}
            </>
          )}
    </DisclosureSection>
  );
}
