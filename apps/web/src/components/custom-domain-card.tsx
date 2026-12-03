import { useCallback, useEffect, useMemo, useState, type FormEvent } from 'react';
import {
  CLOUDFLARE_WORKERS_DASHBOARD_URL,
  buildDeployCommand,
  errorMessage,
  parseCustomDomain,
  type CustomDomainDnsCheckDTO,
  type CustomDomainSettingsDTO,
} from '@clavis/shared';
import { api } from '../lib/api';
import { useI18n } from '../lib/i18n';
import { useSession } from '../lib/session';
import { useToast } from '../lib/toast';
import { translateWeb, type WebTranslationKey } from '../i18n';
import { CopyButton } from './clavis-widgets';
import { CloudflareConnectCard } from './cloudflare-connect-card';
import {
  ArrowUpRightIcon,
  CheckIcon,
  ClockIcon,
  GlobeIcon,
  LinkIcon,
  MailIcon,
  ShieldIcon,
  SparkIcon,
} from './icons';
import { ConfirmModal } from './modal';
import { Badge, Button, Callout, Card, Input, Skeleton } from './ui';

type TranslateFn = (key: WebTranslationKey) => string;

export interface CustomDomainCopy {
  title: string;
  description: string;
  badgeActive: string;
  badgePending: string;
  badgeWorkersDev: string;
  badgeUnconfigured: string;
  currentOriginLabel: string;
  boundOriginLabel: string;
  openBoundOrigin: string;
  sourceEnv: string;
  sourceSettings: string;
  inputPlaceholder: string;
  inputAriaLabel: string;
  verifyButton: string;
  saveButton: string;
  clearButton: string;
  deploySnippetTitle: string;
  deploySnippetHint: string;
  copyDeployLabel: string;
  copyDeployToast: string;
  verifiedTitle: string;
  verifiedBody: string;
  dnsOnlyTitle: string;
  dnsMissingTitle: string;
  passkeyNote: string;
  envStillSetNote: string;
  mailReadyLink: string;
  mailPendingLink: string;
  mailUnsetLink: string;
  clearModalTitle: string;
  clearModalDescription: string;
  clearModalConfirm: string;
  toastSaved: string;
  toastCleared: string;
  toastVerifiedOk: string;
  toastVerifiedPending: string;
  notConfigured: string;
}

export function getCustomDomainCopy(t: TranslateFn): CustomDomainCopy {
  return {
    title: t('customDomain.title'),
    description: t('customDomain.description'),
    badgeActive: t('customDomain.badgeActive'),
    badgePending: t('customDomain.badgePending'),
    badgeWorkersDev: t('customDomain.badgeWorkersDev'),
    badgeUnconfigured: t('customDomain.badgeUnconfigured'),
    currentOriginLabel: t('customDomain.currentOriginLabel'),
    boundOriginLabel: t('customDomain.boundOriginLabel'),
    openBoundOrigin: t('customDomain.openBoundOrigin'),
    sourceEnv: t('customDomain.sourceEnv'),
    sourceSettings: t('customDomain.sourceSettings'),
    inputPlaceholder: t('customDomain.inputPlaceholder'),
    inputAriaLabel: t('customDomain.inputAriaLabel'),
    verifyButton: t('customDomain.verifyButton'),
    saveButton: t('customDomain.saveButton'),
    clearButton: t('customDomain.clearButton'),
    deploySnippetTitle: t('customDomain.deploySnippetTitle'),
    deploySnippetHint: t('customDomain.deploySnippetHint'),
    copyDeployLabel: t('customDomain.copyDeployLabel'),
    copyDeployToast: t('customDomain.copyDeployToast'),
    verifiedTitle: t('customDomain.verifiedTitle'),
    verifiedBody: t('customDomain.verifiedBody'),
    dnsOnlyTitle: t('customDomain.dnsOnlyTitle'),
    dnsMissingTitle: t('customDomain.dnsMissingTitle'),
    passkeyNote: t('customDomain.passkeyNote'),
    envStillSetNote: t('customDomain.envStillSetNote'),
    mailReadyLink: t('customDomain.mailReadyLink'),
    mailPendingLink: t('customDomain.mailPendingLink'),
    mailUnsetLink: t('customDomain.mailUnsetLink'),
    clearModalTitle: t('customDomain.clearModalTitle'),
    clearModalDescription: t('customDomain.clearModalDescription'),
    clearModalConfirm: t('customDomain.clearModalConfirm'),
    toastSaved: t('customDomain.toastSaved'),
    toastCleared: t('customDomain.toastCleared'),
    toastVerifiedOk: t('customDomain.toastVerifiedOk'),
    toastVerifiedPending: t('customDomain.toastVerifiedPending'),
    notConfigured: t('settings.notConfigured'),
  };
}

/** Default English copy derived from the canonical web i18n catalog. */
export const CUSTOM_DOMAIN_COPY: CustomDomainCopy = getCustomDomainCopy((key) =>
  translateWeb('en', key),
);

export interface CustomDomainViewState {
  trimmedInput: string;
  parsedInput: ReturnType<typeof parseCustomDomain> | null;
  canSave: boolean;
  canVerify: boolean;
  validationError: string | null;
  deployCommand: string;
  statusBadge: {
    tone: 'green' | 'amber' | 'neutral';
    label: string;
    active: boolean;
    pending: boolean;
  };
}

/** Pure view-state helper so validation, badge status, and deploy command stay unit-testable. */
export function deriveCustomDomainViewState(
  settings: CustomDomainSettingsDTO | null,
  draftInput: string,
  copy: CustomDomainCopy = CUSTOM_DOMAIN_COPY,
): CustomDomainViewState {
  const trimmedInput = draftInput.trim();
  const parsedInput = trimmedInput ? parseCustomDomain(trimmedInput) : null;
  const validDraft = parsedInput && parsedInput.ok ? parsedInput.value.hostname : null;
  const effectiveCustom = validDraft ?? settings?.customDomain ?? null;
  const validationError = parsedInput && !parsedInput.ok ? parsedInput.error : null;

  const canSave = Boolean(validDraft && validDraft !== settings?.customDomain);
  const canVerify = Boolean(validDraft || (!trimmedInput && settings?.customDomain));

  const deployCommand = effectiveCustom
    ? buildDeployCommand({
        customDomain: effectiveCustom,
        mailDomain: settings?.mailDomain ?? null,
      })
    : buildDeployCommand({
        customDomain: copy.inputPlaceholder,
        mailDomain: settings?.mailDomain ?? null,
      });

  const statusBadge =
    settings?.status === 'active'
      ? { tone: 'green' as const, label: copy.badgeActive, active: true, pending: false }
      : settings?.status === 'pending'
        ? { tone: 'amber' as const, label: copy.badgePending, active: false, pending: true }
        : {
            tone: 'neutral' as const,
            label: settings?.onWorkersDev ? copy.badgeWorkersDev : copy.badgeUnconfigured,
            active: false,
            pending: false,
          };

  return {
    trimmedInput,
    parsedInput,
    canSave,
    canVerify,
    validationError,
    deployCommand,
    statusBadge,
  };
}

export function CustomDomainCard({ onAuditChange }: { onAuditChange: () => void }) {
  const { t } = useI18n();
  const { refresh } = useSession();
  const toast = useToast();
  const copy = useMemo(() => getCustomDomainCopy(t), [t]);
  const [settings, setSettings] = useState<CustomDomainSettingsDTO | null>(null);
  const [loading, setLoading] = useState(true);
  const [draft, setDraft] = useState('');
  const [verification, setVerification] = useState<CustomDomainDnsCheckDTO | null>(null);
  const [saving, setSaving] = useState(false);
  const [verifying, setVerifying] = useState(false);
  const [clearModalOpen, setClearModalOpen] = useState(false);
  const [clearing, setClearing] = useState(false);

  const load = useCallback(async () => {
    try {
      const data = await api.getDomainSettings();
      setSettings(data);
      setDraft(data.customDomain ?? '');
    } catch {
      // Degrade gracefully when offline or session is refreshing.
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  const view = useMemo(
    () => deriveCustomDomainViewState(settings, draft, copy),
    [settings, draft, copy],
  );

  const handleSave = async (event: FormEvent) => {
    event.preventDefault();
    if (!view.parsedInput || !view.parsedInput.ok) return;
    const canonical = view.parsedInput.value.hostname;
    setSaving(true);
    try {
      const updated = await api.updateCustomDomain(canonical);
      setSettings(updated);
      setDraft(updated.customDomain ?? '');
      setVerification(null);
      await refresh();
      onAuditChange();
      toast.push(copy.toastSaved, 'success');
    } catch (error) {
      toast.push(errorMessage(error), 'error');
    } finally {
      setSaving(false);
    }
  };

  const handleVerify = async () => {
    const target =
      view.parsedInput && view.parsedInput.ok
        ? view.parsedInput.value.hostname
        : settings?.customDomain ?? null;
    if (!target) return;
    setVerifying(true);
    try {
      const result = await api.verifyCustomDomain(target);
      setVerification(result.verification);
      const live = Boolean(result.verification.resolves && result.verification.clavisDetected);
      toast.push(
        live ? copy.toastVerifiedOk : copy.toastVerifiedPending,
        live ? 'success' : 'error',
      );
    } catch (error) {
      toast.push(errorMessage(error), 'error');
    } finally {
      setVerifying(false);
    }
  };

  const handleClear = async () => {
    setClearing(true);
    try {
      const updated = await api.updateCustomDomain(null);
      setSettings(updated);
      setDraft('');
      setVerification(null);
      setClearModalOpen(false);
      await refresh();
      onAuditChange();
      toast.push(copy.toastCleared, 'success');
    } catch (error) {
      toast.push(errorMessage(error), 'error');
    } finally {
      setClearing(false);
    }
  };

  const verificationLive = Boolean(verification?.resolves && verification?.clavisDetected);

  return (
    <>
      <Card className="p-6">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <LinkIcon className="h-4 w-4 text-brass-300" />
            <h2 className="font-display text-xl text-mist-50">{copy.title}</h2>
          </div>
          {loading ? (
            <Skeleton className="h-6 w-28 rounded-full" />
          ) : (
            <Badge tone={view.statusBadge.tone}>
              {view.statusBadge.active ? (
                <CheckIcon className="h-3 w-3" />
              ) : view.statusBadge.pending ? (
                <ClockIcon className="h-3 w-3" />
              ) : (
                <GlobeIcon className="h-3 w-3" />
              )}
              {view.statusBadge.label}
            </Badge>
          )}
        </div>

        <p className="mt-1 text-xs leading-relaxed text-mist-500">
          {copy.description}
        </p>

        {loading ? (
          <div className="mt-4 space-y-3">
            <Skeleton className="h-14 w-full rounded-xl" />
            <Skeleton className="h-10 w-full rounded-xl" />
          </div>
        ) : (
          <>
            <div className="mt-4 grid gap-2.5 sm:grid-cols-2">
              <div className="rounded-xl border border-white/[0.07] bg-white/[0.02] px-3.5 py-2.5">
                <div className="text-[10px] font-medium uppercase tracking-[0.14em] text-mist-500">
                  {copy.currentOriginLabel}
                </div>
                <div className="mt-1 truncate font-mono text-xs text-mist-200" title={settings?.currentOrigin}>
                  {settings?.currentOrigin ?? window.location.origin}
                </div>
              </div>
              <div className="rounded-xl border border-white/[0.07] bg-white/[0.02] px-3.5 py-2.5">
                <div className="flex items-center justify-between gap-2">
                  <span className="text-[10px] font-medium uppercase tracking-[0.14em] text-mist-500">
                    {copy.boundOriginLabel}
                  </span>
                  {settings?.source ? (
                    <span className="text-[10px] text-mist-500">
                      {settings.source === 'env' ? copy.sourceEnv : copy.sourceSettings}
                    </span>
                  ) : null}
                </div>
                <div className="mt-1 flex items-center justify-between gap-2">
                  <span
                    className={
                      settings?.customOrigin
                        ? 'truncate font-mono text-xs text-brass-200'
                        : 'truncate text-xs text-mist-500'
                    }
                    title={settings?.customOrigin ?? undefined}
                  >
                    {settings?.customOrigin ?? copy.notConfigured}
                  </span>
                  {settings?.customOrigin && (settings.activeOnCurrentHost || verificationLive) ? (
                    <a
                      href={settings.customOrigin}
                      target="_blank"
                      rel="noreferrer"
                      className="inline-flex shrink-0 items-center gap-1 text-[11px] font-medium text-brass-300 hover:text-brass-200"
                    >
                      {copy.openBoundOrigin}
                      <ArrowUpRightIcon className="h-3 w-3" />
                    </a>
                  ) : null}
                </div>
              </div>
            </div>

            <form className="mt-4 flex flex-col gap-2 sm:flex-row sm:items-center" onSubmit={handleSave}>
              <Input
                value={draft}
                onChange={(event) => setDraft(event.target.value)}
                placeholder={copy.inputPlaceholder}
                aria-label={copy.inputAriaLabel}
                className="min-w-0 flex-1 font-mono"
              />
              <div className="flex shrink-0 items-center gap-2">
                <Button
                  type="button"
                  variant="secondary"
                  onClick={handleVerify}
                  loading={verifying}
                  disabled={!view.canVerify || saving}
                >
                  {copy.verifyButton}
                </Button>
                <Button type="submit" loading={saving} disabled={!view.canSave || verifying}>
                  {copy.saveButton}
                </Button>
                {settings?.customDomain ? (
                  <Button
                    type="button"
                    variant="ghost"
                    onClick={() => setClearModalOpen(true)}
                    disabled={saving || verifying}
                    className="text-mist-400 hover:bg-coral-500/10 hover:text-coral-300"
                  >
                    {copy.clearButton}
                  </Button>
                ) : null}
              </div>
            </form>

            {view.validationError ? (
              <p className="mt-2 text-xs text-coral-300" role="alert">
                {view.validationError}
              </p>
            ) : null}

            {verification ? (
              <div className="mt-4 animate-panel-swap">
                <Callout
                  tone={verificationLive ? 'success' : 'warning'}
                  title={
                    verificationLive
                      ? copy.verifiedTitle
                      : verification.resolves
                        ? copy.dnsOnlyTitle
                        : copy.dnsMissingTitle
                  }
                >
                  {verificationLive
                    ? copy.verifiedBody
                    : verification.error ?? copy.dnsMissingTitle}
                  {verification.records.length > 0 ? (
                    <div className="mt-2 flex flex-wrap gap-1.5">
                      {verification.records.map((record) => (
                        <code
                          key={record}
                          className="rounded border border-white/10 bg-black/20 px-1.5 py-0.5 font-mono text-[10px]"
                        >
                          {record}
                        </code>
                      ))}
                    </div>
                  ) : null}
                </Callout>
              </div>
            ) : null}

            <div className="mt-4">
              <CloudflareConnectCard
                mode="settings"
                defaultOpen={Boolean(settings?.onWorkersDev && !settings?.customDomain)}
                onConnected={async () => {
                  await load();
                  await refresh();
                  onAuditChange();
                }}
              />
            </div>

            <div className="mt-4 rounded-xl border border-white/[0.07] bg-white/[0.02] p-3.5">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-1.5 text-xs font-medium text-mist-200">
                  <SparkIcon className="h-3.5 w-3.5 text-brass-300" />
                  {copy.deploySnippetTitle}
                </div>
                <div className="flex flex-wrap items-center gap-2">
                  <a
                    href={CLOUDFLARE_WORKERS_DASHBOARD_URL}
                    target="_blank"
                    rel="noreferrer"
                    className="inline-flex items-center gap-1 text-[11px] font-medium text-brass-300 hover:text-brass-200"
                  >
                    <span>{t('customDomain.openCfDashboard')}</span>
                    <ArrowUpRightIcon className="h-3 w-3" />
                  </a>
                  <CopyButton
                    value={view.deployCommand}
                    label={copy.copyDeployLabel}
                    toastLabel={copy.copyDeployToast}
                  />
                </div>
              </div>
              <pre className="mt-2 overflow-x-auto rounded-lg border border-white/[0.06] bg-black/25 px-3 py-2 font-mono text-[11px] text-brass-200">
                <code>{view.deployCommand}</code>
              </pre>
              <p className="mt-2 text-[11px] leading-relaxed text-mist-500">
                {copy.deploySnippetHint}
              </p>
            </div>

            {settings && !settings.customDomain && settings.envDomain ? (
              <div className="mt-3 flex items-start gap-2 text-[11px] leading-relaxed text-amber-300/90">
                <ClockIcon className="mt-0.5 h-3.5 w-3.5 shrink-0" />
                <span>
                  {copy.envStillSetNote} ({settings.envDomain})
                </span>
              </div>
            ) : null}

            {settings?.customDomain ? (
              <div className="mt-3 flex items-start gap-2 text-[11px] leading-relaxed text-mist-500">
                <ShieldIcon className="mt-0.5 h-3.5 w-3.5 shrink-0 text-brass-300" />
                <span>{copy.passkeyNote}</span>
              </div>
            ) : null}

            <div className="mt-3 flex items-start gap-2 text-[11px] leading-relaxed text-mist-500">
              <MailIcon className="mt-0.5 h-3.5 w-3.5 shrink-0" />
              <span>
                {settings?.mailDomain ? (
                  settings.mailDomainMxOk ? (
                    <>
                      {copy.mailReadyLink}{' '}
                      <code className="font-mono text-mist-300">{settings.mailDomain}</code>
                    </>
                  ) : (
                    copy.mailPendingLink
                  )
                ) : (
                  copy.mailUnsetLink
                )}
              </span>
            </div>
          </>
        )}
      </Card>

      <ConfirmModal
        open={clearModalOpen}
        onClose={() => setClearModalOpen(false)}
        onConfirm={handleClear}
        title={copy.clearModalTitle}
        description={copy.clearModalDescription}
        confirmLabel={copy.clearModalConfirm}
        loading={clearing}
      />
    </>
  );
}
