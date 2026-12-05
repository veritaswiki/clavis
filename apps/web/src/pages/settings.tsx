import { useCallback, useEffect, useMemo, useState, type FormEvent, type ReactNode } from 'react';
import {
  CLAVIS_VERSION,
  errorMessage,
  normalizeUserDomain,
  type AuditEntryDTO,
  type MxCheck,
} from '@clavis/shared';
import { api } from '../lib/api';
import { formatDateTime } from '../lib/format';
import { useI18n } from '../lib/i18n';
import { Link } from '../lib/router';
import { useSession } from '../lib/session';
import { useToast } from '../lib/toast';
import type { WebTranslationKey } from '../i18n';
import {
  CheckIcon,
  ClockIcon,
  GlobeIcon,
  KeyIcon,
  LockIcon,
  MailIcon,
  MonitorIcon,
  RefreshIcon,
  SettingsIcon,
  ShieldIcon,
  VaultIcon,
} from '../components/icons';
import { MxCheckCallout, ThemeSelector } from '../components/clavis-widgets';
import { ActiveSessionsCard } from '../components/active-sessions-card';
import { ChangePasswordCard } from '../components/change-password-card';
import { CustomDomainCard } from '../components/custom-domain-card';
import { MailRetentionCard } from '../components/mail-retention-card';
import { MobileAliasKeysCard } from '../components/mobile-alias-keys-card';
import { MobileBitwardenCard } from '../components/mobile-bitwarden-card';
import { MobileNotificationsCard } from '../components/mobile-notifications-card';
import { OidcClientsCard } from '../components/oidc-clients-card';
import { SecurityPostureCard } from '../components/security-posture-card';
import {
  Badge,
  Button,
  Callout,
  Card,
  Input,
  KeyValueRow,
  PageHeader,
  Skeleton,
  buttonClass,
  cn,
} from '../components/ui';

const EVENT_LABEL_KEYS: Record<string, WebTranslationKey> = {
  'setup.owner_created': 'audit.setup.owner_created',
  'setup.domain_configured': 'audit.setup.domain_configured',
  'setup.vault_configured': 'audit.setup.vault_configured',
  'setup.completed': 'audit.setup.completed',
  'setup.welcome_email_sent': 'audit.setup.welcome_email_sent',
  'setup.welcome_email_failed': 'audit.setup.welcome_email_failed',
  'auth.login': 'audit.auth.login',
  'auth.login_failed': 'audit.auth.login_failed',
  'auth.passkey_login': 'audit.auth.passkey_login',
  'auth.passkey_login_failed': 'audit.auth.passkey_login_failed',
  'auth.password_changed': 'audit.auth.password_changed',
  'auth.password_change_failed': 'audit.auth.password_change_failed',
  'auth.logout': 'audit.auth.logout',
  'auth.session_revoked': 'audit.auth.session_revoked',
  'auth.sessions_revoked_all': 'audit.auth.sessions_revoked_all',
  'auth.pairing_created': 'audit.auth.pairing_created',
  'auth.paired': 'audit.auth.paired',
  'auth.pairing_failed': 'audit.auth.pairing_failed',
  'auth.extension_revoked': 'audit.auth.extension_revoked',
  'auth.alias_key_created': 'audit.auth.alias_key_created',
  'auth.alias_key_revoked': 'audit.auth.alias_key_revoked',
  'bitwarden.configured': 'audit.bitwarden.configured',
  'bitwarden.sessions_revoked': 'audit.bitwarden.sessions_revoked',
  'settings.otp_forwarding_updated': 'audit.settings.otp_forwarding_updated',
  'settings.custom_domain_updated': 'audit.settings.custom_domain_updated',
  'settings.custom_domain_cleared': 'audit.settings.custom_domain_cleared',
  'settings.mail_retention_updated': 'audit.settings.mail_retention_updated',
  'identity.created': 'audit.identity.created',
  'identity.updated': 'audit.identity.updated',
  'vault.item_created': 'audit.vault.item_created',
  'vault.item_updated': 'audit.vault.item_updated',
  'vault.item_deleted': 'audit.vault.item_deleted',
  'mail.received': 'audit.mail.received',
  'mail.archived': 'audit.mail.archived',
  'mail.unarchived': 'audit.mail.unarchived',
  'mail.deleted': 'audit.mail.deleted',
  'mail.retention_purged': 'audit.mail.retention_purged',
  'mail.otp_forwarded': 'audit.mail.otp_forwarded',
  'oidc.client_created': 'audit.oidc.client_created',
  'oidc.client_deleted': 'audit.oidc.client_deleted',
  'oidc.authorized': 'audit.oidc.authorized',
  'oidc.token_issued': 'audit.oidc.token_issued',
};

export function SettingsPage() {
  const { locale, t } = useI18n();
  const { session, refresh } = useSession();
  const toast = useToast();
  const [audit, setAudit] = useState<AuditEntryDTO[]>([]);
  const [loading, setLoading] = useState(true);
  const [refreshingAudit, setRefreshingAudit] = useState(false);
  const [domain, setDomain] = useState(session?.setup.domain ?? '');
  const [mx, setMx] = useState<MxCheck | null>(null);
  const [savingDomain, setSavingDomain] = useState(false);
  const [verifying, setVerifying] = useState(false);

  const cleanedDomain = useMemo(() => normalizeUserDomain(domain), [domain]);

  const loadAudit = useCallback(
    async (options: { showSpinner?: boolean } = {}) => {
      if (options.showSpinner) setRefreshingAudit(true);
      try {
        const result = await api.listAudit(80);
        setAudit(result.items);
      } catch (error) {
        toast.push(errorMessage(error), 'error');
      } finally {
        setLoading(false);
        setRefreshingAudit(false);
      }
    },
    [toast],
  );

  useEffect(() => {
    void loadAudit();
  }, [loadAudit]);

  useEffect(() => {
    if (session?.setup.domain) setDomain(session.setup.domain);
  }, [session?.setup.domain]);

  const verify = async () => {
    const target = normalizeUserDomain(domain);
    if (!target) return;
    setDomain(target);
    setVerifying(true);
    try {
      const result = await api.verifyDomain(target);
      setMx(result.mx);
      toast.push(
        result.mx.cloudflare ? t('settings.toastMxDetected') : t('settings.toastMxNotReady'),
        result.mx.cloudflare ? 'success' : 'error',
      );
    } catch (error) {
      toast.push(errorMessage(error), 'error');
    } finally {
      setVerifying(false);
    }
  };

  const saveDomain = async (event: FormEvent) => {
    event.preventDefault();
    const target = normalizeUserDomain(domain);
    if (!target) return;
    setDomain(target);
    setSavingDomain(true);
    try {
      const result = await api.configureDomain(target);
      setMx(result.mx);
      await refresh();
      toast.push(t('settings.toastDomainSaved'), 'success');
    } catch (error) {
      toast.push(errorMessage(error), 'error');
    } finally {
      setSavingDomain(false);
    }
  };

  const ownerReady = session?.setup.ownerCreated ?? false;
  const domainReady = Boolean(session?.setup.domain);
  const vaultReady = session?.setup.vaultConfigured ?? false;
  const complete = ownerReady && domainReady && vaultReady;
  const mxVerified = mx ? mx.cloudflare : Boolean(session?.setup.domainMxOk);

  return (
    <>
      <PageHeader
        eyebrow={t('settings.eyebrow')}
        title={t('settings.title')}
        description={t('settings.desc')}
        actions={
          <Badge tone={complete ? 'green' : 'amber'}>
            {complete ? <CheckIcon className="h-3 w-3" /> : <ClockIcon className="h-3 w-3" />}
            {complete ? t('settings.setupComplete') : t('settings.setupIncomplete')}
          </Badge>
        }
      />

      <div className="grid grid-cols-1 gap-5 xl:grid-cols-[minmax(0,1fr)_320px]">
        <div className="min-w-0 space-y-5">
          <SecurityPostureCard onAuditChange={() => void loadAudit()} />
          <ActiveSessionsCard onAuditChange={() => void loadAudit()} />
          <CustomDomainCard onAuditChange={() => void loadAudit()} />

          <Card className="p-6">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <GlobeIcon className="h-4 w-4 text-brass-300" />
                <h2 className="font-display text-xl text-fg-primary">{t('settings.domainTitle')}</h2>
              </div>
              {mxVerified ? (
                <Badge tone="green">
                  <CheckIcon className="h-3 w-3" />
                  {t('settings.mxVerified')}
                </Badge>
              ) : null}
            </div>
            <p className="mt-1 text-xs leading-relaxed text-fg-subtle">{t('settings.domainDesc')}</p>
            <form className="mt-4 flex flex-wrap items-center gap-2.5 sm:flex-nowrap" onSubmit={saveDomain}>
              <Input
                value={domain}
                onChange={(event) => setDomain(event.target.value)}
                placeholder="example.com"
                aria-label={t('settings.domainAria')}
                className="min-w-[180px] flex-1 font-mono sm:min-w-0"
              />
              <div className="flex shrink-0 items-center gap-2.5">
                <Button
                  type="button"
                  variant="secondary"
                  className="min-h-[44px] sm:min-h-0"
                  onClick={verify}
                  loading={verifying}
                  disabled={!cleanedDomain || savingDomain}
                >
                  {t('settings.checkMx')}
                </Button>
                <Button
                  type="submit"
                  className="min-h-[44px] sm:min-h-0"
                  loading={savingDomain}
                  disabled={!cleanedDomain}
                >
                  {t('common.save')}
                </Button>
              </div>
            </form>
            {mx ? <MxCheckCallout mx={mx} className="mt-4" /> : null}
            {!mxVerified ? (
              <div className="mt-4 flex items-center gap-2 text-[11px] text-fg-subtle">
                <MailIcon className="h-3.5 w-3.5 shrink-0" />
                Cloudflare → Email → Email Routing → Routing rules → Catch-all → Send to a Worker →
                Clavis
              </div>
            ) : null}
            <Callout
              tone="warning"
              title={t('mx.emailPreviewWarningTitle')}
              className="mt-4"
            >
              {t('mx.emailPreviewWarningBody')}
            </Callout>
          </Card>

          {/* Show onboarding checklist only while setup is incomplete */}
          {!complete ? (
            <Card className="p-6">
              <div className="flex items-center gap-2">
                <SettingsIcon className="h-4 w-4 text-brass-300" />
                <h2 className="font-display text-xl text-fg-primary">
                  {t('settings.checklistTitle')}
                </h2>
              </div>
              <div className="mt-4 space-y-2">
                <ChecklistRow
                  done={ownerReady}
                  icon={<LockIcon className="h-4 w-4" />}
                  title={t('settings.checkOwnerTitle')}
                  detail={session?.owner?.email ?? t('settings.notCreated')}
                  doneLabel={t('settings.done')}
                  pendingLabel={t('settings.pending')}
                />
                <ChecklistRow
                  done={domainReady}
                  icon={<GlobeIcon className="h-4 w-4" />}
                  title={t('settings.checkDomainTitle')}
                  detail={session?.setup.domain ?? t('settings.notConfigured')}
                  doneLabel={t('settings.done')}
                  pendingLabel={t('settings.pending')}
                />
                <ChecklistRow
                  done={vaultReady}
                  icon={<VaultIcon className="h-4 w-4" />}
                  title={t('settings.checkVaultTitle')}
                  detail={vaultReady ? t('settings.keyConfigured') : t('settings.notConfigured')}
                  doneLabel={t('settings.done')}
                  pendingLabel={t('settings.pending')}
                />
              </div>
              <div className="mt-4">
                <Link to="/setup" className={buttonClass('secondary', 'sm')}>
                  {t('settings.finishSetup')}
                </Link>
              </div>
            </Card>
          ) : null}

          <MobileBitwardenCard onAuditChange={() => void loadAudit()} />
          <MobileAliasKeysCard onAuditChange={() => void loadAudit()} />
          <MobileNotificationsCard onAuditChange={() => void loadAudit()} />
          <MailRetentionCard onAuditChange={() => void loadAudit()} />
          <OidcClientsCard onAuditChange={() => void loadAudit()} />
          <ChangePasswordCard onAuditChange={() => void loadAudit()} />

          <Card className="overflow-hidden">
            <div className="flex flex-wrap items-center justify-between gap-3 border-b border-edge-subtle px-5 py-4">
              <div>
                <h2 className="font-display text-xl text-fg-primary">{t('settings.auditTitle')}</h2>
                <p className="mt-1 text-xs text-fg-subtle">{t('settings.auditDesc')}</p>
              </div>
              <Button
                variant="ghost"
                size="sm"
                onClick={() => void loadAudit({ showSpinner: true })}
                disabled={refreshingAudit}
              >
                <RefreshIcon className={cn('h-3.5 w-3.5', refreshingAudit && 'animate-spin')} />
                {t('common.refresh')}
              </Button>
            </div>
            <div className="max-h-[460px] overflow-y-auto scrollbar-thin">
              {loading ? (
                <div className="space-y-2 p-4">
                  {[0, 1, 2, 3].map((item) => (
                    <Skeleton key={item} className="h-10 w-full" />
                  ))}
                </div>
              ) : audit.length === 0 ? (
                <div className="p-6 text-center text-sm text-fg-subtle">
                  {t('settings.auditEmpty')}
                </div>
              ) : (
                audit.map((entry) => {
                  const labelKey = EVENT_LABEL_KEYS[entry.event];
                  return (
                    <div
                      key={entry.id}
                      className="flex items-start gap-3 border-b border-edge-subtle px-5 py-3 last:border-0"
                    >
                      <div className="mt-0.5 flex h-6 w-6 shrink-0 items-center justify-center rounded-md border border-edge bg-surface-subtle text-fg-subtle">
                        <EventIcon event={entry.event} />
                      </div>
                      <div className="min-w-0 flex-1">
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="text-xs text-fg-secondary">
                            {labelKey ? t(labelKey) : entry.event}
                          </span>
                          <span className="font-mono text-[10px] text-fg-subtle">{entry.event}</span>
                        </div>
                        <div className="mt-0.5 flex flex-wrap items-center gap-x-2 text-[10px] text-fg-subtle tabular-nums">
                          <span>{formatDateTime(entry.createdAt, locale)}</span>
                          <span>· {entry.actor}</span>
                          {entry.ip ? <span>· {entry.ip}</span> : null}
                        </div>
                      </div>
                    </div>
                  );
                })
              )}
            </div>
          </Card>
        </div>

        <div className="space-y-4 xl:sticky xl:top-6 xl:self-start">
          <Card className="p-5">
            <div className="flex items-center gap-2 text-xs font-medium text-fg-secondary">
              <MonitorIcon className="h-3.5 w-3.5 text-brass-300" />
              {t('theme.settingsTitle')}
            </div>
            <p className="mt-1.5 text-xs leading-relaxed text-fg-subtle">
              {t('theme.settingsDesc')}
            </p>
            <div className="mt-3">
              <ThemeSelector />
            </div>
          </Card>

          <Card className="p-5">
            <div className="text-xs font-medium text-fg-secondary">
              {t('settings.instanceHeading')}
            </div>
            <div className="mt-3 divide-y divide-edge-subtle text-xs">
              <KeyValueRow
                label={t('settings.rowOwner')}
                value={session?.owner?.email ?? '—'}
                className="gap-3 py-2 first:pt-0 last:pb-0"
              />
              <KeyValueRow
                label={t('settings.rowDomain')}
                value={session?.setup.domain ?? '—'}
                mono
                valueClassName="text-fg-secondary"
                className="gap-3 py-2 first:pt-0 last:pb-0"
              />
              <KeyValueRow
                label={t('settings.rowVersion')}
                value={CLAVIS_VERSION}
                mono
                valueClassName="text-fg-secondary"
                className="gap-3 py-2 first:pt-0 last:pb-0"
              />
              <KeyValueRow
                label={t('settings.rowWorker')}
                value={window.location.host}
                mono
                valueClassName="text-fg-secondary"
                className="gap-3 py-2 first:pt-0 last:pb-0"
              />
            </div>
          </Card>

          <Card className="p-5">
            <div className="flex items-center gap-2 text-xs font-medium text-fg-secondary">
              <ShieldIcon className="h-4 w-4 text-brass-300" />
              {t('settings.securityModelTitle')}
            </div>
            <div className="mt-3 space-y-2.5 text-xs leading-relaxed text-fg-subtle">
              <p>
                <span className="text-fg-secondary">{t('settings.secVaultTitle')}</span>{' '}
                {t('settings.secVaultBody')}
              </p>
              <p>
                <span className="text-fg-secondary">{t('settings.secOriginTitle')}</span>{' '}
                {t('settings.secOriginBody')}
              </p>
              <p>
                <span className="text-fg-secondary">{t('settings.secSenderTitle')}</span>{' '}
                {t('settings.secSenderBody')}
              </p>
            </div>
          </Card>

          <Callout tone="info" title={t('settings.selfHostedTitle')}>
            {t('settings.selfHostedBody')}
          </Callout>

          <div className="flex items-center gap-2 px-1 text-[11px] text-fg-subtle">
            <ShieldIcon className="h-3.5 w-3.5 shrink-0" />
            {t('settings.licenseNote')}
          </div>
        </div>
      </div>
    </>
  );
}

function ChecklistRow({
  done,
  icon,
  title,
  detail,
  doneLabel,
  pendingLabel,
}: {
  done: boolean;
  icon: ReactNode;
  title: string;
  detail: string;
  doneLabel: string;
  pendingLabel: string;
}) {
  return (
    <div className="flex items-center gap-3 rounded-lg border border-edge-subtle bg-surface-subtle px-3 py-2.5">
      <div
        className={
          done
            ? 'flex h-7 w-7 items-center justify-center rounded-md border border-mint-400/20 bg-mint-400/10 text-mint-300'
            : 'flex h-7 w-7 items-center justify-center rounded-md border border-edge bg-surface-subtle text-fg-subtle'
        }
      >
        {done ? <CheckIcon className="h-3.5 w-3.5" /> : icon}
      </div>
      <div className="min-w-0 flex-1">
        <div className="text-xs text-fg-secondary">{title}</div>
        <div className="mt-0.5 truncate font-mono text-[10px] text-fg-subtle">{detail}</div>
      </div>
      <Badge tone={done ? 'green' : 'neutral'}>{done ? doneLabel : pendingLabel}</Badge>
    </div>
  );
}

function EventIcon({ event }: { event: string }) {
  if (event.startsWith('mail.')) return <MailIcon className="h-3 w-3" />;
  if (event.startsWith('vault.')) return <VaultIcon className="h-3 w-3" />;
  if (event.startsWith('identity.')) return <KeyIcon className="h-3 w-3" />;
  if (event.startsWith('auth.')) return <LockIcon className="h-3 w-3" />;
  return <SettingsIcon className="h-3 w-3" />;
}
