import { useMemo, useState } from 'react';
import type { ServiceCredentialDTO } from '@clavis/shared';
import { formatTime } from '../lib/format';
import { useI18n } from '../lib/i18n';
import { CopyButton } from '../components/clavis-widgets';
import { GatewayActivityTab } from '../components/gateway/activity-tab';
import { GatewayAgentsTab } from '../components/gateway/agents-tab';
import { GatewayCredentialModal } from '../components/gateway/credential-modal';
import { GatewayDraftsTab } from '../components/gateway/drafts-tab';
import { GatewayLimitsTab } from '../components/gateway/limits-tab';
import { GatewayServicesTab } from '../components/gateway/services-tab';
import { GatewaySharePasskeysTab } from '../components/gateway/share-tab';
import { FingerprintIcon, PlusIcon, RefreshIcon } from '../components/icons';
import {
  AnimatedNumber,
  Badge,
  Button,
  Card,
  PageHeader,
  SegmentedControl,
  Skeleton,
  cn,
} from '../components/ui';
import { useGatewayData } from './use-gateway-data';

type GatewayTab = 'services' | 'agents' | 'limits' | 'drafts' | 'activity' | 'share';

export function GatewayPage() {
  const { locale, t } = useI18n();
  const [tab, setTab] = useState<GatewayTab>('services');
  const [credModalOpen, setCredModalOpen] = useState(false);
  const [editingCred, setEditingCred] = useState<ServiceCredentialDTO | null>(null);

  const {
    loading,
    refreshing,
    summary,
    setSummary,
    credentials,
    setCredentials,
    identities,
    agents,
    setAgents,
    rules,
    setRules,
    quotas,
    usage,
    audit,
    pendingApprovals,
    trustWindows,
    passkeys,
    shares,
    capabilities,
    resolvingId,
    loadAll,
    refreshServices,
    refreshAgents,
    refreshAfterCredentialDelete,
    refreshLimits,
    refreshActivity,
    refreshApprovals,
    refreshShare,
    resolveApproval,
  } = useGatewayData();

  const openCreateCredential = () => {
    setEditingCred(null);
    setCredModalOpen(true);
  };

  const openEditCredential = (cred: ServiceCredentialDTO) => {
    setEditingCred(cred);
    setCredModalOpen(true);
  };

  const mcpUrl = summary?.mcpUrl ?? `${window.location.origin}/mcp`;

  const gatewayTabOptions = useMemo(
    () =>
      [
        { value: 'services' as const, label: t('gw.tabServices'), count: credentials.length },
        { value: 'agents' as const, label: t('gw.tabAgents'), count: agents.length },
        { value: 'limits' as const, label: t('gw.tabLimits'), count: usage.length },
        { value: 'drafts' as const, label: t('gw.tabDrafts') },
        { value: 'activity' as const, label: t('gw.tabActivity'), count: audit.length },
        {
          value: 'share' as const,
          label: t('gw.tabShare'),
          count: passkeys.length + shares.length + capabilities.length,
        },
      ] as const,
    [
      credentials.length,
      agents.length,
      usage.length,
      audit.length,
      passkeys.length,
      shares.length,
      capabilities.length,
      t,
    ],
  );

  return (
    <div className="space-y-6">
      <PageHeader
        eyebrow={t('gw.eyebrow')}
        title={t('gw.title')}
        description={t('gw.desc')}
        actions={
          <div className="flex flex-wrap items-center gap-2">
            <Button
              variant="secondary"
              size="sm"
              onClick={() => void loadAll({ showSpinner: true })}
              disabled={refreshing}
            >
              <RefreshIcon className={cn('h-3.5 w-3.5', refreshing && 'animate-spin')} />
              {t('common.refresh')}
            </Button>
            <Button size="sm" onClick={openCreateCredential}>
              <PlusIcon className="h-4 w-4" />
              {t('gw.addKey')}
            </Button>
          </div>
        }
      />

      {pendingApprovals.length > 0 ? (
        <section aria-label={t('gw.pendingAria')} className="space-y-3">
          {pendingApprovals.map((app) => (
            <div
              key={app.id}
              className="animate-pop rounded-2xl border border-brass-300/40 bg-brass-300/[0.08] p-4 shadow-lg sm:p-5"
            >
              <div className="flex flex-col gap-4 sm:flex-row sm:items-center sm:justify-between">
                <div className="flex items-start gap-3">
                  <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-xl bg-brass-300/20 text-brass-200">
                    <FingerprintIcon className="h-5 w-5" />
                  </div>
                  <div>
                    <div className="flex flex-wrap items-center gap-2">
                      <Badge tone="brass">{t('gw.approvalRequested')}</Badge>
                      <span className="text-sm font-semibold text-mist-50">{app.agentName}</span>
                      <span className="text-xs text-mist-400">→ {app.service}</span>
                    </div>
                    <p className="mt-1 font-mono text-xs text-mist-200">{app.scopeSummary}</p>
                    <p className="mt-1 text-xs text-mist-400">
                      {t('gw.approvalExpires', {
                        time: formatTime(app.expiresAt, locale),
                        hint:
                          passkeys.length > 0
                            ? t('gw.approvalHintPasskey')
                            : t('gw.approvalHintNoPasskey'),
                      })}
                    </p>
                  </div>
                </div>
                <div className="flex shrink-0 flex-wrap items-center gap-2">
                  <Button
                    size="sm"
                    className="whitespace-nowrap"
                    loading={resolvingId === app.id}
                    onClick={() => void resolveApproval(app, 'approve')}
                  >
                    <FingerprintIcon className="h-3.5 w-3.5" />
                    {t('gw.approveOnce')}
                  </Button>
                  <Button
                    variant="secondary"
                    size="sm"
                    className="whitespace-nowrap"
                    disabled={resolvingId === app.id}
                    onClick={() => void resolveApproval(app, 'approve', 30)}
                  >
                    {t('gw.approve30m')}
                  </Button>
                  <Button
                    variant="danger"
                    size="sm"
                    className="whitespace-nowrap"
                    disabled={resolvingId === app.id}
                    onClick={() => void resolveApproval(app, 'refuse')}
                  >
                    {t('gw.refuse')}
                  </Button>
                </div>
              </div>
            </div>
          ))}
        </section>
      ) : null}

      <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
        <button
          type="button"
          onClick={() => setTab('services')}
          className="interactive-lift rounded-2xl border border-white/[0.08] bg-ink-900/70 p-4 text-left hover:border-brass-300/30"
        >
          <div className="text-[11px] uppercase tracking-[0.14em] text-mist-500">
            {t('gw.statKeys')}
          </div>
          <div className="mt-2 font-display text-2xl text-mist-50 tabular-nums">
            <AnimatedNumber value={summary?.credentialCount ?? credentials.length} />
          </div>
          <div className="mt-1 text-xs text-mist-400">{t('gw.statKeysSub')}</div>
        </button>

        <button
          type="button"
          onClick={() => setTab('agents')}
          className="interactive-lift rounded-2xl border border-white/[0.08] bg-ink-900/70 p-4 text-left hover:border-brass-300/30"
        >
          <div className="text-[11px] uppercase tracking-[0.14em] text-mist-500">
            {t('gw.statAgents')}
          </div>
          <div className="mt-2 font-display text-2xl text-mist-50 tabular-nums">
            <AnimatedNumber value={summary?.activeAgentCount ?? 0} />
          </div>
          <div className="mt-1 text-xs text-mist-400">
            {t('gw.statAgentsSub', { count: agents.length })}
          </div>
        </button>

        <button
          type="button"
          onClick={() => setTab('limits')}
          className="interactive-lift rounded-2xl border border-white/[0.08] bg-ink-900/70 p-4 text-left hover:border-brass-300/30"
        >
          <div className="text-[11px] uppercase tracking-[0.14em] text-mist-500">
            {t('gw.statUsage')}
          </div>
          <div className="mt-2 flex items-baseline gap-2">
            <span className="font-display text-2xl text-mist-50 tabular-nums">
              <AnimatedNumber value={summary?.callsToday ?? 0} />
            </span>
            <span className="font-mono text-xs text-mist-400 tabular-nums">
              ${(summary?.costTodayUsd ?? 0).toFixed(2)}
            </span>
          </div>
          <div className="mt-1 text-xs text-mist-400">
            {summary && summary.stoppedToolsToday > 0 ? (
              <span className="text-coral-300">
                {summary.stoppedToolsToday === 1
                  ? t('gw.statStoppedOne')
                  : t('gw.statStoppedMany', { count: summary.stoppedToolsToday })}
              </span>
            ) : (
              t('gw.statBreakersHealthy')
            )}
          </div>
        </button>

        <Card className="min-w-0 p-4">
          <div className="flex flex-wrap items-center justify-between gap-x-2 gap-y-1">
            <span className="whitespace-nowrap text-[11px] uppercase tracking-[0.12em] text-mist-500">
              {t('gw.remoteMcp')}
            </span>
            <CopyButton
              value={mcpUrl}
              label={t('gw.copyUrl')}
              toastLabel={t('gw.mcpUrlToast')}
              className="shrink-0 whitespace-nowrap"
            />
          </div>
          <div className="mt-2 truncate font-mono text-xs text-brass-200" title={mcpUrl}>
            {mcpUrl}
          </div>
          <div className="mt-1.5 text-xs text-mist-400">{t('gw.mcpDesc')}</div>
        </Card>
      </div>

      <SegmentedControl
        options={gatewayTabOptions}
        value={tab}
        onChange={setTab}
        ariaLabel={t('gw.sectionsAria')}
        size="md"
        fullWidth
        className="w-full"
      />

      {loading ? (
        <div className="grid gap-4 md:grid-cols-2">
          {[0, 1].map((item) => (
            <Card key={item} className="p-5">
              <Skeleton className="h-5 w-40" />
              <Skeleton className="mt-3 h-24 w-full" />
              <Skeleton className="mt-4 h-8 w-full" />
            </Card>
          ))}
        </div>
      ) : null}

      {!loading && tab === 'services' ? (
        <GatewayServicesTab
          credentials={credentials}
          identities={identities}
          onCredentialsChange={setCredentials}
          onAddCredential={openCreateCredential}
          onEditCredential={openEditCredential}
          onRefreshServices={refreshServices}
          onCredentialDeleted={refreshAfterCredentialDelete}
          onRefreshActivity={refreshActivity}
        />
      ) : null}

      {!loading && tab === 'agents' ? (
        <GatewayAgentsTab
          agents={agents}
          credentials={credentials}
          rules={rules}
          mcpUrl={mcpUrl}
          onAgentsChange={setAgents}
          onRulesChange={setRules}
          onActiveAgentCountChange={(activeAgentCount) =>
            setSummary((prev) => (prev ? { ...prev, activeAgentCount } : prev))
          }
          onRefreshAgents={refreshAgents}
          onRefreshApprovals={refreshApprovals}
        />
      ) : null}

      {!loading && tab === 'limits' ? (
        <GatewayLimitsTab
          credentials={credentials}
          quotas={quotas}
          usage={usage}
          onRefreshLimits={refreshLimits}
        />
      ) : null}

      {!loading && tab === 'drafts' ? (
        <GatewayDraftsTab
          identities={identities}
          credentials={credentials}
          agents={agents}
          onRefreshActivity={refreshActivity}
        />
      ) : null}

      {!loading && tab === 'activity' ? <GatewayActivityTab audit={audit} /> : null}

      {!loading && tab === 'share' ? (
        <GatewaySharePasskeysTab
          credentials={credentials}
          passkeys={passkeys}
          trustWindows={trustWindows}
          shares={shares}
          capabilities={capabilities}
          onRefresh={refreshShare}
        />
      ) : null}

      <GatewayCredentialModal
        open={credModalOpen}
        editingCred={editingCred}
        agents={agents}
        identities={identities}
        onClose={() => setCredModalOpen(false)}
        onSaved={refreshServices}
      />
    </div>
  );
}
