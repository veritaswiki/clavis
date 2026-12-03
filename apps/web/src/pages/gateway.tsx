import { useMemo, useState } from 'react';
import type { ServiceCredentialDTO } from '@clavis/shared/gateway/types';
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
  SkeletonCard,
  cn,
} from '../components/ui';
import { useGatewayData, type GatewayTab } from './use-gateway-data';

export function GatewayPage() {
  const { locale, t } = useI18n();
  const [tab, setTab] = useState<GatewayTab>('services');
  const [credModalOpen, setCredModalOpen] = useState(false);
  const [editingCred, setEditingCred] = useState<ServiceCredentialDTO | null>(null);

  const {
    loading,
    tabLoading,
    loadedTabs,
    ensureTabLoaded,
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
  } = useGatewayData(tab, { needAgents: credModalOpen });

  const openCreateCredential = () => {
    setEditingCred(null);
    setCredModalOpen(true);
  };

  const openEditCredential = (cred: ServiceCredentialDTO) => {
    setEditingCred(cred);
    setCredModalOpen(true);
  };

  const handleTabChange = (nextTab: GatewayTab) => {
    setTab(nextTab);
    if (!loading) void ensureTabLoaded(nextTab);
  };

  const mcpUrl =
    summary?.mcpUrl ?? `${typeof window !== 'undefined' ? window.location.origin : ''}/mcp`;

  const agentsLoaded = loadedTabs.has('agents');
  const limitsLoaded = loadedTabs.has('limits');
  const activityLoaded = loadedTabs.has('activity');
  const shareLoaded = loadedTabs.has('share');

  const gatewayTabOptions = useMemo(
    () =>
      [
        {
          value: 'services' as const,
          label: t('gw.tabServices'),
          count: summary?.credentialCount ?? credentials.length,
        },
        {
          value: 'agents' as const,
          label: t('gw.tabAgents'),
          count: agentsLoaded ? agents.length : summary?.activeAgentCount,
        },
        {
          value: 'limits' as const,
          label: t('gw.tabLimits'),
          count: limitsLoaded ? usage.length : undefined,
        },
        { value: 'drafts' as const, label: t('gw.tabDrafts') },
        {
          value: 'activity' as const,
          label: t('gw.tabActivity'),
          count: activityLoaded ? audit.length : undefined,
        },
        {
          value: 'share' as const,
          label: t('gw.tabShare'),
          count: shareLoaded
            ? passkeys.length + shares.length + capabilities.length
            : undefined,
        },
      ] as const,
    [
      summary?.credentialCount,
      summary?.activeAgentCount,
      credentials.length,
      agentsLoaded,
      agents.length,
      limitsLoaded,
      usage.length,
      activityLoaded,
      audit.length,
      shareLoaded,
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
                      <span className="text-sm font-semibold text-fg-primary">{app.agentName}</span>
                      <span className="text-xs text-fg-muted">→ {app.service}</span>
                    </div>
                    <p className="mt-1 font-mono text-xs text-fg-secondary">{app.scopeSummary}</p>
                    <p className="mt-1 text-xs text-fg-muted">
                      {t('gw.approvalExpires', {
                        time: formatTime(app.expiresAt, locale),
                        hint:
                          (summary?.passkeyCount ?? passkeys.length) > 0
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
          onClick={() => handleTabChange('services')}
          className="surface-card interactive-lift rounded-2xl border p-4 text-left hover:border-edge-accent"
        >
          <div className="text-[11px] uppercase tracking-[0.14em] text-fg-subtle">
            {t('gw.statKeys')}
          </div>
          <div className="mt-2 font-display text-2xl tracking-tight text-fg-primary tabular-nums">
            <AnimatedNumber value={summary?.credentialCount ?? credentials.length} />
          </div>
          <div className="mt-1 text-xs text-fg-muted">{t('gw.statKeysSub')}</div>
        </button>

        <button
          type="button"
          onClick={() => handleTabChange('agents')}
          className="surface-card interactive-lift rounded-2xl border p-4 text-left hover:border-edge-accent"
        >
          <div className="text-[11px] uppercase tracking-[0.14em] text-fg-subtle">
            {t('gw.statAgents')}
          </div>
          <div className="mt-2 font-display text-2xl tracking-tight text-fg-primary tabular-nums">
            <AnimatedNumber value={summary?.activeAgentCount ?? 0} />
          </div>
          <div className="mt-1 text-xs text-fg-muted">
            {t('gw.statAgentsSub', {
              count: agentsLoaded ? agents.length : (summary?.activeAgentCount ?? 0),
            })}
          </div>
        </button>

        <button
          type="button"
          onClick={() => handleTabChange('limits')}
          className="surface-card interactive-lift rounded-2xl border p-4 text-left hover:border-edge-accent"
        >
          <div className="text-[11px] uppercase tracking-[0.14em] text-fg-subtle">
            {t('gw.statUsage')}
          </div>
          <div className="mt-2 flex items-baseline gap-2">
            <span className="font-display text-2xl tracking-tight text-fg-primary tabular-nums">
              <AnimatedNumber value={summary?.callsToday ?? 0} />
            </span>
            <span className="font-mono text-xs text-fg-muted tabular-nums">
              ${(summary?.costTodayUsd ?? 0).toFixed(2)}
            </span>
          </div>
          <div className="mt-1 text-xs text-fg-muted">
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
            <span className="whitespace-nowrap text-[11px] uppercase tracking-[0.12em] text-fg-subtle">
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
          <div className="mt-1.5 text-xs text-fg-muted">{t('gw.mcpDesc')}</div>
        </Card>
      </div>

      <SegmentedControl
        options={gatewayTabOptions}
        value={tab}
        onChange={handleTabChange}
        ariaLabel={t('gw.sectionsAria')}
        size="md"
        className="w-fit max-w-full"
      />

      {loading || tabLoading ? (
        <div className="grid gap-4 md:grid-cols-2">
          <SkeletonCard />
          <SkeletonCard />
        </div>
      ) : null}

      {!loading && !tabLoading && tab === 'services' ? (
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

      {!loading && !tabLoading && tab === 'agents' ? (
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

      {!loading && !tabLoading && tab === 'limits' ? (
        <GatewayLimitsTab
          credentials={credentials}
          quotas={quotas}
          usage={usage}
          onRefreshLimits={refreshLimits}
        />
      ) : null}

      {!loading && !tabLoading && tab === 'drafts' ? (
        <GatewayDraftsTab
          identities={identities}
          credentials={credentials}
          agents={agents}
          onRefreshActivity={refreshActivity}
        />
      ) : null}

      {!loading && !tabLoading && tab === 'activity' ? <GatewayActivityTab audit={audit} /> : null}

      {!loading && !tabLoading && tab === 'share' ? (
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
