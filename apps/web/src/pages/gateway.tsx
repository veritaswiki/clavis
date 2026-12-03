import { useCallback, useEffect, useMemo, useState } from 'react';
import {
  errorMessage,
  type AgentConnectionDTO,
  type ApprovalRequestDTO,
  type CapabilityTokenDTO,
  type CustodyAuditEntryDTO,
  type GatewaySummaryDTO,
  type IdentityDTO,
  type PermissionRuleDTO,
  type RealtimeEvent,
  type SecretShareDTO,
  type ServiceCredentialDTO,
  type ToolQuotaDTO,
  type ToolUsageDTO,
  type TrustWindowDTO,
  type WebAuthnCredentialDTO,
} from '@clavis/shared';
import { api } from '../lib/api';
import { formatTime } from '../lib/format';
import { gatewayApi } from '../lib/gateway-api';
import { useI18n } from '../lib/i18n';
import { useRealtime } from '../lib/realtime';
import { useToast } from '../lib/toast';
import { signBiometricApproval } from '../lib/webauthn';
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

type GatewayTab = 'services' | 'agents' | 'limits' | 'drafts' | 'activity' | 'share';

export function GatewayPage() {
  const { locale, t } = useI18n();
  const toast = useToast();
  const [tab, setTab] = useState<GatewayTab>('services');
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);

  const [summary, setSummary] = useState<GatewaySummaryDTO | null>(null);
  const [credentials, setCredentials] = useState<ServiceCredentialDTO[]>([]);
  const [identities, setIdentities] = useState<IdentityDTO[]>([]);
  const [agents, setAgents] = useState<AgentConnectionDTO[]>([]);
  const [rules, setRules] = useState<PermissionRuleDTO[]>([]);
  const [quotas, setQuotas] = useState<ToolQuotaDTO[]>([]);
  const [usage, setUsage] = useState<ToolUsageDTO[]>([]);
  const [audit, setAudit] = useState<CustodyAuditEntryDTO[]>([]);
  const [approvals, setApprovals] = useState<ApprovalRequestDTO[]>([]);
  const [trustWindows, setTrustWindows] = useState<TrustWindowDTO[]>([]);
  const [passkeys, setPasskeys] = useState<WebAuthnCredentialDTO[]>([]);
  const [shares, setShares] = useState<SecretShareDTO[]>([]);
  const [capabilities, setCapabilities] = useState<CapabilityTokenDTO[]>([]);

  const [resolvingId, setResolvingId] = useState<string | null>(null);
  const [credModalOpen, setCredModalOpen] = useState(false);
  const [editingCred, setEditingCred] = useState<ServiceCredentialDTO | null>(null);

  const loadAll = useCallback(
    async (options: { showSpinner?: boolean } = {}) => {
      if (options.showSpinner) setRefreshing(true);
      try {
        const [
          sum,
          creds,
          idents,
          ags,
          rls,
          qts,
          aud,
          apps,
          pks,
          shs,
          caps,
        ] = await Promise.all([
          gatewayApi.summary(),
          gatewayApi.listCredentials(),
          api.listIdentities(),
          gatewayApi.listAgents(),
          gatewayApi.listRules(),
          gatewayApi.listQuotas(),
          gatewayApi.listAudit(100),
          gatewayApi.listApprovals(),
          gatewayApi.listWebAuthn(),
          gatewayApi.listShares(),
          gatewayApi.listCapabilities(),
        ]);
        setSummary(sum);
        setCredentials(creds.items);
        setIdentities(idents.items);
        setAgents(ags.items);
        setRules(rls.items);
        setQuotas(qts.quotas);
        setUsage(qts.usage);
        setAudit(aud.items);
        setApprovals(apps.items);
        setTrustWindows(apps.trustWindows);
        setPasskeys(pks.items);
        setShares(shs.items);
        setCapabilities(caps.items);
      } catch (err) {
        toast.push(errorMessage(err, t('gw.errLoad')), 'error');
      } finally {
        setLoading(false);
        setRefreshing(false);
      }
    },
    [t, toast],
  );

  // Targeted domain refreshers avoid firing all 11 endpoints on every SSE event or tab action (ADR-006).
  const refreshServices = useCallback(async () => {
    try {
      const [sum, creds] = await Promise.all([gatewayApi.summary(), gatewayApi.listCredentials()]);
      setSummary(sum);
      setCredentials(creds.items);
    } catch (err) {
      toast.push(errorMessage(err, t('gw.errRefreshServices')), 'error');
    }
  }, [t, toast]);

  const refreshAgents = useCallback(async () => {
    try {
      const [sum, ags, rls, apps] = await Promise.all([
        gatewayApi.summary(),
        gatewayApi.listAgents(),
        gatewayApi.listRules(),
        gatewayApi.listApprovals(),
      ]);
      setSummary(sum);
      setAgents(ags.items);
      setRules(rls.items);
      setApprovals(apps.items);
      setTrustWindows(apps.trustWindows);
    } catch (err) {
      toast.push(errorMessage(err, t('gw.errRefreshAgents')), 'error');
    }
  }, [t, toast]);

  const refreshAfterCredentialDelete = useCallback(async () => {
    try {
      const [sum, creds, rls, qts, apps] = await Promise.all([
        gatewayApi.summary(),
        gatewayApi.listCredentials(),
        gatewayApi.listRules(),
        gatewayApi.listQuotas(),
        gatewayApi.listApprovals(),
      ]);
      setSummary(sum);
      setCredentials(creds.items);
      setRules(rls.items);
      setQuotas(qts.quotas);
      setUsage(qts.usage);
      setApprovals(apps.items);
      setTrustWindows(apps.trustWindows);
    } catch (err) {
      toast.push(errorMessage(err, t('gw.errRefreshState')), 'error');
    }
  }, [t, toast]);

  const refreshLimits = useCallback(async () => {
    try {
      const [sum, qts] = await Promise.all([gatewayApi.summary(), gatewayApi.listQuotas()]);
      setSummary(sum);
      setQuotas(qts.quotas);
      setUsage(qts.usage);
    } catch (err) {
      toast.push(errorMessage(err, t('gw.errRefreshLimits')), 'error');
    }
  }, [t, toast]);

  const refreshActivity = useCallback(async () => {
    try {
      const [sum, qts, aud] = await Promise.all([
        gatewayApi.summary(),
        gatewayApi.listQuotas(),
        gatewayApi.listAudit(100),
      ]);
      setSummary(sum);
      setQuotas(qts.quotas);
      setUsage(qts.usage);
      setAudit(aud.items);
    } catch {
      // Realtime activity refreshes fail quietly.
    }
  }, []);

  const refreshApprovals = useCallback(async () => {
    try {
      const [sum, apps, aud] = await Promise.all([
        gatewayApi.summary(),
        gatewayApi.listApprovals(),
        gatewayApi.listAudit(100),
      ]);
      setSummary(sum);
      setApprovals(apps.items);
      setTrustWindows(apps.trustWindows);
      setAudit(aud.items);
    } catch {
      // Realtime approval refreshes fail quietly.
    }
  }, []);

  const refreshShare = useCallback(async () => {
    try {
      const [sum, apps, pks, shs, caps] = await Promise.all([
        gatewayApi.summary(),
        gatewayApi.listApprovals(),
        gatewayApi.listWebAuthn(),
        gatewayApi.listShares(),
        gatewayApi.listCapabilities(),
      ]);
      setSummary(sum);
      setApprovals(apps.items);
      setTrustWindows(apps.trustWindows);
      setPasskeys(pks.items);
      setShares(shs.items);
      setCapabilities(caps.items);
    } catch (err) {
      toast.push(errorMessage(err, t('gw.errRefreshShare')), 'error');
    }
  }, [t, toast]);

  useEffect(() => {
    void loadAll();
  }, [loadAll]);

  useRealtime(
    useCallback(
      (event: RealtimeEvent) => {
        if (event.type === 'gateway.approval_requested') {
          toast.push(
            t('gw.toastApprovalRequested', {
              agent: event.agentName,
              service: event.service,
              scope: event.scopeSummary,
            }),
            'info',
          );
          void refreshApprovals();
        } else if (event.type === 'gateway.approval_resolved') {
          void refreshApprovals();
        } else if (event.type === 'gateway.activity') {
          void refreshActivity();
        }
      },
      [refreshActivity, refreshApprovals, t, toast],
    ),
  );

  const pendingApprovals = useMemo(
    () => approvals.filter((a) => a.status === 'pending'),
    [approvals],
  );

  const handleResolveApproval = async (
    approval: ApprovalRequestDTO,
    decision: 'approve' | 'refuse',
    trustWindowMinutes?: number,
  ) => {
    setResolvingId(approval.id);
    try {
      let assertion:
        | {
            credentialId: string;
            authenticatorData: string;
            clientDataJSON: string;
            signature: string;
          }
        | undefined;
      if (decision === 'approve' && passkeys.length > 0) {
        assertion = await signBiometricApproval(
          approval.challenge,
          passkeys.map((p) => p.credentialId),
        );
      }
      await gatewayApi.resolveApproval(approval.id, {
        decision,
        ...(trustWindowMinutes
          ? { trustWindowMinutes, trustWindowScope: 'read_only' as const }
          : {}),
        ...(assertion ? { assertion } : {}),
      });
      toast.push(
        decision === 'approve'
          ? trustWindowMinutes
            ? t('gw.toastApprovedWindow', {
                agent: approval.agentName,
                minutes: trustWindowMinutes,
              })
            : t('gw.toastApproved', { agent: approval.agentName, service: approval.service })
          : t('gw.toastRefused', { agent: approval.agentName }),
        decision === 'approve' ? 'success' : 'info',
      );
      await refreshApprovals();
    } catch (err) {
      toast.push(errorMessage(err, t('gw.errApproval')), 'error');
    } finally {
      setResolvingId(null);
    }
  };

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

      {/* Top Priority: Live Touch ID / Face ID Approval Cards (hidden when none pending) */}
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
                    onClick={() => handleResolveApproval(app, 'approve')}
                  >
                    <FingerprintIcon className="h-3.5 w-3.5" />
                    {t('gw.approveOnce')}
                  </Button>
                  <Button
                    variant="secondary"
                    size="sm"
                    className="whitespace-nowrap"
                    disabled={resolvingId === app.id}
                    onClick={() => handleResolveApproval(app, 'approve', 30)}
                  >
                    {t('gw.approve30m')}
                  </Button>
                  <Button
                    variant="danger"
                    size="sm"
                    className="whitespace-nowrap"
                    disabled={resolvingId === app.id}
                    onClick={() => handleResolveApproval(app, 'refuse')}
                  >
                    {t('gw.refuse')}
                  </Button>
                </div>
              </div>
            </div>
          ))}
        </section>
      ) : null}

      {/* Summary Strip */}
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

      {/* Sliding Segmented Navigation Bar */}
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
