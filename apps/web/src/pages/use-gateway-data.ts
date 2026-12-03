import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { errorMessage } from '@clavis/shared/format';
import type {
  AgentConnectionDTO,
  ApprovalRequestDTO,
  CapabilityTokenDTO,
  CustodyAuditEntryDTO,
  GatewaySummaryDTO,
  PermissionRuleDTO,
  SecretShareDTO,
  ServiceCredentialDTO,
  ToolQuotaDTO,
  ToolUsageDTO,
  TrustWindowDTO,
  WebAuthnCredentialDTO,
} from '@clavis/shared/gateway/types';
import type { IdentityDTO, RealtimeEvent } from '@clavis/shared/types';
import { gatewayApi, publishGatewaySummary } from '../lib/gateway-api';
import {
  fetchGatewayMountData,
  fetchGatewayTabData,
  type GatewayDataDeps,
  type GatewayTab,
  type GatewayTabDataPatch,
} from '../lib/gateway-loaders';
import { useI18n } from '../lib/i18n';
import { useRealtime } from '../lib/realtime';
import { useToast } from '../lib/toast';
import { signBiometricApproval } from '../lib/webauthn';

export {
  fetchGatewayMountData,
  fetchGatewayTabData,
  type GatewayDataDeps,
  type GatewayTab,
  type GatewayTabDataPatch,
};

/**
 * State, lazy per-tab domain loaders, targeted SSE refreshers, and biometric
 * approval resolution for `/gateway`. Lives under `pages/` to respect `boundary:web-layer`.
 */
export function useGatewayData(
  activeTab: GatewayTab = 'services',
  options: { needAgents?: boolean } = {},
) {
  const { t } = useI18n();
  const tRef = useRef(t);
  tRef.current = t;
  const toast = useToast();

  const [loading, setLoading] = useState(true);
  const [loadingTabs, setLoadingTabs] = useState<ReadonlySet<GatewayTab>>(() => new Set());
  const [refreshing, setRefreshing] = useState(false);
  const [loadedTabs, setLoadedTabs] = useState<ReadonlySet<GatewayTab>>(() => new Set());
  const loadedTabsRef = useRef<Set<GatewayTab>>(new Set());
  const inFlightTabsRef = useRef<Set<GatewayTab>>(new Set());
  const initialTabRef = useRef<GatewayTab>(activeTab);
  const activeTabRef = useRef<GatewayTab>(activeTab);
  activeTabRef.current = activeTab;
  const tabLoading = loadingTabs.has(activeTab);

  const [summary, setSummaryState] = useState<GatewaySummaryDTO | null>(null);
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

  const setSummary = useCallback(
    (next: GatewaySummaryDTO | null | ((prev: GatewaySummaryDTO | null) => GatewaySummaryDTO | null)) => {
      setSummaryState((prev) => {
        const resolved = typeof next === 'function' ? next(prev) : next;
        if (resolved) publishGatewaySummary(resolved);
        return resolved;
      });
    },
    [],
  );

  const applyPatch = useCallback(
    (patch: GatewayTabDataPatch) => {
      if (patch.summary !== undefined) setSummary(patch.summary);
      if (patch.credentials !== undefined) setCredentials(patch.credentials);
      if (patch.identities !== undefined) setIdentities(patch.identities);
      if (patch.agents !== undefined) setAgents(patch.agents);
      if (patch.rules !== undefined) setRules(patch.rules);
      if (patch.quotas !== undefined) setQuotas(patch.quotas);
      if (patch.usage !== undefined) setUsage(patch.usage);
      if (patch.audit !== undefined) setAudit(patch.audit);
      if (patch.approvals !== undefined) setApprovals(patch.approvals);
      if (patch.trustWindows !== undefined) setTrustWindows(patch.trustWindows);
      if (patch.passkeys !== undefined) setPasskeys(patch.passkeys);
      if (patch.shares !== undefined) setShares(patch.shares);
      if (patch.capabilities !== undefined) setCapabilities(patch.capabilities);
    },
    [setSummary],
  );

  const markTabLoaded = useCallback((tab: GatewayTab) => {
    if (loadedTabsRef.current.has(tab)) return;
    loadedTabsRef.current.add(tab);
    setLoadedTabs(new Set(loadedTabsRef.current));
  }, []);

  const ensureTabLoaded = useCallback(
    async (tab: GatewayTab) => {
      if (loadedTabsRef.current.has(tab) || inFlightTabsRef.current.has(tab)) return;
      inFlightTabsRef.current.add(tab);
      setLoadingTabs((prev) => {
        if (prev.has(tab)) return prev;
        const next = new Set(prev);
        next.add(tab);
        return next;
      });
      try {
        const patch = await fetchGatewayTabData(tab);
        applyPatch(patch);
        markTabLoaded(tab);
      } catch (err) {
        toast.push(errorMessage(err, tRef.current('gw.errLoad')), 'error');
      } finally {
        inFlightTabsRef.current.delete(tab);
        setLoadingTabs((prev) => {
          if (!prev.has(tab)) return prev;
          const next = new Set(prev);
          next.delete(tab);
          return next;
        });
      }
    },
    [applyPatch, markTabLoaded, toast],
  );

  // Initial mount: fetch ONLY summary + active tab (default `services` = 3 requests).
  useEffect(() => {
    let cancelled = false;
    const mountTab = initialTabRef.current;
    inFlightTabsRef.current.add(mountTab);
    void fetchGatewayMountData(mountTab)
      .then((patch) => {
        if (cancelled) return;
        applyPatch(patch);
        markTabLoaded(mountTab);
      })
      .catch((err) => {
        if (!cancelled) toast.push(errorMessage(err, tRef.current('gw.errLoad')), 'error');
      })
      .finally(() => {
        inFlightTabsRef.current.delete(mountTab);
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [applyPatch, markTabLoaded, toast]);

  // Lazily fetch tab data on first visit; cached for subsequent visits.
  useEffect(() => {
    if (loading) return;
    void ensureTabLoaded(activeTab);
  }, [activeTab, ensureTabLoaded, loading]);

  // Credential modal needs the agent list for assignment; load it lazily only when opened.
  useEffect(() => {
    if (!options.needAgents || loading) return;
    if (loadedTabsRef.current.has('agents') || loadedTabsRef.current.has('drafts')) return;
    void gatewayApi
      .listAgents()
      .then((res) => setAgents(res.items))
      .catch(() => undefined);
  }, [loading, options.needAgents]);

  // Manual Refresh: refresh summary + current active tab and invalidate unvisited caches.
  const loadAll = useCallback(
    async (opts: { showSpinner?: boolean } = {}) => {
      if (opts.showSpinner) setRefreshing(true);
      const currentTab = activeTabRef.current;
      try {
        const patch = await fetchGatewayMountData(currentTab);
        applyPatch(patch);
        loadedTabsRef.current = new Set([currentTab]);
        setLoadedTabs(new Set(loadedTabsRef.current));
      } catch (err) {
        toast.push(errorMessage(err, t('gw.errLoad')), 'error');
      } finally {
        setLoading(false);
        setRefreshing(false);
      }
    },
    [applyPatch, t, toast],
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
  }, [setSummary, t, toast]);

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
      markTabLoaded('agents');
    } catch (err) {
      toast.push(errorMessage(err, t('gw.errRefreshAgents')), 'error');
    }
  }, [markTabLoaded, setSummary, t, toast]);

  const refreshAfterCredentialDelete = useCallback(async () => {
    try {
      const agentsLoaded = loadedTabsRef.current.has('agents');
      const limitsLoaded = loadedTabsRef.current.has('limits');
      const [sum, creds, rls, qts, apps] = await Promise.all([
        gatewayApi.summary(),
        gatewayApi.listCredentials(),
        agentsLoaded ? gatewayApi.listRules() : Promise.resolve(null),
        limitsLoaded ? gatewayApi.listQuotas() : Promise.resolve(null),
        agentsLoaded || loadedTabsRef.current.has('share') || (summary?.pendingApprovalCount ?? 0) > 0
          ? gatewayApi.listApprovals()
          : Promise.resolve(null),
      ]);
      setSummary(sum);
      setCredentials(creds.items);
      if (rls) setRules(rls.items);
      if (qts) {
        setQuotas(qts.quotas);
        setUsage(qts.usage);
      }
      if (apps) {
        setApprovals(apps.items);
        setTrustWindows(apps.trustWindows);
      }
    } catch (err) {
      toast.push(errorMessage(err, t('gw.errRefreshState')), 'error');
    }
  }, [setSummary, summary?.pendingApprovalCount, t, toast]);

  const refreshLimits = useCallback(async () => {
    try {
      const [sum, qts] = await Promise.all([gatewayApi.summary(), gatewayApi.listQuotas()]);
      setSummary(sum);
      setQuotas(qts.quotas);
      setUsage(qts.usage);
      markTabLoaded('limits');
    } catch (err) {
      toast.push(errorMessage(err, t('gw.errRefreshLimits')), 'error');
    }
  }, [markTabLoaded, setSummary, t, toast]);

  const refreshActivity = useCallback(async () => {
    try {
      const limitsLoaded = loadedTabsRef.current.has('limits');
      const activityLoaded = loadedTabsRef.current.has('activity');
      const [sum, qts, aud] = await Promise.all([
        gatewayApi.summary(),
        limitsLoaded ? gatewayApi.listQuotas() : Promise.resolve(null),
        activityLoaded ? gatewayApi.listAudit(100) : Promise.resolve(null),
      ]);
      setSummary(sum);
      if (qts) {
        setQuotas(qts.quotas);
        setUsage(qts.usage);
      }
      if (aud) setAudit(aud.items);
    } catch {
      // Realtime activity refreshes fail quietly.
    }
  }, [setSummary]);

  const refreshApprovals = useCallback(async () => {
    try {
      const activityLoaded = loadedTabsRef.current.has('activity');
      const [sum, apps, aud] = await Promise.all([
        gatewayApi.summary(),
        gatewayApi.listApprovals(),
        activityLoaded ? gatewayApi.listAudit(100) : Promise.resolve(null),
      ]);
      setSummary(sum);
      setApprovals(apps.items);
      setTrustWindows(apps.trustWindows);
      if (aud) setAudit(aud.items);
    } catch {
      // Realtime approval refreshes fail quietly.
    }
  }, [setSummary]);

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
      markTabLoaded('share');
    } catch (err) {
      toast.push(errorMessage(err, t('gw.errRefreshShare')), 'error');
    }
  }, [markTabLoaded, setSummary, t, toast]);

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

  const resolveApproval = useCallback(
    async (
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
        let activePasskeys = passkeys;
        if (decision === 'approve' && activePasskeys.length === 0 && (summary?.passkeyCount ?? 0) > 0) {
          const loaded = await gatewayApi.listWebAuthn();
          activePasskeys = loaded.items;
          setPasskeys(activePasskeys);
        }
        if (decision === 'approve' && activePasskeys.length > 0) {
          assertion = await signBiometricApproval(
            approval.challenge,
            activePasskeys.map((p) => p.credentialId),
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
    },
    [passkeys, refreshApprovals, summary?.passkeyCount, t, toast],
  );

  return {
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
  };
}
