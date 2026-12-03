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
import { gatewayApi } from '../lib/gateway-api';
import { useI18n } from '../lib/i18n';
import { useRealtime } from '../lib/realtime';
import { useToast } from '../lib/toast';
import { signBiometricApproval } from '../lib/webauthn';

/**
 * State, eager domain loaders, targeted SSE refreshers, and biometric approval
 * resolution for `/gateway`. Lives under `pages/` to respect `boundary:web-layer`.
 */
export function useGatewayData() {
  const { t } = useI18n();
  const toast = useToast();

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
    },
    [passkeys, refreshApprovals, t, toast],
  );

  return {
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
  };
}
