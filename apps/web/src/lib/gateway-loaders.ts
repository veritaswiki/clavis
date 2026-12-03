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
import type { IdentityDTO } from '@clavis/shared/types';
import { api } from './api';
import { gatewayApi } from './gateway-api';

export type GatewayTab = 'services' | 'agents' | 'limits' | 'drafts' | 'activity' | 'share';

export interface GatewayDataDeps {
  gatewayApi: Pick<
    typeof gatewayApi,
    | 'summary'
    | 'listCredentials'
    | 'listAgents'
    | 'listRules'
    | 'listQuotas'
    | 'listAudit'
    | 'listApprovals'
    | 'listWebAuthn'
    | 'listShares'
    | 'listCapabilities'
  >;
  api: Pick<typeof api, 'listIdentities'>;
}

export interface GatewayTabDataPatch {
  summary?: GatewaySummaryDTO;
  credentials?: ServiceCredentialDTO[];
  identities?: IdentityDTO[];
  agents?: AgentConnectionDTO[];
  rules?: PermissionRuleDTO[];
  quotas?: ToolQuotaDTO[];
  usage?: ToolUsageDTO[];
  audit?: CustodyAuditEntryDTO[];
  approvals?: ApprovalRequestDTO[];
  trustWindows?: TrustWindowDTO[];
  passkeys?: WebAuthnCredentialDTO[];
  shares?: SecretShareDTO[];
  capabilities?: CapabilityTokenDTO[];
}

const defaultDeps: GatewayDataDeps = { gatewayApi, api };

/**
 * Fetch only the endpoints required for a single `/gateway` tab.
 * Keeps mount and tab switches lean instead of firing all 11 endpoints eagerly.
 */
export async function fetchGatewayTabData(
  tab: GatewayTab,
  deps: GatewayDataDeps = defaultDeps,
): Promise<GatewayTabDataPatch> {
  switch (tab) {
    case 'services': {
      const [creds, idents] = await Promise.all([
        deps.gatewayApi.listCredentials(),
        deps.api.listIdentities(),
      ]);
      return { credentials: creds.items, identities: idents.items };
    }
    case 'agents': {
      const [ags, rls, apps] = await Promise.all([
        deps.gatewayApi.listAgents(),
        deps.gatewayApi.listRules(),
        deps.gatewayApi.listApprovals(),
      ]);
      return {
        agents: ags.items,
        rules: rls.items,
        approvals: apps.items,
        trustWindows: apps.trustWindows,
      };
    }
    case 'limits': {
      const qts = await deps.gatewayApi.listQuotas();
      return { quotas: qts.quotas, usage: qts.usage };
    }
    case 'drafts': {
      const ags = await deps.gatewayApi.listAgents();
      return { agents: ags.items };
    }
    case 'activity': {
      const aud = await deps.gatewayApi.listAudit(100);
      return { audit: aud.items };
    }
    case 'share': {
      const [apps, pks, shs, caps] = await Promise.all([
        deps.gatewayApi.listApprovals(),
        deps.gatewayApi.listWebAuthn(),
        deps.gatewayApi.listShares(),
        deps.gatewayApi.listCapabilities(),
      ]);
      return {
        approvals: apps.items,
        trustWindows: apps.trustWindows,
        passkeys: pks.items,
        shares: shs.items,
        capabilities: caps.items,
      };
    }
  }
}

/**
 * Initial `/gateway` mount loader: fetches ONLY `summary` + the active tab's data
 * (3 requests on the default `services` tab, down from 11 parallel requests).
 * Pending approvals are fetched only when `summary.pendingApprovalCount > 0`.
 */
export async function fetchGatewayMountData(
  initialTab: GatewayTab = 'services',
  deps: GatewayDataDeps = defaultDeps,
): Promise<GatewayTabDataPatch & { summary: GatewaySummaryDTO }> {
  const [summary, tabPatch] = await Promise.all([
    deps.gatewayApi.summary(),
    fetchGatewayTabData(initialTab, deps),
  ]);
  if (summary.pendingApprovalCount > 0 && tabPatch.approvals === undefined) {
    const apps = await deps.gatewayApi.listApprovals();
    return {
      ...tabPatch,
      summary,
      approvals: apps.items,
      trustWindows: apps.trustWindows,
    };
  }
  return { ...tabPatch, summary };
}
