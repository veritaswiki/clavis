import {
  useCallback,
  useEffect,
  useMemo,
  useRef,
  useState,
  type Dispatch,
  type SetStateAction,
} from 'react';
import {
  errorMessage,
  type AgentConnectionDTO,
  type ApiPermissionTier,
  type MailPermissionTier,
  type PermissionRuleDTO,
  type ServiceCredentialDTO,
} from '@clavis/shared';
import { formatDate, formatRelative as relativeTime } from '../../lib/format';
import { gatewayApi } from '../../lib/gateway-api';
import { useI18n } from '../../lib/i18n';
import { useToast } from '../../lib/toast';
import { BoltIcon, CpuIcon, PlusIcon, TrashIcon } from '../icons';
import { ConfirmModal } from '../modal';
import { Badge, Button, Card, EmptyState, cn } from '../ui';
import { ConnectAgentModal } from './connect-agent-modal';
import {
  PermissionRow,
  formatStatusLabel,
  getApiTierLabel,
  getApiTiers,
  getMailTiers,
  ruleCompositeKey,
} from './shared';

export function GatewayAgentsTab({
  agents,
  credentials,
  rules,
  mcpUrl,
  onAgentsChange,
  onRulesChange,
  onActiveAgentCountChange,
  onRefreshAgents,
  onRefreshApprovals,
}: {
  agents: AgentConnectionDTO[];
  credentials: ReadonlyArray<ServiceCredentialDTO>;
  rules: PermissionRuleDTO[];
  mcpUrl: string;
  onAgentsChange: Dispatch<SetStateAction<AgentConnectionDTO[]>>;
  onRulesChange: Dispatch<SetStateAction<PermissionRuleDTO[]>>;
  onActiveAgentCountChange: (count: number) => void;
  onRefreshAgents: () => Promise<void>;
  onRefreshApprovals: () => Promise<void>;
}) {
  const { locale, t } = useI18n();
  const toast = useToast();
  const apiTiers = useMemo(() => getApiTiers(t), [t]);
  const mailTiers = useMemo(() => getMailTiers(t), [t]);
  const [selectedAgentId, setSelectedAgentId] = useState<string | null>(() => agents[0]?.id ?? null);
  const [busyAgentIds, setBusyAgentIds] = useState<Set<string>>(() => new Set());
  const [deleteTarget, setDeleteTarget] = useState<AgentConnectionDTO | null>(null);
  const [deleting, setDeleting] = useState(false);
  const [agentModalOpen, setAgentModalOpen] = useState(false);

  const agentsRef = useRef<AgentConnectionDTO[]>(agents);
  agentsRef.current = agents;
  const rulesRef = useRef<PermissionRuleDTO[]>(rules);
  rulesRef.current = rules;
  const ruleSeqRef = useRef(new Map<string, number>());

  useEffect(() => {
    setSelectedAgentId((prev) =>
      prev && agents.some((a) => a.id === prev) ? prev : agents[0]?.id ?? null,
    );
  }, [agents]);

  const selectedAgent = useMemo(
    () => agents.find((a) => a.id === selectedAgentId) ?? null,
    [agents, selectedAgentId],
  );

  // Only show service groups that actually exist in user's custodied credentials
  const serviceGroups = useMemo(() => {
    const set = new Set<string>();
    for (const c of credentials) set.add(c.groupName);
    return [...set].sort();
  }, [credentials]);

  const setAgentBusy = useCallback((id: string, busy: boolean) => {
    setBusyAgentIds((curr) => {
      const next = new Set(curr);
      if (busy) next.add(id);
      else next.delete(id);
      return next;
    });
  }, []);

  const applyAgentKill = useCallback(
    async (
      agentId: string,
      nextKilled: boolean,
      offerUndo: boolean,
      expectedKilled?: boolean,
    ) => {
      const live = agentsRef.current.find((a) => a.id === agentId);
      if (!live) return;
      if (expectedKilled !== undefined && (live.status === 'killed') !== expectedKilled) return;
      const wasKilled = live.status === 'killed';
      setAgentBusy(agentId, true);
      onAgentsChange((list) =>
        list.map((a) =>
          a.id === agentId
            ? { ...a, status: nextKilled ? 'killed' : a.lastActiveAt ? 'connected' : 'not_connected' }
            : a,
        ),
      );
      try {
        const updated = await gatewayApi.killAgent(agentId, nextKilled);
        onAgentsChange((list) => {
          const nextAgents = list.map((a) => (a.id === updated.id ? updated : a));
          const liveActiveCount = nextAgents.filter(
            (a) => a.status === 'connected' || a.status === 'not_connected',
          ).length;
          onActiveAgentCountChange(liveActiveCount);
          return nextAgents;
        });
        if (nextKilled) {
          void onRefreshApprovals();
        }
        toast.push(
          nextKilled
            ? t('gwAg.toastKilled', { name: updated.name })
            : t('gwAg.toastReenabled', { name: updated.name }),
          nextKilled ? 'info' : 'success',
          offerUndo
            ? {
                action: {
                  label: t('common.undo'),
                  onClick: () => void applyAgentKill(updated.id, wasKilled, false, nextKilled),
                },
              }
            : undefined,
        );
      } catch (err) {
        toast.push(errorMessage(err, t('gwAg.errToggle')), 'error');
        await onRefreshAgents();
      } finally {
        setAgentBusy(agentId, false);
      }
    },
    [
      onActiveAgentCountChange,
      onAgentsChange,
      onRefreshAgents,
      onRefreshApprovals,
      setAgentBusy,
      t,
      toast,
    ],
  );

  const confirmDeleteAgent = async () => {
    if (!deleteTarget) return;
    setDeleting(true);
    try {
      await gatewayApi.deleteAgent(deleteTarget.id);
      toast.push(t('gwAg.toastRemoved', { name: deleteTarget.name }), 'success');
      setDeleteTarget(null);
      await onRefreshAgents();
    } catch (err) {
      toast.push(errorMessage(err, t('gwAg.errRemove')), 'error');
    } finally {
      setDeleting(false);
    }
  };

  const findRule = (
    agentId: string,
    targetKind: 'credential' | 'group' | 'wildcard',
    targetPattern: string,
    connectorFamily: 'api' | 'mail',
  ): PermissionRuleDTO | undefined =>
    rules.find(
      (r) =>
        r.agentId === agentId &&
        r.targetKind === targetKind &&
        r.targetPattern === targetPattern &&
        r.connectorFamily === connectorFamily,
    );

  // Optimistic rule update matched by composite key + per-key sequence counter to prevent out-of-order races
  const handleSetRule = async (input: {
    agentId: string;
    targetKind: 'credential' | 'group' | 'wildcard';
    targetPattern: string;
    connectorFamily: 'api' | 'mail';
    tier: ApiPermissionTier | MailPermissionTier;
    allowJitLease?: boolean;
  }) => {
    const safeAllowJit =
      input.tier === 'off' || input.tier === 'read' ? false : Boolean(input.allowJitLease);
    const key = ruleCompositeKey(input);
    const seq = (ruleSeqRef.current.get(key) ?? 0) + 1;
    ruleSeqRef.current.set(key, seq);

    const existing = rulesRef.current.find((r) => ruleCompositeKey(r) === key);
    const optimisticRule: PermissionRuleDTO = existing
      ? {
          ...existing,
          tier: input.tier,
          allowJitLease: safeAllowJit,
          updatedAt: new Date().toISOString(),
        }
      : {
          id: `temp-${key}`,
          agentId: input.agentId,
          targetKind: input.targetKind,
          targetPattern: input.targetPattern,
          connectorFamily: input.connectorFamily,
          tier: input.tier,
          allowJitLease: safeAllowJit,
          maxLeaseTtlSeconds: 900,
          updatedAt: new Date().toISOString(),
        };
    onRulesChange((curr) => {
      const idx = curr.findIndex((r) => ruleCompositeKey(r) === key);
      if (idx >= 0) {
        const copy = curr.slice();
        copy[idx] = optimisticRule;
        return copy;
      }
      return [...curr, optimisticRule];
    });
    try {
      const saved = await gatewayApi.upsertRule({ ...input, allowJitLease: safeAllowJit });
      if (ruleSeqRef.current.get(key) !== seq) return;
      onRulesChange((curr) => {
        const idx = curr.findIndex((r) => ruleCompositeKey(r) === key);
        if (idx >= 0) {
          const copy = curr.slice();
          copy[idx] = saved;
          return copy;
        }
        return [...curr, saved];
      });
    } catch (err) {
      if (ruleSeqRef.current.get(key) !== seq) return;
      toast.push(errorMessage(err, t('gwAg.errUpdatePerm')), 'error');
      const fresh = await gatewayApi.listRules().catch(() => null);
      if (fresh) onRulesChange(fresh.items);
    }
  };

  const handleDeleteRule = async (rule: PermissionRuleDTO) => {
    if (rule.id.startsWith('temp-')) return;
    const key = ruleCompositeKey(rule);
    const seq = (ruleSeqRef.current.get(key) ?? 0) + 1;
    ruleSeqRef.current.set(key, seq);
    onRulesChange((curr) => curr.filter((r) => ruleCompositeKey(r) !== key));
    try {
      await gatewayApi.deleteRule(rule.id);
      if (ruleSeqRef.current.get(key) !== seq) return;
      toast.push(t('gwAg.toastOverrideCleared'), 'success');
    } catch (err) {
      if (ruleSeqRef.current.get(key) !== seq) return;
      toast.push(errorMessage(err, t('gwAg.errResetOverride')), 'error');
      const fresh = await gatewayApi.listRules().catch(() => null);
      if (fresh) onRulesChange(fresh.items);
    }
  };

  const openAgentModal = () => {
    setAgentModalOpen(true);
  };

  return (
    <>
      <div className="animate-panel-swap space-y-5">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="font-display text-xl text-mist-50">{t('gwAg.title')}</h2>
            <p className="text-xs text-mist-400">{t('gwAg.desc')}</p>
          </div>
          <Button size="sm" onClick={openAgentModal}>
            <PlusIcon className="h-4 w-4" />
            {t('gwAg.connectBtn')}
          </Button>
        </div>

        {agents.length === 0 ? (
          <EmptyState
            icon={<CpuIcon className="h-5 w-5" />}
            title={t('gwAg.emptyTitle')}
            description={t('gwAg.emptyDesc')}
            action={
              <Button onClick={openAgentModal}>
                <PlusIcon className="h-4 w-4" />
                {t('gwAg.connectFirst')}
              </Button>
            }
          />
        ) : (
          <div className="grid gap-5 lg:grid-cols-[280px_minmax(0,1fr)]">
            <div className="min-w-0 space-y-2.5">
              {agents.map((ag) => {
                const selected = ag.id === selectedAgentId;
                const statusTone =
                  ag.status === 'connected'
                    ? 'green'
                    : ag.status === 'not_connected'
                      ? 'blue'
                      : ag.status === 'expired'
                        ? 'amber'
                        : 'red';
                return (
                  <div
                    key={ag.id}
                    className={cn(
                      'interactive-lift rounded-2xl border p-4',
                      selected
                        ? 'border-brass-300/45 bg-brass-300/[0.06]'
                        : 'border-white/[0.08] bg-ink-900/70 hover:border-white/20',
                    )}
                  >
                    <button
                      type="button"
                      onClick={() => setSelectedAgentId(ag.id)}
                      aria-pressed={selected}
                      className="block w-full rounded-lg text-left focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-brass-300/60"
                    >
                      <div className="flex items-start justify-between gap-2">
                        <div className="min-w-0">
                          <div className="truncate text-sm font-semibold text-mist-50">{ag.name}</div>
                          <div className="mt-0.5 font-mono text-[11px] text-mist-500">
                            {ag.clientType.toUpperCase()} · {ag.tokenPrefix}…
                          </div>
                        </div>
                        <Badge tone={statusTone}>{formatStatusLabel(ag.status, t)}</Badge>
                      </div>

                      <div className="mt-3 flex items-center justify-between text-[11px] text-mist-400">
                        <span>
                          {ag.lastActiveAt
                            ? t('gwAg.activeAt', { time: relativeTime(ag.lastActiveAt, locale) })
                            : t('gwAg.notUsedYet')}
                        </span>
                        <span>
                          {t('gwAg.expiresShort', { date: formatDate(ag.expiresAt, locale) })}
                        </span>
                      </div>
                    </button>

                    <div className="mt-3 flex items-center justify-between gap-2 border-t border-white/[0.06] pt-3">
                      <button
                        type="button"
                        disabled={busyAgentIds.has(ag.id)}
                        onClick={() => void applyAgentKill(ag.id, ag.status !== 'killed', true)}
                        className={cn(
                          'inline-flex items-center gap-1.5 rounded-lg px-2.5 py-1 text-xs font-medium transition-[background-color,border-color,color,transform] duration-150 active:scale-95 disabled:pointer-events-none disabled:opacity-50',
                          ag.status === 'killed'
                            ? 'border border-mint-400/30 bg-mint-400/10 text-mint-300 hover:bg-mint-400/20'
                            : 'border border-coral-400/30 bg-coral-500/10 text-coral-300 hover:bg-coral-500/20',
                        )}
                      >
                        <BoltIcon className="h-3.5 w-3.5" />
                        {ag.status === 'killed' ? t('gwAg.reenable') : t('gwAg.killSwitch')}
                      </button>
                      <button
                        type="button"
                        onClick={() => setDeleteTarget(ag)}
                        className="rounded-md p-1.5 text-mist-500 transition-[color,background-color] duration-150 hover:bg-coral-500/10 hover:text-coral-300"
                        aria-label={t('gwAg.removeAria', { name: ag.name })}
                      >
                        <TrashIcon className="h-3.5 w-3.5" />
                      </button>
                    </div>
                  </div>
                );
              })}
            </div>

            {selectedAgent ? (
              <Card key={selectedAgent.id} className="animate-panel-swap min-w-0 p-5 sm:p-6">
                <div className="flex flex-wrap items-start justify-between gap-3 border-b border-white/[0.06] pb-4">
                  <div>
                    <div className="flex flex-wrap items-center gap-2">
                      <h3 className="font-display text-xl text-mist-50">{selectedAgent.name}</h3>
                      <Badge tone="neutral">
                        {t('gwAg.defaultBadge', {
                          tier: getApiTierLabel(selectedAgent.defaultTier, t),
                        })}
                      </Badge>
                    </div>
                    <p className="mt-1 text-xs text-mist-400">
                      <strong className="text-mist-200">{t('gw.tier.off')}</strong> {t('gwAg.legendOff')} ·{' '}
                      <strong className="text-mist-200">{t('gw.tier.read')}</strong> {t('gwAg.legendRead')} ·{' '}
                      <strong className="text-mist-200">{t('gw.tier.confirm')}</strong> {t('gwAg.legendConfirm')} ·{' '}
                      <strong className="text-mist-200">{t('gw.tier.full')}</strong> {t('gwAg.legendFull')}
                    </p>
                  </div>
                </div>

                <div className="mt-5 space-y-3">
                  <div className="text-[11px] font-medium uppercase tracking-[0.14em] text-mist-500">
                    {t('gwAg.globalHeading')}
                  </div>
                  <PermissionRow
                    title={t('gwAg.allApisTitle')}
                    subtitle={t('gwAg.allApisSub')}
                    tiers={apiTiers}
                    currentTier={
                      findRule(selectedAgent.id, 'wildcard', '*', 'api')?.tier ??
                      selectedAgent.defaultTier
                    }
                    allowJitLease={
                      findRule(selectedAgent.id, 'wildcard', '*', 'api')?.allowJitLease ?? false
                    }
                    onSelectTier={(tier) =>
                      handleSetRule({
                        agentId: selectedAgent.id,
                        targetKind: 'wildcard',
                        targetPattern: '*',
                        connectorFamily: 'api',
                        tier,
                        allowJitLease:
                          findRule(selectedAgent.id, 'wildcard', '*', 'api')?.allowJitLease ?? false,
                      })
                    }
                    onToggleJit={(allowJitLease) =>
                      handleSetRule({
                        agentId: selectedAgent.id,
                        targetKind: 'wildcard',
                        targetPattern: '*',
                        connectorFamily: 'api',
                        tier:
                          findRule(selectedAgent.id, 'wildcard', '*', 'api')?.tier ??
                          selectedAgent.defaultTier,
                        allowJitLease,
                      })
                    }
                  />
                  <PermissionRow
                    title={t('gwAg.mailTitle')}
                    subtitle={t('gwAg.mailSub')}
                    tiers={mailTiers}
                    currentTier={findRule(selectedAgent.id, 'wildcard', '*', 'mail')?.tier ?? 'off'}
                    onSelectTier={(tier) =>
                      handleSetRule({
                        agentId: selectedAgent.id,
                        targetKind: 'wildcard',
                        targetPattern: '*',
                        connectorFamily: 'mail',
                        tier,
                      })
                    }
                  />
                </div>

                {serviceGroups.length > 0 ? (
                  <div className="mt-6 space-y-3">
                    <div className="text-[11px] font-medium uppercase tracking-[0.14em] text-mist-500">
                      {t('gwAg.groupsHeading')}
                    </div>
                    <div className="space-y-2">
                      {serviceGroups.map((grp) => {
                        const existing = findRule(selectedAgent.id, 'group', `group:${grp}`, 'api');
                        const effectiveTier =
                          existing?.tier ??
                          findRule(selectedAgent.id, 'wildcard', '*', 'api')?.tier ??
                          selectedAgent.defaultTier;
                        return (
                          <PermissionRow
                            key={grp}
                            title={`group:${grp}`}
                            subtitle={
                              existing
                                ? t('gwAg.groupCustomSub', { tier: getApiTierLabel(existing.tier, t) })
                                : t('gwAg.groupInheritSub', { tier: getApiTierLabel(effectiveTier, t) })
                            }
                            tiers={apiTiers}
                            currentTier={existing?.tier ?? null}
                            effectiveTier={effectiveTier}
                            allowJitLease={existing?.allowJitLease ?? false}
                            onReset={
                              existing && !existing.id.startsWith('temp-')
                                ? () => void handleDeleteRule(existing)
                                : undefined
                            }
                            onSelectTier={(tier) =>
                              handleSetRule({
                                agentId: selectedAgent.id,
                                targetKind: 'group',
                                targetPattern: `group:${grp}`,
                                connectorFamily: 'api',
                                tier,
                                allowJitLease: existing?.allowJitLease ?? false,
                              })
                            }
                            onToggleJit={(allowJitLease) =>
                              handleSetRule({
                                agentId: selectedAgent.id,
                                targetKind: 'group',
                                targetPattern: `group:${grp}`,
                                connectorFamily: 'api',
                                tier:
                                  existing?.tier ??
                                  (effectiveTier === 'full' ? 'full' : 'confirm'),
                                allowJitLease,
                              })
                            }
                          />
                        );
                      })}
                    </div>
                  </div>
                ) : null}

                {credentials.length > 0 ? (
                  <div className="mt-6 space-y-3">
                    <div className="text-[11px] font-medium uppercase tracking-[0.14em] text-mist-500">
                      {t('gwAg.overridesHeading')}
                    </div>
                    <div className="space-y-2">
                      {credentials.map((cred) => {
                        const existing = findRule(selectedAgent.id, 'credential', cred.id, 'api');
                        const effectiveTier =
                          existing?.tier ??
                          findRule(selectedAgent.id, 'group', `group:${cred.groupName}`, 'api')
                            ?.tier ??
                          findRule(selectedAgent.id, 'wildcard', '*', 'api')?.tier ??
                          selectedAgent.defaultTier;
                        return (
                          <PermissionRow
                            key={cred.id}
                            title={`${cred.service} · ${cred.label}`}
                            subtitle={
                              cred.ownerMode === 'human'
                                ? t('gwAg.humanLockedSub')
                                : existing
                                  ? existing.allowJitLease
                                    ? t('gwAg.overrideJitSub', { tier: getApiTierLabel(existing.tier, t) })
                                    : t('gwAg.overrideSub', { tier: getApiTierLabel(existing.tier, t) })
                                  : t('gwAg.inheritGroupSub', {
                                      tier: getApiTierLabel(effectiveTier, t),
                                      group: cred.groupName,
                                    })
                            }
                            disabled={cred.ownerMode === 'human'}
                            tiers={apiTiers}
                            currentTier={existing?.tier ?? null}
                            effectiveTier={effectiveTier}
                            allowJitLease={existing?.allowJitLease ?? false}
                            onReset={
                              existing &&
                              !existing.id.startsWith('temp-') &&
                              cred.ownerMode !== 'human'
                                ? () => void handleDeleteRule(existing)
                                : undefined
                            }
                            onSelectTier={(tier) =>
                              handleSetRule({
                                agentId: selectedAgent.id,
                                targetKind: 'credential',
                                targetPattern: cred.id,
                                connectorFamily: 'api',
                                tier,
                                allowJitLease: existing?.allowJitLease ?? false,
                              })
                            }
                            onToggleJit={(allowJitLease) =>
                              handleSetRule({
                                agentId: selectedAgent.id,
                                targetKind: 'credential',
                                targetPattern: cred.id,
                                connectorFamily: 'api',
                                tier:
                                  existing?.tier ??
                                  (effectiveTier === 'full' ? 'full' : 'confirm'),
                                allowJitLease,
                              })
                            }
                          />
                        );
                      })}
                    </div>
                  </div>
                ) : null}
              </Card>
            ) : null}
          </div>
        )}
      </div>

      <ConnectAgentModal
        open={agentModalOpen}
        mcpUrl={mcpUrl}
        onClose={() => setAgentModalOpen(false)}
        onCreated={async (created) => {
          setSelectedAgentId(created.id);
          await onRefreshAgents();
        }}
      />

      <ConfirmModal
        open={deleteTarget !== null}
        onClose={() => setDeleteTarget(null)}
        onConfirm={confirmDeleteAgent}
        title={t('gwAg.deleteTitle')}
        description={t('gwAg.deleteDesc')}
        confirmLabel={t('gwAg.deleteConfirm')}
        loading={deleting}
      >
        {deleteTarget ? (
          <div className="rounded-lg border border-white/[0.08] bg-ink-950/50 p-3 text-xs">
            <div className="font-medium text-mist-100">{deleteTarget.name}</div>
            <div className="mt-1 font-mono text-mist-500">
              {deleteTarget.clientType.toUpperCase()} · {deleteTarget.tokenPrefix}…
            </div>
          </div>
        ) : null}
      </ConfirmModal>
    </>
  );
}
