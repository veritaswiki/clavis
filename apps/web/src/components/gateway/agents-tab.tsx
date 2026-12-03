import {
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
  type PermissionRuleDTO,
  type ServiceCredentialDTO,
} from '@clavis/shared';
import { formatDate, formatRelative as relativeTime } from '../../lib/format';
import { gatewayApi } from '../../lib/gateway-api';
import { useI18n } from '../../lib/i18n';
import { useToast } from '../../lib/toast';
import { useOptimisticToggle } from '../../lib/use-optimistic-toggle';
import { BoltIcon, CpuIcon, PlusIcon, TrashIcon } from '../icons';
import { ConfirmModal } from '../modal';
import { Badge, Button, EmptyState, cn } from '../ui';
import { AgentPermissionsCard, type SetAgentRuleInput } from './agent-permissions-card';
import { ConnectAgentModal } from './connect-agent-modal';
import { formatStatusLabel, ruleCompositeKey } from './shared';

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
  const [selectedAgentId, setSelectedAgentId] = useState<string | null>(() => agents[0]?.id ?? null);
  const [deleteTarget, setDeleteTarget] = useState<AgentConnectionDTO | null>(null);
  const [deleting, setDeleting] = useState(false);
  const [agentModalOpen, setAgentModalOpen] = useState(false);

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

  const { busyIds: busyAgentIds, applyToggle: applyAgentKill } = useOptimisticToggle<
    AgentConnectionDTO,
    boolean
  >({
    items: agents,
    setItems: onAgentsChange,
    getValue: (a) => a.status === 'killed',
    patchOptimistic: (a, nextKilled) => ({
      ...a,
      status: nextKilled ? 'killed' : a.lastActiveAt ? 'connected' : 'not_connected',
    }),
    persist: (id, nextKilled) => gatewayApi.killAgent(id, nextKilled),
    onCommitted: (_updated, nextKilled, nextAgents) => {
      const liveActiveCount = nextAgents.filter(
        (a) => a.status === 'connected' || a.status === 'not_connected',
      ).length;
      onActiveAgentCountChange(liveActiveCount);
      if (nextKilled) void onRefreshApprovals();
    },
    getSuccessToast: (updated, nextKilled) => ({
      message: nextKilled
        ? t('gwAg.toastKilled', { name: updated.name })
        : t('gwAg.toastReenabled', { name: updated.name }),
      tone: nextKilled ? 'info' : 'success',
    }),
    getErrorMessage: (err) => errorMessage(err, t('gwAg.errToggle')),
    undoLabel: t('common.undo'),
    onErrorRefresh: onRefreshAgents,
  });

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

  // Optimistic rule update matched by composite key + per-key sequence counter to prevent out-of-order races
  const handleSetRule = async (input: SetAgentRuleInput) => {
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

  return (
    <>
      <div className="animate-panel-swap space-y-5">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="font-display text-xl text-mist-50">{t('gwAg.title')}</h2>
            <p className="text-xs text-mist-400">{t('gwAg.desc')}</p>
          </div>
          <Button size="sm" onClick={() => setAgentModalOpen(true)}>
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
              <Button onClick={() => setAgentModalOpen(true)}>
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
                      <Button
                        type="button"
                        variant={ag.status === 'killed' ? 'secondary' : 'danger'}
                        size="sm"
                        disabled={busyAgentIds.has(ag.id)}
                        onClick={() => void applyAgentKill(ag.id, ag.status !== 'killed', true)}
                        className={cn(
                          'h-7 gap-1.5 px-2.5',
                          ag.status === 'killed' &&
                            'border-mint-400/30 bg-mint-400/10 text-mint-300 hover:border-mint-400/40 hover:bg-mint-400/20',
                        )}
                      >
                        <BoltIcon className="h-3.5 w-3.5" />
                        {ag.status === 'killed' ? t('gwAg.reenable') : t('gwAg.killSwitch')}
                      </Button>
                      <Button
                        type="button"
                        variant="ghost"
                        size="sm"
                        onClick={() => setDeleteTarget(ag)}
                        className="h-7 px-1.5 text-mist-500 hover:bg-coral-500/10 hover:text-coral-300"
                        aria-label={t('gwAg.removeAria', { name: ag.name })}
                      >
                        <TrashIcon className="h-3.5 w-3.5" />
                      </Button>
                    </div>
                  </div>
                );
              })}
            </div>

            {selectedAgent ? (
              <AgentPermissionsCard
                agent={selectedAgent}
                credentials={credentials}
                rules={rules}
                serviceGroups={serviceGroups}
                onSetRule={handleSetRule}
                onDeleteRule={handleDeleteRule}
              />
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
