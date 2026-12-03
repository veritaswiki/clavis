import { useMemo } from 'react';
import type {
  AgentConnectionDTO,
  ApiPermissionTier,
  MailPermissionTier,
  PermissionRuleDTO,
  ServiceCredentialDTO,
} from '@clavis/shared';
import { useI18n } from '../../lib/i18n';
import { Badge, Card } from '../ui';
import { PermissionRow, getApiTierLabel, getApiTiers, getMailTiers } from './shared';

export interface SetAgentRuleInput {
  agentId: string;
  targetKind: 'credential' | 'group' | 'wildcard';
  targetPattern: string;
  connectorFamily: 'api' | 'mail';
  tier: ApiPermissionTier | MailPermissionTier;
  allowJitLease?: boolean;
}

export function AgentPermissionsCard({
  agent,
  credentials,
  rules,
  serviceGroups,
  onSetRule,
  onDeleteRule,
}: {
  agent: AgentConnectionDTO;
  credentials: ReadonlyArray<ServiceCredentialDTO>;
  rules: ReadonlyArray<PermissionRuleDTO>;
  serviceGroups: ReadonlyArray<string>;
  onSetRule: (input: SetAgentRuleInput) => Promise<void>;
  onDeleteRule: (rule: PermissionRuleDTO) => Promise<void>;
}) {
  const { t } = useI18n();
  const apiTiers = useMemo(() => getApiTiers(t), [t]);
  const mailTiers = useMemo(() => getMailTiers(t), [t]);

  const findRule = (
    targetKind: 'credential' | 'group' | 'wildcard',
    targetPattern: string,
    connectorFamily: 'api' | 'mail',
  ): PermissionRuleDTO | undefined =>
    rules.find(
      (r) =>
        r.agentId === agent.id &&
        r.targetKind === targetKind &&
        r.targetPattern === targetPattern &&
        r.connectorFamily === connectorFamily,
    );

  const wildcardApi = findRule('wildcard', '*', 'api');
  const wildcardMail = findRule('wildcard', '*', 'mail');

  return (
    <Card key={agent.id} className="animate-panel-swap min-w-0 p-5 sm:p-6">
      <div className="flex flex-wrap items-start justify-between gap-3 border-b border-edge-subtle pb-4">
        <div>
          <div className="flex flex-wrap items-center gap-2">
            <h3 className="font-display text-xl text-fg-primary">{agent.name}</h3>
            <Badge tone="neutral">
              {t('gwAg.defaultBadge', {
                tier: getApiTierLabel(agent.defaultTier, t),
              })}
            </Badge>
          </div>
          <p className="mt-1 text-xs text-fg-muted">
            <strong className="text-fg-secondary">{t('gw.tier.off')}</strong> {t('gwAg.legendOff')} ·{' '}
            <strong className="text-fg-secondary">{t('gw.tier.read')}</strong> {t('gwAg.legendRead')} ·{' '}
            <strong className="text-fg-secondary">{t('gw.tier.confirm')}</strong> {t('gwAg.legendConfirm')} ·{' '}
            <strong className="text-fg-secondary">{t('gw.tier.full')}</strong> {t('gwAg.legendFull')}
          </p>
        </div>
      </div>

      <div className="mt-5 space-y-3">
        <div className="text-[11px] font-medium uppercase tracking-[0.14em] text-fg-subtle">
          {t('gwAg.globalHeading')}
        </div>
        <PermissionRow
          title={t('gwAg.allApisTitle')}
          subtitle={t('gwAg.allApisSub')}
          tiers={apiTiers}
          currentTier={wildcardApi?.tier ?? agent.defaultTier}
          allowJitLease={wildcardApi?.allowJitLease ?? false}
          onSelectTier={(tier) =>
            onSetRule({
              agentId: agent.id,
              targetKind: 'wildcard',
              targetPattern: '*',
              connectorFamily: 'api',
              tier,
              allowJitLease: wildcardApi?.allowJitLease ?? false,
            })
          }
          onToggleJit={(allowJitLease) =>
            onSetRule({
              agentId: agent.id,
              targetKind: 'wildcard',
              targetPattern: '*',
              connectorFamily: 'api',
              tier: wildcardApi?.tier ?? agent.defaultTier,
              allowJitLease,
            })
          }
        />
        <PermissionRow
          title={t('gwAg.mailTitle')}
          subtitle={t('gwAg.mailSub')}
          tiers={mailTiers}
          currentTier={wildcardMail?.tier ?? 'off'}
          onSelectTier={(tier) =>
            onSetRule({
              agentId: agent.id,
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
          <div className="text-[11px] font-medium uppercase tracking-[0.14em] text-fg-subtle">
            {t('gwAg.groupsHeading')}
          </div>
          <div className="space-y-2">
            {serviceGroups.map((grp) => {
              const existing = findRule('group', `group:${grp}`, 'api');
              const effectiveTier = existing?.tier ?? wildcardApi?.tier ?? agent.defaultTier;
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
                      ? () => void onDeleteRule(existing)
                      : undefined
                  }
                  onSelectTier={(tier) =>
                    onSetRule({
                      agentId: agent.id,
                      targetKind: 'group',
                      targetPattern: `group:${grp}`,
                      connectorFamily: 'api',
                      tier,
                      allowJitLease: existing?.allowJitLease ?? false,
                    })
                  }
                  onToggleJit={(allowJitLease) =>
                    onSetRule({
                      agentId: agent.id,
                      targetKind: 'group',
                      targetPattern: `group:${grp}`,
                      connectorFamily: 'api',
                      tier: existing?.tier ?? (effectiveTier === 'full' ? 'full' : 'confirm'),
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
          <div className="text-[11px] font-medium uppercase tracking-[0.14em] text-fg-subtle">
            {t('gwAg.overridesHeading')}
          </div>
          <div className="space-y-2">
            {credentials.map((cred) => {
              const existing = findRule('credential', cred.id, 'api');
              const effectiveTier =
                existing?.tier ??
                findRule('group', `group:${cred.groupName}`, 'api')?.tier ??
                wildcardApi?.tier ??
                agent.defaultTier;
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
                    existing && !existing.id.startsWith('temp-') && cred.ownerMode !== 'human'
                      ? () => void onDeleteRule(existing)
                      : undefined
                  }
                  onSelectTier={(tier) =>
                    onSetRule({
                      agentId: agent.id,
                      targetKind: 'credential',
                      targetPattern: cred.id,
                      connectorFamily: 'api',
                      tier,
                      allowJitLease: existing?.allowJitLease ?? false,
                    })
                  }
                  onToggleJit={(allowJitLease) =>
                    onSetRule({
                      agentId: agent.id,
                      targetKind: 'credential',
                      targetPattern: cred.id,
                      connectorFamily: 'api',
                      tier: existing?.tier ?? (effectiveTier === 'full' ? 'full' : 'confirm'),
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
  );
}
