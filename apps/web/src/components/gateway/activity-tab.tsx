import { useMemo, useState } from 'react';
import type { CustodyAuditEntryDTO } from '@clavis/shared';
import { formatRelative as relativeTime } from '../../lib/format';
import { useI18n } from '../../lib/i18n';
import { CheckIcon, ShieldIcon } from '../icons';
import { Badge, Button, Card, EmptyState, SegmentedControl } from '../ui';
import { formatStatusLabel } from './shared';

type AuditFilter = 'all' | 'worked' | 'refused' | 'pending_approval';

export function GatewayActivityTab({ audit }: { audit: ReadonlyArray<CustodyAuditEntryDTO> }) {
  const { locale, t } = useI18n();
  const [auditFilter, setAuditFilter] = useState<AuditFilter>('all');

  const auditFilterOptions = useMemo(
    () =>
      [
        { value: 'all' as const, label: t('gwAct.filterAll') },
        { value: 'worked' as const, label: t('gwAct.filterWorked') },
        { value: 'refused' as const, label: t('gwAct.filterRefused') },
        { value: 'pending_approval' as const, label: t('gwAct.filterPending') },
      ] as const,
    [t],
  );

  const filteredAudit = useMemo(() => {
    if (auditFilter === 'all') return audit;
    return audit.filter((a) => a.outcome === auditFilter);
  }, [audit, auditFilter]);

  return (
    <div className="animate-panel-swap space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <SegmentedControl
          options={auditFilterOptions}
          value={auditFilter}
          onChange={setAuditFilter}
          ariaLabel={t('gwAct.filterAria')}
          size="xs"
        />
        <span className="text-xs text-fg-subtle">{t('gwAct.permanentNote')}</span>
      </div>

      {filteredAudit.length === 0 ? (
        <EmptyState
          icon={<ShieldIcon className="h-5 w-5" />}
          title={t('gwAct.emptyTitle')}
          description={
            auditFilter === 'all' ? t('gwAct.emptyAllDesc') : t('gwAct.emptyFilteredDesc')
          }
          action={
            auditFilter !== 'all' ? (
              <Button variant="secondary" size="sm" onClick={() => setAuditFilter('all')}>
                {t('gwAct.showAll')}
              </Button>
            ) : null
          }
        />
      ) : (
        <Card className="overflow-hidden">
          <div className="divide-y divide-edge-subtle">
            {filteredAudit.map((entry) => (
              <div
                key={entry.id}
                className="flex flex-col gap-2 px-4 py-3.5 text-xs sm:flex-row sm:items-center sm:justify-between"
              >
                <div className="min-w-0 space-y-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <Badge
                      tone={
                        entry.outcome === 'worked'
                          ? 'green'
                          : entry.outcome === 'refused'
                            ? 'red'
                            : 'amber'
                      }
                    >
                      {entry.outcome === 'worked' ? (
                        <CheckIcon className="h-3 w-3" />
                      ) : entry.outcome === 'refused' ? (
                        <ShieldIcon className="h-3 w-3" />
                      ) : null}
                      {formatStatusLabel(entry.outcome, t)}
                    </Badge>
                    <span className="font-medium text-fg-primary">{entry.agentName}</span>
                    <span className="text-fg-subtle">→</span>
                    <span className="font-medium text-brass-200">{entry.service}</span>
                    <code className="rounded bg-surface-hover px-1.5 py-0.5 font-mono text-[11px] text-fg-secondary">
                      {entry.toolName}
                    </code>
                  </div>
                  <div className="truncate font-mono text-[11px] text-fg-muted">
                    {entry.actionSummary}
                  </div>
                  {entry.refusalReason ? (
                    <div className="text-coral-300">{entry.refusalReason}</div>
                  ) : null}
                </div>
                <div className="flex shrink-0 items-center gap-3 font-mono text-[11px] text-fg-subtle tabular-nums">
                  {entry.httpStatus ? <span>HTTP {entry.httpStatus}</span> : null}
                  {entry.latencyMs > 0 ? <span>{entry.latencyMs}ms</span> : null}
                  {entry.costEstimateUsd > 0 ? (
                    <span className="text-brass-200">${entry.costEstimateUsd.toFixed(3)}</span>
                  ) : null}
                  <span>{relativeTime(entry.createdAt, locale)}</span>
                </div>
              </div>
            ))}
          </div>
        </Card>
      )}
    </div>
  );
}
