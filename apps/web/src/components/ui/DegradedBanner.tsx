import { useI18n } from '../../lib/i18n';
import { useLocalQueueStatus } from '../../lib/local-store';
import { useRealtimeStatus, type RealtimeConnectionStatus } from '../../lib/realtime';
import { RefreshIcon, ShieldAlertIcon } from '../icons';
import { cn } from './button';
import { Badge } from './feedback';

export interface DegradedBannerProps {
  /** Optional override for deterministic SSR / unit testing. */
  forceOffline?: boolean;
  forceRealtimeStatus?: RealtimeConnectionStatus;
  forcePendingCount?: number;
  onSyncNow?: () => void;
  className?: string;
}

/**
 * Compact degraded-capability banner surfaced only when offline, when local
 * mutations are queued for sync, or when live SSE has degraded to polling.
 */
export function DegradedBanner({
  forceOffline,
  forceRealtimeStatus,
  forcePendingCount,
  onSyncNow,
  className,
}: DegradedBannerProps) {
  const { t, tp } = useI18n();
  const queueStatus = useLocalQueueStatus();
  const realtimeStatus = useRealtimeStatus();

  const online = forceOffline !== undefined ? !forceOffline : queueStatus.online;
  const rtStatus = forceRealtimeStatus ?? realtimeStatus.status;
  const pendingCount = forcePendingCount ?? queueStatus.pendingCount;

  const isOffline = !online || rtStatus === 'offline';
  const isPollingFallback = !isOffline && rtStatus === 'polling';
  const hasQueued = pendingCount > 0;

  if (!isOffline && !isPollingFallback && !hasQueued) {
    return null;
  }

  return (
    <div
      role="status"
      aria-live="polite"
      className={cn(
        'animate-panel-swap mb-5 flex flex-wrap items-center justify-between gap-2.5 rounded-xl border px-3.5 py-2.5 text-xs',
        isOffline
          ? 'border-amber-400/35 bg-amber-400/[0.08] text-amber-100'
          : 'border-sky-400/30 bg-sky-400/[0.07] text-sky-200',
        className,
      )}
    >
      <div className="flex min-w-0 items-center gap-2">
        <ShieldAlertIcon className="h-3.5 w-3.5 shrink-0" />
        <span className="font-medium">
          {isOffline
            ? t('degraded.offlineTitle')
            : isPollingFallback
              ? t('degraded.pollingTitle')
              : t('degraded.queuedTitle', { count: pendingCount })}
        </span>
        <span className="hidden text-[11px] opacity-85 sm:inline">
          {isOffline
            ? t('degraded.offlineBody')
            : isPollingFallback
              ? t('degraded.pollingBody')
              : t('degraded.queuedBody')}
        </span>
      </div>

      <div className="flex shrink-0 items-center gap-2">
        {hasQueued ? (
          <Badge tone="amber" className="tabular-nums">
            {tp('items', pendingCount)} · {t('degraded.pendingBadge', { count: pendingCount })}
          </Badge>
        ) : null}
        {isPollingFallback ? (
          <Badge tone="blue">{t('degraded.pollingBadge')}</Badge>
        ) : null}
        {!isOffline && hasQueued && onSyncNow ? (
          <button
            type="button"
            onClick={onSyncNow}
            className="inline-flex items-center gap-1 rounded-md border border-edge bg-surface-subtle px-2 py-1 text-[11px] font-medium text-fg-primary transition-colors duration-150 hover:bg-surface-hover"
          >
            <RefreshIcon className="h-3 w-3" />
            {t('degraded.syncNow')}
          </button>
        ) : null}
      </div>
    </div>
  );
}
