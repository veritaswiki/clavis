import { useCallback, useEffect, useMemo, useState } from 'react';
import { errorMessage } from '@clavis/shared/format';
import type { ActiveSessionDTO } from '@clavis/shared/types';
import { api } from '../lib/api';
import { formatDateTime, formatRelative } from '../lib/format';
import { useI18n } from '../lib/i18n';
import { useHitstop } from '../lib/interaction-craft';
import { useToast } from '../lib/toast';
import { LogOutIcon, MonitorIcon, RefreshIcon } from './icons';
import { ConfirmModal } from './modal';
import { Badge, Button, Callout, Card, Checkbox, SkeletonRow, cn } from './ui';

/**
 * Parses a raw HTTP User-Agent string into a concise, human-scannable
 * browser + platform label without pulling any UA-parser dependency.
 */
export function formatCompactSessionAgent(userAgent: string | null): string | null {
  const ua = userAgent?.trim();
  if (!ua) return null;

  let browser = '';
  if (/Edg\//i.test(ua)) browser = 'Edge';
  else if (/OPR\//i.test(ua) || /Opera/i.test(ua)) browser = 'Opera';
  else if (/Brave/i.test(ua)) browser = 'Brave';
  else if (/Firefox\//i.test(ua)) browser = 'Firefox';
  else if (/Chrome\//i.test(ua) || /CriOS\//i.test(ua)) browser = 'Chrome';
  else if (/Safari\//i.test(ua)) browser = 'Safari';
  else if (/^curl\//i.test(ua)) browser = 'curl';

  let os = '';
  if (/iPhone|iPad|iPod/i.test(ua)) os = 'iOS';
  else if (/Android/i.test(ua)) os = 'Android';
  else if (/Mac OS X|Macintosh/i.test(ua)) os = 'macOS';
  else if (/Windows NT/i.test(ua)) os = 'Windows';
  else if (/CrOS/i.test(ua)) os = 'ChromeOS';
  else if (/Linux/i.test(ua)) os = 'Linux';

  if (browser && os) return `${browser} · ${os}`;
  if (browser) return browser;
  if (os) return os;
  return ua.length > 42 ? `${ua.slice(0, 41)}…` : ua;
}

/**
 * Masks the host portion of an IPv4 or IPv6 address for privacy while keeping
 * subnet visibility intact for anomaly spotting.
 */
export function maskSessionIp(ip: string | null): string | null {
  const raw = ip?.trim();
  if (!raw) return null;
  if (raw.includes('*')) return raw;

  const ipv4Match = raw.match(/^(\d{1,3}\.\d{1,3}\.\d{1,3})\.\d{1,3}$/);
  if (ipv4Match) {
    return `${ipv4Match[1]}.***`;
  }

  if (raw.includes(':')) {
    if (raw === '::1') return '::1';
    const parts = raw.split(':').filter((part) => part.length > 0);
    if (parts.length >= 2) {
      return `${parts[0]}:${parts[1]}:****`;
    }
    return `${raw.slice(0, 8)}****`;
  }

  return raw;
}

export interface ActiveSessionsCardProps {
  onAuditChange?: () => void;
  initialSessions?: ActiveSessionDTO[] | null;
}

export function ActiveSessionsCard({
  onAuditChange,
  initialSessions = null,
}: ActiveSessionsCardProps) {
  const { locale, t, tp } = useI18n();
  const toast = useToast();
  const hitstop = useHitstop(45);
  const [sessions, setSessions] = useState<ActiveSessionDTO[]>(initialSessions ?? []);
  const [loading, setLoading] = useState(initialSessions === null);
  const [refreshing, setRefreshing] = useState(false);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [revokingId, setRevokingId] = useState<string | null>(null);
  const [panicOpen, setPanicOpen] = useState(false);
  const [includeExtensions, setIncludeExtensions] = useState(false);
  const [revokingOthers, setRevokingOthers] = useState(false);

  const loadSessions = useCallback(async (opts: { showSpinner?: boolean } = {}) => {
    if (opts.showSpinner) setRefreshing(true);
    try {
      const result = await api.listActiveSessions();
      setSessions(result.items);
      setLoadError(null);
    } catch (error) {
      setLoadError(errorMessage(error));
    } finally {
      setLoading(false);
      setRefreshing(false);
    }
  }, []);

  useEffect(() => {
    if (initialSessions === null) {
      void loadSessions();
    }
  }, [initialSessions, loadSessions]);

  const sortedSessions = useMemo(() => {
    return [...sessions].sort((a, b) => {
      if (a.current !== b.current) return a.current ? -1 : 1;
      const aTime = Date.parse(a.lastUsedAt ?? a.createdAt) || 0;
      const bTime = Date.parse(b.lastUsedAt ?? b.createdAt) || 0;
      return bTime - aTime;
    });
  }, [sessions]);

  const otherSessionsCount = useMemo(
    () => sortedSessions.filter((item) => !item.current).length,
    [sortedSessions],
  );

  const handleRevokeOne = async (sessionId: string) => {
    setRevokingId(sessionId);
    try {
      await api.revokeActiveSession(sessionId);
      setSessions((prev) => prev.filter((item) => item.id !== sessionId));
      toast.push(t('sessions.toastRevoked'), 'success');
      onAuditChange?.();
    } catch (error) {
      toast.push(errorMessage(error), 'error');
    } finally {
      setRevokingId(null);
    }
  };

  const handleRevokeOthers = async () => {
    setRevokingOthers(true);
    try {
      const result = await hitstop.execute(() => api.revokeOtherSessions(includeExtensions));
      setSessions((prev) => prev.filter((item) => item.current));
      setPanicOpen(false);
      setIncludeExtensions(false);
      if (result.revokedSessions === 0 && result.revokedExtensions === 0) {
        toast.push(t('sessions.toastNoneRevoked'), 'info');
      } else if (result.revokedExtensions > 0) {
        toast.push(
          t('sessions.toastRevokedOthers', {
            sessions: result.revokedSessions,
            extensions: result.revokedExtensions,
          }),
          'success',
        );
      } else {
        toast.push(
          t('sessions.toastRevokedOthersOnly', { sessions: result.revokedSessions }),
          'success',
        );
      }
      onAuditChange?.();
    } catch (error) {
      toast.push(errorMessage(error), 'error');
    } finally {
      setRevokingOthers(false);
    }
  };

  return (
    <>
      <Card className="p-6">
        <div className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
          <div className="min-w-0 sm:flex-1">
            <div className="flex flex-wrap items-center gap-2">
              <MonitorIcon className="h-4 w-4 shrink-0 text-brass-300" />
              <h2 className="font-display text-xl text-fg-primary">{t('sessions.title')}</h2>
              {!loading && !loadError ? (
                <Badge tone="neutral" className="tabular-nums">
                  {tp('sessions', sortedSessions.length)}
                </Badge>
              ) : null}
            </div>
            <p className="mt-1 text-xs leading-relaxed text-fg-subtle">{t('sessions.desc')}</p>
          </div>

          <div className="flex shrink-0 flex-wrap items-center gap-2">
            <Button
              type="button"
              variant="ghost"
              size="sm"
              onClick={() => void loadSessions({ showSpinner: true })}
              disabled={refreshing || loading}
            >
              <RefreshIcon className={cn('h-3.5 w-3.5', refreshing && 'animate-spin')} />
              {t('common.refresh')}
            </Button>
            <Button
              type="button"
              variant="danger"
              size="sm"
              disabled={loading || Boolean(loadError)}
              onClick={() => setPanicOpen(true)}
            >
              <LogOutIcon className="h-3.5 w-3.5" />
              {t('sessions.revokeOthersBtn')}
            </Button>
          </div>
        </div>

        {loading ? (
          <div className="mt-4 space-y-3">
            <SkeletonRow />
            <SkeletonRow />
          </div>
        ) : loadError ? (
          <Callout tone="warning" title={t('sessions.unavailableTitle')} className="mt-4">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <span className="text-xs">{loadError}</span>
              <Button
                type="button"
                variant="secondary"
                size="sm"
                onClick={() => void loadSessions({ showSpinner: true })}
              >
                {t('secPosture.retryBtn')}
              </Button>
            </div>
          </Callout>
        ) : sortedSessions.length === 0 ? (
          <div className="mt-4 rounded-xl border border-dashed border-edge bg-surface-subtle px-4 py-6 text-center text-xs text-fg-subtle">
            {t('sessions.empty')}
          </div>
        ) : (
          <div className="mt-4 space-y-2.5">
            {sortedSessions.map((item) => {
              const agentLabel =
                formatCompactSessionAgent(item.userAgent) ?? t('sessions.unknownDevice');
              const maskedIp = maskSessionIp(item.ip);
              return (
                <div
                  key={item.id}
                  className="flex flex-col gap-3 rounded-xl border border-edge-subtle bg-surface-subtle px-4 py-3 sm:flex-row sm:items-center sm:justify-between"
                >
                  <div className="min-w-0 flex-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="truncate text-sm font-medium text-fg-primary">
                        {agentLabel}
                      </span>
                      {item.current ? (
                        <Badge tone="green">{t('sessions.currentBadge')}</Badge>
                      ) : null}
                      {maskedIp ? (
                        <span className="font-mono text-[11px] text-fg-muted tabular-nums">
                          {t('sessions.ipMasked', { ip: maskedIp })}
                        </span>
                      ) : null}
                    </div>
                    <div className="mt-1.5 flex flex-wrap items-center gap-x-3 gap-y-1 text-[11px] text-fg-subtle tabular-nums">
                      <span>
                        {t('sessions.metaCreated', {
                          time: formatDateTime(item.createdAt, locale),
                        })}
                      </span>
                      <span>
                        {t('sessions.metaLastActive', {
                          time: formatRelative(item.lastUsedAt ?? item.createdAt, locale),
                        })}
                      </span>
                      <span>
                        {t('sessions.metaIdleExpires', {
                          time: formatDateTime(item.idleExpiresAt, locale),
                        })}
                      </span>
                    </div>
                  </div>

                  {!item.current ? (
                    <div className="flex shrink-0 items-center">
                      <Button
                        type="button"
                        variant="danger"
                        size="sm"
                        loading={revokingId === item.id}
                        disabled={revokingOthers || (revokingId !== null && revokingId !== item.id)}
                        onClick={() => void handleRevokeOne(item.id)}
                      >
                        {t('common.revoke')}
                      </Button>
                    </div>
                  ) : null}
                </div>
              );
            })}

            {otherSessionsCount === 0 ? (
              <p className="px-1 pt-1 text-xs text-fg-subtle">{t('sessions.onlyCurrentHint')}</p>
            ) : null}
          </div>
        )}
      </Card>

      <ConfirmModal
        open={panicOpen}
        onClose={() => {
          if (!revokingOthers) {
            setPanicOpen(false);
            setIncludeExtensions(false);
          }
        }}
        onConfirm={handleRevokeOthers}
        title={t('sessions.modalTitle')}
        description={t('sessions.modalDesc')}
        confirmLabel={t('sessions.modalConfirm')}
        tone="danger"
        loading={revokingOthers}
      >
        <div className="rounded-xl border border-edge-subtle bg-surface-subtle p-3.5">
          <Checkbox
            id="revoke-sessions-include-ext"
            checked={includeExtensions}
            onChange={setIncludeExtensions}
            align="start"
            label={
              <span className="block">
                <span className="block font-medium text-fg-primary">
                  {t('sessions.modalIncludeExtLabel')}
                </span>
                <span className="mt-0.5 block text-[11px] leading-relaxed text-fg-subtle">
                  {t('sessions.modalIncludeExtHint')}
                </span>
              </span>
            }
          />
        </div>
      </ConfirmModal>
    </>
  );
}
