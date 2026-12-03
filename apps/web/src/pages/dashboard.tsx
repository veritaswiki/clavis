import { useCallback, useEffect, useMemo, useRef, useState, type FormEvent } from 'react';
import {
  errorMessage,
  normalizeUserOrigin,
  type IdentityDTO,
  type RealtimeEvent,
  type TraceSenderDTO,
} from '@clavis/shared';
import { api } from '../lib/api';
import { copyText, formatCount, formatRelative } from '../lib/format';
import { useI18n } from '../lib/i18n';
import { useRealtime } from '../lib/realtime';
import { useRouter } from '../lib/router';
import { useSession } from '../lib/session';
import { useToast } from '../lib/toast';
import {
  BanIcon,
  MailIcon,
  PauseIcon,
  PlayIcon,
  PlusIcon,
  SearchIcon,
  ShieldIcon,
  SparkIcon,
  VaultIcon,
} from '../components/icons';
import { Avatar, CopyButton, StatusPill } from '../components/clavis-widgets';
import { MxPendingBanner } from '../components/mx-pending-banner';
import {
  CreateAliasModal,
  CreatedAliasModal,
  TraceAliasModal,
} from '../components/dashboard-modals';
import { ConfirmModal } from '../components/modal';
import {
  Badge,
  Button,
  Card,
  EmptyState,
  PageHeader,
  SearchInput,
  SegmentedControl,
  Skeleton,
  Stat,
  buttonClass,
} from '../components/ui';

type StatusFilter = 'all' | 'active' | 'paused' | 'revoked';

export function DashboardPage() {
  const { locale, t } = useI18n();
  const { session } = useSession();
  const { navigate } = useRouter();
  const toast = useToast();
  const [identities, setIdentities] = useState<IdentityDTO[]>([]);
  const [loading, setLoading] = useState(true);
  const [hasPairedDevice, setHasPairedDevice] = useState<boolean | null>(null);
  const [query, setQuery] = useState('');
  const [filter, setFilter] = useState<StatusFilter>('all');
  const [createOpen, setCreateOpen] = useState(false);
  const [origin, setOrigin] = useState('');
  const [label, setLabel] = useState('');
  const [creating, setCreating] = useState(false);
  const [created, setCreated] = useState<IdentityDTO | null>(null);
  const [autoCopiedCreated, setAutoCopiedCreated] = useState(false);
  const [traceFor, setTraceFor] = useState<IdentityDTO | null>(null);
  const [trace, setTrace] = useState<TraceSenderDTO[] | null>(null);
  const [traceLoading, setTraceLoading] = useState(false);
  const [revokeFor, setRevokeFor] = useState<IdentityDTO | null>(null);
  const [busyIds, setBusyIds] = useState<Set<string>>(() => new Set());
  const identitiesRef = useRef<IdentityDTO[]>([]);
  identitiesRef.current = identities;
  const searchInputRef = useRef<HTMLInputElement | null>(null);

  const load = useCallback(async () => {
    try {
      const [identityRes, devicesRes] = await Promise.allSettled([
        api.listIdentities(),
        api.listDevices(),
      ]);
      if (identityRes.status === 'fulfilled') {
        setIdentities(identityRes.value.items);
      } else {
        toast.push(errorMessage(identityRes.reason), 'error');
      }
      if (devicesRes.status === 'fulfilled') {
        setHasPairedDevice(devicesRes.value.items.length > 0);
      }
    } finally {
      setLoading(false);
    }
  }, [toast]);

  useEffect(() => {
    void load();
  }, [load]);

  // Quick `/` shortcut to focus search when not typing in a field
  useEffect(() => {
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key !== '/' || event.metaKey || event.ctrlKey || event.altKey) return;
      const target = event.target as HTMLElement | null;
      if (
        target &&
        (target.tagName === 'INPUT' ||
          target.tagName === 'TEXTAREA' ||
          target.tagName === 'SELECT' ||
          target.isContentEditable)
      ) {
        return;
      }
      if (searchInputRef.current) {
        event.preventDefault();
        searchInputRef.current.focus();
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, []);

  const onRealtime = useCallback(
    (event: RealtimeEvent) => {
      if (event.type === 'mail.received') {
        setIdentities((current) =>
          current.map((identity) =>
            identity.id === event.identityId
              ? {
                  ...identity,
                  messageCount: identity.messageCount + 1,
                  lastReceivedAt: event.message.receivedAt,
                }
              : identity,
          ),
        );
        toast.push(t('dash.toastNewMail', { from: event.message.from.address }), 'info', {
          action: {
            label: t('common.open'),
            onClick: () => navigate(`/mail?identity=${encodeURIComponent(event.identityId)}`),
          },
        });
      } else if (event.type === 'identity.updated') {
        setIdentities((current) =>
          current.map((identity) => (identity.id === event.identity.id ? event.identity : identity)),
        );
      }
    },
    [navigate, t, toast],
  );
  useRealtime(onRealtime);

  const stats = useMemo(() => {
    const active = identities.filter((identity) => identity.status === 'active').length;
    const paused = identities.filter((identity) => identity.status === 'paused').length;
    const revoked = identities.filter((identity) => identity.status === 'revoked').length;
    const messages = identities.reduce((sum, identity) => sum + identity.messageCount, 0);
    const vault = identities.reduce((sum, identity) => sum + identity.vaultItemCount, 0);
    return { active, paused, revoked, messages, vault };
  }, [identities]);

  const filterOptions = useMemo(
    () =>
      [
        { value: 'all' as const, label: t('common.all'), count: identities.length },
        { value: 'active' as const, label: t('common.active'), count: stats.active },
        ...(stats.paused > 0 || filter === 'paused'
          ? [{ value: 'paused' as const, label: t('common.paused'), count: stats.paused }]
          : []),
        ...(stats.revoked > 0 || filter === 'revoked'
          ? [{ value: 'revoked' as const, label: t('common.revoked'), count: stats.revoked }]
          : []),
      ] as const,
    [identities.length, stats.active, stats.paused, stats.revoked, filter, t],
  );

  const filtered = useMemo(() => {
    const needle = query.trim().toLowerCase();
    return identities.filter((identity) => {
      if (filter !== 'all' && identity.status !== filter) return false;
      if (!needle) return true;
      return [identity.label, identity.site, identity.origin, identity.alias]
        .join(' ')
        .toLowerCase()
        .includes(needle);
    });
  }, [identities, filter, query]);

  const parsedOrigin = useMemo(() => normalizeUserOrigin(origin), [origin]);
  const domainDisplay = session?.setup.domain ?? 'yourdomain.com';

  const createAlias = async (event: FormEvent) => {
    event.preventDefault();
    const targetOrigin = parsedOrigin?.origin ?? origin.trim();
    const targetLabel = label.trim() || parsedOrigin?.suggestedLabel || undefined;
    setCreating(true);
    try {
      const identity = await api.createIdentity(targetOrigin, targetLabel);
      setIdentities((current) => [identity, ...current]);
      setCreateOpen(false);
      setOrigin('');
      setLabel('');
      let copiedNow = false;
      try {
        await copyText(identity.alias);
        copiedNow = true;
      } catch {
        // Clipboard permission optional
      }
      setAutoCopiedCreated(copiedNow);
      setCreated(identity);
      toast.push(copiedNow ? t('dash.toastCreatedCopied') : t('dash.toastCreated'), 'success');
    } catch (error) {
      toast.push(errorMessage(error), 'error');
    } finally {
      setCreating(false);
    }
  };

  const setBusy = useCallback((id: string, busy: boolean) => {
    setBusyIds((current) => {
      const next = new Set(current);
      if (busy) next.add(id);
      else next.delete(id);
      return next;
    });
  }, []);

  const applyStatus = useCallback(
    async (identityId: string, next: 'active' | 'paused', offerUndo: boolean, expectedStatus?: string) => {
      const live = identitiesRef.current.find((item) => item.id === identityId);
      if (!live || live.status === 'revoked') return;
      if (expectedStatus && live.status !== expectedStatus) return;
      const previous = live.status;
      setBusy(identityId, true);
      // Optimistic status update for immediate response
      setIdentities((current) =>
        current.map((item) => (item.id === identityId ? { ...item, status: next } : item)),
      );
      try {
        const updated = await api.updateIdentity(identityId, { status: next });
        setIdentities((current) => current.map((item) => (item.id === updated.id ? updated : item)));
        toast.push(
          next === 'active'
            ? t('dash.toastResumed', { label: updated.label })
            : t('dash.toastPaused', { label: updated.label }),
          'success',
          offerUndo && (previous === 'active' || previous === 'paused')
            ? {
                action: {
                  label: t('common.undo'),
                  onClick: () => void applyStatus(updated.id, previous, false, next),
                },
              }
            : undefined,
        );
      } catch (error) {
        toast.push(errorMessage(error), 'error');
        await load();
      } finally {
        setBusy(identityId, false);
      }
    },
    [toast, load, setBusy, t],
  );

  const toggleStatus = (identity: IdentityDTO) => {
    const next = identity.status === 'active' ? 'paused' : 'active';
    void applyStatus(identity.id, next, true);
  };

  const revoke = async () => {
    if (!revokeFor) return;
    const targetId = revokeFor.id;
    setBusy(targetId, true);
    try {
      const updated = await api.updateIdentity(targetId, { status: 'revoked' });
      setIdentities((current) => current.map((item) => (item.id === updated.id ? updated : item)));
      toast.push(t('dash.toastRevoked', { label: updated.label }), 'success');
      setRevokeFor(null);
    } catch (error) {
      toast.push(errorMessage(error), 'error');
    } finally {
      setBusy(targetId, false);
    }
  };

  const openTrace = async (identity: IdentityDTO) => {
    setTraceFor(identity);
    setTrace(null);
    setTraceLoading(true);
    try {
      const result = await api.getTrace(identity.id);
      setTrace(result.senders);
    } catch (error) {
      toast.push(errorMessage(error), 'error');
    } finally {
      setTraceLoading(false);
    }
  };

  const openMail = (identity: IdentityDTO) => {
    navigate(`/mail?identity=${encodeURIComponent(identity.id)}`);
  };

  return (
    <>
      <PageHeader
        eyebrow={t('dash.eyebrow')}
        title={t('dash.title')}
        description={t('dash.desc')}
        actions={
          <Button onClick={() => setCreateOpen(true)}>
            <PlusIcon className="h-4 w-4" />
            {t('dash.newAliasBtn')}
          </Button>
        }
      />

      <MxPendingBanner />

      <div className="mb-6 grid grid-cols-2 gap-3 lg:grid-cols-4">
        <Stat
          label={t('dash.statAliases')}
          value={identities.length}
          hint={t('dash.statActiveHint', { count: stats.active })}
          icon={<ShieldIcon className="h-4 w-4" />}
        />
        <Stat
          label={t('dash.statMessages')}
          value={stats.messages}
          hint={t('dash.statMessagesHint')}
          icon={<MailIcon className="h-4 w-4" />}
        />
        <Stat
          label={t('dash.statVault')}
          value={stats.vault}
          hint={t('dash.statVaultHint')}
          icon={<VaultIcon className="h-4 w-4" />}
        />
        <Stat
          label={t('dash.statDomain')}
          value={
            <span className="block truncate font-mono text-lg text-brass-200">
              {session?.setup.domain ?? t('common.notSet')}
            </span>
          }
          hint={session?.setup.domainMxOk ? t('dash.statMxOk') : t('dash.statMxPending')}
          icon={<SparkIcon className="h-4 w-4" />}
        />
      </div>

      {identities.length > 0 ? (
        <Card className="mb-6 flex flex-col gap-3 p-2.5 sm:flex-row sm:items-center">
          <SearchInput
            inputRef={searchInputRef}
            value={query}
            onChange={setQuery}
            placeholder={t('dash.searchPlaceholder')}
            shortcut="/"
            aria-label={t('dash.searchAria')}
          />
          {filterOptions.length > 1 ? (
            <SegmentedControl
              options={filterOptions}
              value={filter}
              onChange={setFilter}
              ariaLabel={t('dash.filterAria')}
              size="xs"
            />
          ) : null}
        </Card>
      ) : null}

      {loading ? (
        <div className="grid gap-4 md:grid-cols-2">
          {[0, 1, 2, 3].map((item) => (
            <Card key={item} className="p-5">
              <Skeleton className="h-10 w-10" />
              <Skeleton className="mt-4 h-5 w-40" />
              <Skeleton className="mt-2 h-4 w-56" />
              <Skeleton className="mt-5 h-9 w-full" />
            </Card>
          ))}
        </div>
      ) : filtered.length === 0 ? (
        <EmptyState
          icon={<SparkIcon className="h-5 w-5" />}
          title={identities.length === 0 ? t('dash.emptyFirstTitle') : t('dash.emptyMatchTitle')}
          description={
            identities.length === 0 ? t('dash.emptyFirstDesc') : t('dash.emptyMatchDesc')
          }
          action={
            identities.length === 0 ? (
              <Button onClick={() => setCreateOpen(true)}>
                <PlusIcon className="h-4 w-4" />
                {t('dash.newAliasBtn')}
              </Button>
            ) : (
              <Button
                variant="secondary"
                size="sm"
                onClick={() => {
                  setQuery('');
                  setFilter('all');
                }}
              >
                {t('dash.clearFilters')}
              </Button>
            )
          }
        />
      ) : (
        <div className="grid gap-4 md:grid-cols-2">
          {filtered.map((identity) => (
            <Card
              key={identity.id}
              className="group relative overflow-hidden p-5 transition-[border-color,box-shadow] duration-150 ease-[var(--ease-apple)] hover:border-white/[0.15]"
            >
              <div className="flex items-start justify-between gap-3">
                <div className="flex min-w-0 items-center gap-3">
                  <Avatar name={identity.site} />
                  <div className="min-w-0">
                    <div className="flex flex-wrap items-center gap-2">
                      <h3 className="truncate font-display text-xl text-mist-50">{identity.label}</h3>
                      <StatusPill status={identity.status} />
                    </div>
                    <a
                      href={identity.origin}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="mt-0.5 block truncate text-xs text-mist-500 transition-colors duration-150 hover:text-mist-300"
                    >
                      {identity.origin}
                    </a>
                  </div>
                </div>
              </div>

              <div className="mt-4 flex items-center gap-2 rounded-lg border border-white/[0.07] bg-ink-950/40 px-3 py-2 transition-colors duration-150 hover:border-white/[0.12]">
                <code className="min-w-0 flex-1 select-all truncate font-mono text-[12px] text-brass-200">
                  {identity.alias}
                </code>
                <CopyButton
                  value={identity.alias}
                  label={t('common.copy')}
                  toastLabel={t('dash.aliasToastLabel')}
                />
              </div>

              <div className="mt-4 grid grid-cols-3 gap-2 text-[11px]">
                <div>
                  <div className="text-mist-500">{t('dash.received')}</div>
                  <div className="mt-0.5 font-medium text-mist-200 tabular-nums">
                    {formatCount(identity.messageCount, locale)}
                  </div>
                </div>
                <div>
                  <div className="text-mist-500">{t('dash.lastMail')}</div>
                  <div className="mt-0.5 font-medium text-mist-200">
                    {formatRelative(identity.lastReceivedAt, locale)}
                  </div>
                </div>
                <div>
                  <div className="text-mist-500">{t('dash.vault')}</div>
                  <div className="mt-0.5 font-medium text-mist-200 tabular-nums">
                    {identity.vaultItemCount}
                  </div>
                </div>
              </div>

              <div className="mt-4 flex flex-wrap items-center gap-1.5 border-t border-white/[0.06] pt-3">
                <button
                  type="button"
                  onClick={() => openMail(identity)}
                  className={buttonClass('ghost', 'sm', 'px-2')}
                >
                  <MailIcon className="h-3.5 w-3.5" />
                  {t('dash.actionMail')}
                </button>
                <button
                  type="button"
                  onClick={() => void openTrace(identity)}
                  className={buttonClass('ghost', 'sm', 'px-2')}
                >
                  <SearchIcon className="h-3.5 w-3.5" />
                  {t('dash.actionTrace')}
                </button>
                {identity.status !== 'revoked' ? (
                  <button
                    type="button"
                    onClick={() => toggleStatus(identity)}
                    disabled={busyIds.has(identity.id)}
                    className={buttonClass('ghost', 'sm', 'px-2')}
                  >
                    {identity.status === 'active' ? (
                      <PauseIcon className="h-3.5 w-3.5" />
                    ) : (
                      <PlayIcon className="h-3.5 w-3.5" />
                    )}
                    {identity.status === 'active' ? t('dash.actionPause') : t('dash.actionResume')}
                  </button>
                ) : null}
                {identity.status !== 'revoked' ? (
                  <button
                    type="button"
                    onClick={() => setRevokeFor(identity)}
                    className={buttonClass(
                      'ghost',
                      'sm',
                      'ml-auto px-2 text-mist-500 hover:bg-coral-500/10 hover:text-coral-300',
                    )}
                  >
                    <BanIcon className="h-3.5 w-3.5" />
                    {t('common.revoke')}
                  </button>
                ) : (
                  <span className="ml-auto text-[10px] uppercase tracking-wide text-coral-400/75">
                    {t('dash.permDisabled')}
                  </span>
                )}
              </div>
            </Card>
          ))}
        </div>
      )}

      {/* Show onboarding explanation only before the user has created aliases */}
      {!loading && identities.length === 0 ? (
        <div className="mt-8 grid gap-3 md:grid-cols-3">
          {[
            { icon: ShieldIcon, title: t('dash.pillar1Title'), text: t('dash.pillar1Text') },
            { icon: MailIcon, title: t('dash.pillar2Title'), text: t('dash.pillar2Text') },
            { icon: VaultIcon, title: t('dash.pillar3Title'), text: t('dash.pillar3Text') },
          ].map((item) => (
            <div key={item.title} className="rounded-xl border border-white/[0.06] bg-white/[0.015] p-4">
              <item.icon className="h-4 w-4 text-brass-300" />
              <div className="mt-2 text-sm text-mist-200">{item.title}</div>
              <p className="mt-1 text-xs leading-relaxed text-mist-500">{item.text}</p>
            </div>
          ))}
        </div>
      ) : null}

      <CreateAliasModal
        open={createOpen}
        onClose={() => setCreateOpen(false)}
        origin={origin}
        onOriginChange={setOrigin}
        label={label}
        onLabelChange={setLabel}
        parsedOrigin={parsedOrigin}
        domainDisplay={domainDisplay}
        creating={creating}
        onSubmit={createAlias}
      />

      <CreatedAliasModal
        created={created}
        autoCopied={autoCopiedCreated}
        hasPairedDevice={hasPairedDevice}
        onClose={() => setCreated(null)}
        onPairExtension={() => navigate('/pair')}
      />

      <TraceAliasModal
        traceFor={traceFor}
        trace={trace}
        loading={traceLoading}
        onClose={() => {
          setTraceFor(null);
          setTrace(null);
        }}
      />

      <ConfirmModal
        open={revokeFor !== null}
        onClose={() => setRevokeFor(null)}
        onConfirm={revoke}
        title={t('dash.revokeModalTitle')}
        description={t('dash.revokeModalDesc')}
        confirmLabel={t('dash.revokeConfirmBtn')}
        cancelLabel={t('dash.revokeCancelBtn')}
        loading={revokeFor !== null && busyIds.has(revokeFor.id)}
      >
        {revokeFor ? (
          <div className="space-y-3">
            <div className="rounded-lg border border-white/[0.08] bg-ink-950/50 p-3 font-mono text-xs text-mist-300">
              {revokeFor.alias}
            </div>
            <p className="text-sm leading-relaxed text-mist-400">
              {t('dash.revokeBodyPrefix', {
                messages: revokeFor.messageCount,
                vault: revokeFor.vaultItemCount,
              })}
              <strong className="text-mist-200">{t('dash.revokeBodyPause')}</strong>
              {t('dash.revokeBodySuffix')}
            </p>
          </div>
        ) : null}
      </ConfirmModal>
    </>
  );
}
