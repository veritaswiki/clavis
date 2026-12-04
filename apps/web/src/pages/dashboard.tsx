import { useCallback, useEffect, useMemo, useRef, useState, type FormEvent } from 'react';
import {
  copyToClipboard,
  errorMessage,
  normalizeUserOrigin,
  type IdentityDTO,
  type RealtimeEvent,
  type TraceSenderDTO,
} from '@clavis/shared';
import { api } from '../lib/api';
import { useI18n } from '../lib/i18n';
import { useRealtime } from '../lib/realtime';
import { useRouter } from '../lib/router';
import { useSession } from '../lib/session';
import { useToast } from '../lib/toast';
import { useOptimisticToggle } from '../lib/use-optimistic-toggle';
import { MailIcon, PlusIcon, ShieldIcon, SparkIcon, VaultIcon } from '../components/icons';
import { IdentityCard } from '../components/identity-card';
import { MxPendingBanner } from '../components/mx-pending-banner';
import {
  CreateAliasModal,
  CreatedAliasModal,
  TraceAliasModal,
} from '../components/dashboard-modals';
import { ConfirmModal } from '../components/modal';
import {
  Button,
  Card,
  EmptyState,
  PageHeader,
  SearchInput,
  SegmentedControl,
  SkeletonCard,
  Stat,
} from '../components/ui';

type StatusFilter = 'all' | 'active' | 'paused' | 'revoked';

export function DashboardPage() {
  const { t } = useI18n();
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
        await copyToClipboard(identity.alias);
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

  const { busyIds, setBusy, applyToggle: applyStatus } = useOptimisticToggle<
    IdentityDTO,
    'active' | 'paused'
  >({
    items: identities,
    setItems: setIdentities,
    getValue: (item) => (item.status === 'paused' ? 'paused' : 'active'),
    canToggle: (item) => item.status !== 'revoked',
    canUndo: (prev) => prev === 'active' || prev === 'paused',
    patchOptimistic: (item, next) => ({ ...item, status: next }),
    persist: (id, next) => api.updateIdentity(id, { status: next }),
    getSuccessToast: (updated, next) => ({
      message:
        next === 'active'
          ? t('dash.toastResumed', { label: updated.label })
          : t('dash.toastPaused', { label: updated.label }),
      tone: 'success',
    }),
    undoLabel: t('common.undo'),
    onErrorRefresh: load,
  });

  const toggleStatus = useCallback(
    (identity: IdentityDTO) => {
      const next = identity.status === 'active' ? 'paused' : 'active';
      void applyStatus(identity.id, next, true);
    },
    [applyStatus],
  );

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

  const openTrace = useCallback(
    async (identity: IdentityDTO) => {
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
    },
    [toast],
  );

  const openMail = useCallback(
    (identity: IdentityDTO) => {
      navigate(`/mail?identity=${encodeURIComponent(identity.id)}`);
    },
    [navigate],
  );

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
            <span
              className="block truncate font-mono text-sm leading-7 text-brass-200 sm:text-lg"
              title={session?.setup.domain ?? undefined}
            >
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
            <SkeletonCard key={item} />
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
            <IdentityCard
              key={identity.id}
              identity={identity}
              busy={busyIds.has(identity.id)}
              onOpenMail={openMail}
              onOpenTrace={openTrace}
              onToggleStatus={toggleStatus}
              onRequestRevoke={setRevokeFor}
            />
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
            <div key={item.title} className="rounded-xl border border-edge-subtle bg-surface-subtle p-4">
              <item.icon className="h-4 w-4 text-brass-300" />
              <div className="mt-2 text-sm text-fg-secondary">{item.title}</div>
              <p className="mt-1 text-xs leading-relaxed text-fg-subtle">{item.text}</p>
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
            <div className="rounded-lg border border-edge bg-surface-sunken p-3 font-mono text-xs text-fg-secondary">
              {revokeFor.alias}
            </div>
            <p className="text-sm leading-relaxed text-fg-muted">
              {t('dash.revokeBodyPrefix', {
                messages: revokeFor.messageCount,
                vault: revokeFor.vaultItemCount,
              })}
              <strong className="text-fg-secondary">{t('dash.revokeBodyPause')}</strong>
              {t('dash.revokeBodySuffix')}
            </p>
          </div>
        ) : null}
      </ConfirmModal>
    </>
  );
}
