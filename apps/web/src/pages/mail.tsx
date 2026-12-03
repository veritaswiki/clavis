import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  errorMessage,
  type IdentityDTO,
  type MailDetailDTO,
  type MailSummaryDTO,
  type MailView,
  type RealtimeEvent,
} from '@clavis/shared';
import { api } from '../lib/api';
import { useI18n } from '../lib/i18n';
import { useRealtime } from '../lib/realtime';
import { Link, useRouter } from '../lib/router';
import { useToast } from '../lib/toast';
import { useCopyFeedback } from '../lib/use-copy-feedback';
import { MailIcon, RefreshIcon, ShieldIcon } from '../components/icons';
import { MailDetailPane, type MailBody } from '../components/mail-detail-pane';
import { MailListPane } from '../components/mail-list-pane';
import { ConfirmModal } from '../components/modal';
import { CopyButton, StatusPill } from '../components/clavis-widgets';
import {
  Badge,
  Button,
  EmptyState,
  PageHeader,
  SegmentedControl,
  Select,
  buttonClass,
  cn,
} from '../components/ui';

export function MailPage() {
  const { t } = useI18n();
  const toast = useToast();
  const { searchParams, navigate } = useRouter();
  const queryIdentityId = searchParams.get('identity') ?? '';
  const [identities, setIdentities] = useState<IdentityDTO[]>([]);
  const [identityId, setIdentityId] = useState<string>(queryIdentityId);
  const [messages, setMessages] = useState<MailSummaryDTO[]>([]);
  const [cursor, setCursor] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [loadingMore, setLoadingMore] = useState(false);
  const [selected, setSelected] = useState<MailSummaryDTO | null>(null);
  const [detail, setDetail] = useState<MailDetailDTO | null>(null);
  const [body, setBody] = useState<MailBody | null>(null);
  const [bodyUrl, setBodyUrl] = useState<string | null>(null);
  const [detailLoading, setDetailLoading] = useState(false);
  const [images, setImages] = useState(false);
  const [loadingImages, setLoadingImages] = useState(false);
  const [mobileView, setMobileView] = useState<'list' | 'detail'>('list');
  const [view, setView] = useState<MailView>('inbox');
  const [archiving, setArchiving] = useState(false);
  const [confirmDeleteOpen, setConfirmDeleteOpen] = useState(false);
  const [deleting, setDeleting] = useState(false);
  const selectedIdRef = useRef<string | null>(null);
  selectedIdRef.current = selected?.id ?? null;
  const openSeqRef = useRef(0);
  const { copiedKey: copiedOtpId, copy: copyOtp } = useCopyFeedback(1500);

  const selectIdentity = useCallback(
    (nextId: string) => {
      setIdentityId(nextId);
      navigate(nextId ? `/mail?identity=${encodeURIComponent(nextId)}` : '/mail', {
        replace: true,
      });
    },
    [navigate],
  );

  // Sync URL -> state only when the URL query itself changes (deep links, browser back/forward)
  useEffect(() => {
    if (queryIdentityId) {
      setIdentityId(queryIdentityId);
    }
  }, [queryIdentityId]);

  const identity = useMemo(
    () => identities.find((item) => item.id === identityId) ?? null,
    [identities, identityId],
  );

  const initialQueryIdRef = useRef(queryIdentityId);
  initialQueryIdRef.current = queryIdentityId;

  const loadIdentities = useCallback(async () => {
    try {
      const result = await api.listIdentities();
      setIdentities(result.items);
      const requestedId = initialQueryIdRef.current;
      let resolvedId = requestedId;
      if (!result.items.some((item) => item.id === resolvedId)) {
        // Smart default: pick the alias with the most recent mail, falling back to first alias
        const withMail = result.items
          .filter((item) => item.lastReceivedAt)
          .sort((a, b) => Date.parse(b.lastReceivedAt ?? '') - Date.parse(a.lastReceivedAt ?? ''));
        resolvedId = withMail[0]?.id ?? result.items[0]?.id ?? '';
      }
      setIdentityId(resolvedId);
      if (resolvedId && resolvedId !== requestedId) {
        navigate(`/mail?identity=${encodeURIComponent(resolvedId)}`, { replace: true });
      }
    } catch (error) {
      toast.push(errorMessage(error), 'error');
    } finally {
      setLoading(false);
    }
  }, [navigate, toast]);

  useEffect(() => {
    void loadIdentities();
  }, [loadIdentities]);

  const openMessage = useCallback(
    async (message: MailSummaryDTO, targetIdentityId: string, showMobileDetail = true) => {
      const seq = ++openSeqRef.current;
      setSelected(message);
      if (showMobileDetail) setMobileView('detail');
      setDetail(null);
      setBody(null);
      setImages(false);
      setDetailLoading(true);
      try {
        const [detailResult, bodyResult] = await Promise.all([
          api.getMail(message.id, targetIdentityId),
          api.getMailBody(message.id, targetIdentityId, false),
        ]);
        if (openSeqRef.current !== seq) return;
        setDetail(detailResult);
        setBody(bodyResult);
        if (!message.readAt) {
          await api.markMailRead(message.id, targetIdentityId).catch(() => undefined);
          setMessages((current) =>
            current.map((item) =>
              item.id === message.id ? { ...item, readAt: new Date().toISOString() } : item,
            ),
          );
        }
      } catch (error) {
        if (openSeqRef.current !== seq) return;
        toast.push(errorMessage(error), 'error');
      } finally {
        if (openSeqRef.current === seq) setDetailLoading(false);
      }
    },
    [toast],
  );

  const loadMessages = useCallback(
    async (id: string, options: { preserveSelection?: boolean } = {}) => {
      const keepSelection = Boolean(options.preserveSelection);
      if (keepSelection) {
        setRefreshing(true);
      } else {
        openSeqRef.current += 1;
        setLoading(true);
        setSelected(null);
        setDetail(null);
        setBody(null);
        setMobileView('list');
      }
      try {
        const [page, fresh] = await Promise.all([
          api.listMail(id, undefined, 20, view),
          api.getIdentity(id),
        ]);
        setMessages(page.items);
        setCursor(page.nextCursor);
        setIdentities((current) => current.map((item) => (item.id === id ? fresh : item)));

        // On desktop, auto-select the newest message so the reader pane isn't empty
        const isDesktop = typeof window !== 'undefined' && window.innerWidth >= 1024;
        if (!keepSelection && isDesktop && page.items.length > 0) {
          void openMessage(page.items[0]!, id, false);
        } else if (keepSelection && selectedIdRef.current) {
          const stillThere = page.items.find((m) => m.id === selectedIdRef.current);
          if (!stillThere) {
            setSelected(null);
            setDetail(null);
            setBody(null);
            setMobileView('list');
          }
        }
      } catch (error) {
        toast.push(errorMessage(error), 'error');
      } finally {
        setLoading(false);
        setRefreshing(false);
      }
    },
    [openMessage, toast, view],
  );

  useEffect(() => {
    if (!identityId) {
      setMessages([]);
      setSelected(null);
      setLoading(false);
      return;
    }
    void loadMessages(identityId);
  }, [identityId, loadMessages]);

  const onRealtime = useCallback(
    (event: RealtimeEvent) => {
      if (event.type === 'mail.deleted' && event.identityId === identityId) {
        setMessages((current) => current.filter((m) => m.id !== event.messageId));
        if (selectedIdRef.current === event.messageId) {
          setSelected(null);
          setDetail(null);
          setBody(null);
          setMobileView('list');
        }
        return;
      }
      if (event.type === 'mail.updated' && event.identityId === identityId) {
        const matchesView =
          view === 'all' ||
          (view === 'inbox' && !event.message.archivedAt) ||
          (view === 'archived' && Boolean(event.message.archivedAt));
        setMessages((current) => {
          if (!matchesView) return current.filter((m) => m.id !== event.message.id);
          const exists = current.some((m) => m.id === event.message.id);
          return exists
            ? current.map((m) => (m.id === event.message.id ? event.message : m))
            : [event.message, ...current];
        });
        if (selectedIdRef.current === event.message.id) {
          setSelected(event.message);
          setDetail((curr) => (curr ? { ...curr, archivedAt: event.message.archivedAt } : curr));
        }
        return;
      }
      if (event.type !== 'mail.received' || event.identityId !== identityId) return;
      if (view !== 'archived') {
        setMessages((current) => [
          event.message,
          ...current.filter((message) => message.id !== event.message.id),
        ]);
      }
      setIdentities((current) =>
        current.map((item) =>
          item.id === identityId
            ? {
                ...item,
                messageCount: item.messageCount + 1,
                lastReceivedAt: event.message.receivedAt,
              }
            : item,
        ),
      );
      toast.push(t('mail.toastNewMail', { from: event.message.from.address }), 'info', {
        action: {
          label: t('mail.toastViewAction'),
          onClick: () => void openMessage(event.message, identityId, true),
        },
      });
    },
    [identityId, openMessage, t, toast, view],
  );
  useRealtime(onRealtime, Boolean(identityId));

  useEffect(() => {
    if (!body?.html) {
      setBodyUrl(null);
      return;
    }
    const blob = new Blob([body.html], { type: 'text/html' });
    const url = URL.createObjectURL(blob);
    setBodyUrl(url);
    return () => URL.revokeObjectURL(url);
  }, [body?.html]);

  const loadImages = async () => {
    if (!selected) return;
    setLoadingImages(true);
    try {
      const result = await api.getMailBody(selected.id, identityId, true);
      setBody(result);
      setImages(true);
    } catch (error) {
      toast.push(errorMessage(error), 'error');
    } finally {
      setLoadingImages(false);
    }
  };

  const loadMore = async () => {
    if (!cursor || !identityId) return;
    setLoadingMore(true);
    try {
      const page = await api.listMail(identityId, cursor, 20, view);
      setMessages((current) => [...current, ...page.items]);
      setCursor(page.nextCursor);
    } catch (error) {
      toast.push(errorMessage(error), 'error');
    } finally {
      setLoadingMore(false);
    }
  };

  const toggleArchive = async (archived: boolean) => {
    if (!selected || !identityId) return;
    setArchiving(true);
    try {
      const updated = await api.archiveMail(selected.id, identityId, archived);
      const staysVisible =
        view === 'all' || (view === 'inbox' && !archived) || (view === 'archived' && archived);
      if (staysVisible) {
        setMessages((current) => current.map((m) => (m.id === updated.id ? updated : m)));
        setSelected(updated);
        setDetail((curr) => (curr ? { ...curr, archivedAt: updated.archivedAt } : curr));
      } else {
        setMessages((current) => current.filter((m) => m.id !== updated.id));
        setSelected(null);
        setDetail(null);
        setBody(null);
        setMobileView('list');
      }
      toast.push(archived ? t('mail.toastArchived') : t('mail.toastUnarchived'), 'success');
    } catch (error) {
      toast.push(errorMessage(error), 'error');
    } finally {
      setArchiving(false);
    }
  };

  const confirmDelete = async () => {
    if (!selected || !identityId) return;
    setDeleting(true);
    try {
      const res = await api.deleteMail(selected.id, identityId);
      setMessages((current) => current.filter((m) => m.id !== selected.id));
      setIdentities((current) =>
        current.map((item) =>
          item.id === identityId ? { ...item, messageCount: res.messageCount } : item,
        ),
      );
      setSelected(null);
      setDetail(null);
      setBody(null);
      setMobileView('list');
      setConfirmDeleteOpen(false);
      toast.push(t('mail.toastDeleted'), 'success');
    } catch (error) {
      toast.push(errorMessage(error), 'error');
    } finally {
      setDeleting(false);
    }
  };

  const quickCopyOtp = useCallback(
    (code: string, key: string) => {
      void copyOtp(code, {
        key,
        sensitive: true,
        toastMessage: t('mail.toastOtpCopied'),
      });
    },
    [copyOtp, t],
  );

  if (identities.length === 0 && !loading) {
    return (
      <>
        <PageHeader
          eyebrow={t('mail.eyebrow')}
          title={t('mail.title')}
          description={t('mail.emptyPageDesc')}
        />
        <EmptyState
          icon={<MailIcon className="h-5 w-5" />}
          title={t('mail.noAliasesTitle')}
          description={t('mail.noAliasesDesc')}
          action={
            <Link to="/" className={buttonClass('primary', 'md')}>
              {t('mail.createAliasBtn')}
            </Link>
          }
        />
      </>
    );
  }

  return (
    <>
      <PageHeader
        eyebrow={t('mail.eyebrow')}
        title={t('mail.title')}
        description={t('mail.pageDesc')}
        actions={
          <div className="flex items-center gap-2">
            <Badge tone="neutral">
              <ShieldIcon className="h-3 w-3" />
              {t('mail.sandboxBadge')}
            </Badge>
            <Button
              variant="secondary"
              size="sm"
              onClick={() => identityId && void loadMessages(identityId, { preserveSelection: true })}
              disabled={!identityId || refreshing}
            >
              <RefreshIcon className={cn('h-3.5 w-3.5', refreshing && 'animate-spin')} />
              {t('common.refresh')}
            </Button>
          </div>
        }
      />

      <div className="mb-4 flex flex-col gap-2 sm:flex-row sm:items-center">
        <div className="w-full max-w-full sm:w-[420px]">
          <Select
            value={identityId}
            onChange={(event) => selectIdentity(event.target.value)}
            aria-label={t('mail.chooseAliasAria')}
          >
            {identities.map((item) => (
              <option key={item.id} value={item.id}>
                {item.label} ({item.messageCount}) · {item.alias}
              </option>
            ))}
          </Select>
        </div>
        {identity ? (
          <div className="flex flex-wrap items-center gap-2 text-xs text-fg-subtle">
            <StatusPill status={identity.status} />
            <CopyButton value={identity.alias} label={t('mail.copyAlias')} variant="ghost" />
          </div>
        ) : null}
        <div className="sm:ml-auto">
          <SegmentedControl
            ariaLabel={t('mail.viewFilterAria')}
            value={view}
            onChange={(next) => setView(next as MailView)}
            options={[
              { value: 'inbox', label: t('mail.viewInbox') },
              { value: 'archived', label: t('mail.viewArchived') },
              { value: 'all', label: t('common.all') },
            ]}
          />
        </div>
      </div>

      <div className="grid gap-4 lg:grid-cols-[360px_minmax(0,1fr)]">
        <MailListPane
          mobileView={mobileView}
          loading={loading}
          messages={messages}
          selectedId={selected?.id ?? null}
          copiedOtpId={copiedOtpId}
          cursor={cursor}
          loadingMore={loadingMore}
          onSelectMessage={(message) => void openMessage(message, identityId, true)}
          onQuickCopyOtp={quickCopyOtp}
          onLoadMore={() => void loadMore()}
        />

        <MailDetailPane
          identityId={identityId}
          mobileView={mobileView}
          onBackToList={() => setMobileView('list')}
          selected={selected}
          detail={detail}
          detailLoading={detailLoading}
          body={body}
          bodyUrl={bodyUrl}
          images={images}
          loadingImages={loadingImages}
          onLoadImages={() => void loadImages()}
          archiving={archiving}
          onToggleArchive={(archived) => void toggleArchive(archived)}
          onRequestDelete={() => setConfirmDeleteOpen(true)}
        />
      </div>

      <ConfirmModal
        open={confirmDeleteOpen}
        onClose={() => setConfirmDeleteOpen(false)}
        onConfirm={() => void confirmDelete()}
        title={t('mail.deleteModalTitle')}
        description={t('mail.deleteModalDesc')}
        confirmLabel={t('mail.deleteConfirmBtn')}
        loading={deleting}
      >
        {selected ? (
          <div className="rounded-lg border border-edge bg-surface-subtle p-3 text-xs text-fg-secondary">
            <div className="font-medium text-fg-primary">{selected.subject}</div>
            <div className="mt-1 font-mono text-[11px] text-fg-subtle">{selected.from.address}</div>
          </div>
        ) : null}
      </ConfirmModal>
    </>
  );
}
