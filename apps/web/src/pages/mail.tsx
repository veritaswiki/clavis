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
import { copyText, formatRelative, scheduleClipboardClear } from '../lib/format';
import { useI18n } from '../lib/i18n';
import { useRealtime } from '../lib/realtime';
import { Link, useRouter } from '../lib/router';
import { useToast } from '../lib/toast';
import {
  CheckIcon,
  CopyIcon,
  LinkIcon,
  MailIcon,
  PaperclipIcon,
  RefreshIcon,
  ShieldIcon,
} from '../components/icons';
import { MailDetailPane, type MailBody } from '../components/mail-detail-pane';
import { ConfirmModal } from '../components/modal';
import { CopyButton, StatusPill, TrustBadge } from '../components/clavis-widgets';
import {
  Badge,
  Button,
  Card,
  EmptyState,
  PageHeader,
  SegmentedControl,
  Select,
  Skeleton,
  buttonClass,
  cn,
} from '../components/ui';

export function MailPage() {
  const { locale, t } = useI18n();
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
  const [copiedOtpId, setCopiedOtpId] = useState<string | null>(null);
  const [mobileView, setMobileView] = useState<'list' | 'detail'>('list');
  const [view, setView] = useState<MailView>('inbox');
  const [archiving, setArchiving] = useState(false);
  const [confirmDeleteOpen, setConfirmDeleteOpen] = useState(false);
  const [deleting, setDeleting] = useState(false);
  const selectedIdRef = useRef<string | null>(null);
  selectedIdRef.current = selected?.id ?? null;
  const openSeqRef = useRef(0);
  const otpCopyTimerRef = useRef<number | null>(null);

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

  useEffect(() => {
    return () => {
      if (otpCopyTimerRef.current !== null) window.clearTimeout(otpCopyTimerRef.current);
    };
  }, []);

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

  const quickCopyOtp = async (code: string, key: string) => {
    try {
      await copyText(code);
      scheduleClipboardClear();
      setCopiedOtpId(key);
      toast.push(t('mail.toastOtpCopied'), 'success');
      if (otpCopyTimerRef.current !== null) window.clearTimeout(otpCopyTimerRef.current);
      otpCopyTimerRef.current = window.setTimeout(() => {
        setCopiedOtpId((curr) => (curr === key ? null : curr));
        otpCopyTimerRef.current = null;
      }, 1500);
    } catch {
      toast.push(t('common.clipboardError'), 'error');
    }
  };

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
          <div className="flex flex-wrap items-center gap-2 text-xs text-mist-500">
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
        <Card
          className={cn(
            'overflow-hidden',
            mobileView === 'detail' ? 'hidden lg:block' : 'animate-slide-in-left lg:animate-none',
          )}
        >
          <div className="flex items-center justify-between border-b border-white/[0.06] px-4 py-3">
            <span className="text-xs font-medium text-mist-200">{t('mail.inboxHeading')}</span>
            <span className="text-[10px] uppercase tracking-wide text-mist-500 tabular-nums">
              {t('mail.loadedCount', { count: messages.length })}
            </span>
          </div>
          <div className="max-h-[640px] overflow-y-auto scrollbar-thin">
            {loading ? (
              <div className="space-y-2 p-3">
                {[0, 1, 2, 3].map((item) => (
                  <Skeleton key={item} className="h-20 w-full" />
                ))}
              </div>
            ) : messages.length === 0 ? (
              <div className="p-4">
                <EmptyState
                  icon={<MailIcon className="h-5 w-5" />}
                  title={t('mail.inboxZeroTitle')}
                  description={t('mail.inboxZeroDesc')}
                  className="border-0 bg-transparent px-2 py-10"
                />
              </div>
            ) : (
              <>
                {messages.map((message) => {
                  const isSelected = selected?.id === message.id;
                  const otpCopiedHere = copiedOtpId === `row-${message.id}`;
                  return (
                    <div
                      key={message.id}
                      className={cn(
                        'border-b border-white/[0.04] px-4 py-3 text-left transition-[background-color,box-shadow] duration-150 ease-[var(--ease-apple)] last:border-0',
                        isSelected
                          ? 'bg-brass-300/[0.08] shadow-[inset_2px_0_0_var(--color-brass-300)]'
                          : 'hover:bg-white/[0.035]',
                      )}
                    >
                      <button
                        type="button"
                        onClick={() => void openMessage(message, identityId, true)}
                        className="block w-full rounded-md text-left focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-brass-300/60"
                      >
                        <div className="flex items-center justify-between gap-2">
                          <div className="flex min-w-0 items-center gap-2">
                            <span
                              className={cn(
                                'h-1.5 w-1.5 shrink-0 rounded-full bg-brass-300 transition-[transform,opacity] duration-200 ease-[var(--ease-apple)]',
                                message.readAt ? 'scale-0 opacity-0' : 'scale-100 opacity-100',
                              )}
                              aria-hidden="true"
                            />
                            <span
                              className={cn(
                                'truncate text-xs',
                                message.readAt ? 'font-normal text-mist-300' : 'font-semibold text-mist-50',
                              )}
                            >
                              {message.from.name || message.from.address}
                            </span>
                          </div>
                          <span className="shrink-0 text-[10px] text-mist-500">
                            {formatRelative(message.receivedAt, locale)}
                          </span>
                        </div>
                        <div className="mt-1 truncate text-xs text-mist-300">{message.subject}</div>
                        <div className="mt-1 truncate text-[11px] text-mist-500">{message.snippet}</div>
                      </button>
                      <div className="mt-2 flex flex-wrap items-center gap-1.5">
                        <TrustBadge trust={message.trust} />
                        {message.otp ? (
                          <button
                            type="button"
                            onClick={() => void quickCopyOtp(message.otp!.code, `row-${message.id}`)}
                            title={t('mail.clickToCopyOtp')}
                            className="interactive-lift inline-flex items-center gap-1 rounded-full border border-brass-300/30 bg-brass-300/12 px-2 py-0.5 font-mono text-[11px] font-medium text-brass-200 hover:border-brass-300/55"
                          >
                            {otpCopiedHere ? (
                              <CheckIcon className="animate-check-draw h-3 w-3 text-mint-400" />
                            ) : (
                              <CopyIcon className="h-3 w-3 opacity-75" />
                            )}
                            {otpCopiedHere ? t('common.copied') : message.otp.code}
                          </button>
                        ) : null}
                        {message.linkCount > 0 ? (
                          <Badge tone="blue">
                            <LinkIcon className="h-3 w-3" />
                            {message.linkCount}
                          </Badge>
                        ) : null}
                        {message.attachmentCount > 0 ? (
                          <Badge tone="neutral">
                            <PaperclipIcon className="h-3 w-3" />
                            {message.attachmentCount}
                          </Badge>
                        ) : null}
                      </div>
                    </div>
                  );
                })}
                {cursor ? (
                  <div className="p-3">
                    <Button
                      variant="secondary"
                      size="sm"
                      className="w-full"
                      onClick={() => void loadMore()}
                      loading={loadingMore}
                    >
                      {t('mail.loadOlder')}
                    </Button>
                  </div>
                ) : null}
              </>
            )}
          </div>
        </Card>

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
          copiedOtpId={copiedOtpId}
          onQuickCopyOtp={(code, marker) => void quickCopyOtp(code, marker)}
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
          <div className="rounded-lg border border-white/[0.08] bg-white/[0.02] p-3 text-xs text-mist-300">
            <div className="font-medium text-mist-100">{selected.subject}</div>
            <div className="mt-1 font-mono text-[11px] text-mist-500">{selected.from.address}</div>
          </div>
        ) : null}
      </ConfirmModal>
    </>
  );
}
