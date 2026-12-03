import { useCallback, useEffect, useMemo, useState, type FormEvent } from 'react';
import {
  errorMessage,
  type AgentConnectionDTO,
  type IdentityDTO,
  type MailDraftDTO,
  type ServiceCredentialDTO,
} from '@clavis/shared';
import { formatDateTime } from '../../lib/format';
import { gatewayApi } from '../../lib/gateway-api';
import { useI18n } from '../../lib/i18n';
import { useToast } from '../../lib/toast';
import {
  ArrowRightIcon,
  CheckIcon,
  DownloadIcon,
  MailIcon,
  PlusIcon,
  RefreshIcon,
  TrashIcon,
} from '../icons';
import { ConfirmModal, Modal } from '../modal';
import {
  Badge,
  Button,
  Callout,
  Card,
  EmptyState,
  Field,
  Input,
  Select,
  Skeleton,
  Textarea,
  buttonClass,
  cn,
} from '../ui';

const OUTBOUND_PROVIDER_HOSTS = new Set([
  'api.resend.com',
  'api.postmarkapp.com',
  'api.sendgrid.com',
]);

function isOutboundMailCredential(cred: ServiceCredentialDTO): boolean {
  if (cred.status !== 'active') return false;
  const svc = cred.service.toLowerCase();
  if (svc.includes('resend') || svc.includes('postmark') || svc.includes('sendgrid')) return true;
  return cred.allowedDomains.some((d) => OUTBOUND_PROVIDER_HOSTS.has(d.toLowerCase()));
}

interface GatewayDraftsTabProps {
  identities: IdentityDTO[];
  credentials: ServiceCredentialDTO[];
  agents: AgentConnectionDTO[];
  onRefreshActivity: () => Promise<void>;
}

export function GatewayDraftsTab({
  identities,
  credentials,
  agents,
  onRefreshActivity,
}: GatewayDraftsTabProps) {
  const { locale, t } = useI18n();
  const toast = useToast();
  const [drafts, setDrafts] = useState<MailDraftDTO[]>([]);
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);

  const [editorOpen, setEditorOpen] = useState(false);
  const [editing, setEditing] = useState<MailDraftDTO | null>(null);
  const [identityId, setIdentityId] = useState('');
  const [toAddress, setToAddress] = useState('');
  const [subject, setSubject] = useState('');
  const [body, setBody] = useState('');
  const [saving, setSaving] = useState(false);

  const [sendingId, setSendingId] = useState<string | null>(null);
  const [deletingDraft, setDeletingDraft] = useState<MailDraftDTO | null>(null);
  const [deleting, setDeleting] = useState(false);

  const outboundCreds = useMemo(
    () => credentials.filter(isOutboundMailCredential),
    [credentials],
  );
  // Empty string uses Cloudflare native SEND_EMAIL (Tier-1 default with automatic BYO fallback).
  const [selectedCredId, setSelectedCredId] = useState<string>('');

  useEffect(() => {
    if (selectedCredId && !outboundCreds.some((c) => c.id === selectedCredId)) {
      setSelectedCredId('');
    }
  }, [outboundCreds, selectedCredId]);

  const identityMap = useMemo(
    () => new Map(identities.map((i) => [i.id, i])),
    [identities],
  );
  const agentMap = useMemo(
    () => new Map(agents.map((a) => [a.id, a.name])),
    [agents],
  );

  const loadDrafts = useCallback(
    async (spinner = false) => {
      if (spinner) setRefreshing(true);
      try {
        const res = await gatewayApi.listMailDrafts();
        setDrafts(res.items);
      } catch (err) {
        toast.push(errorMessage(err), 'error');
      } finally {
        setLoading(false);
        setRefreshing(false);
      }
    },
    [toast],
  );

  useEffect(() => {
    void loadDrafts();
  }, [loadDrafts]);

  const openCreate = () => {
    setEditing(null);
    setIdentityId(identities[0]?.id ?? '');
    setToAddress('');
    setSubject('');
    setBody('');
    setEditorOpen(true);
  };

  const openEdit = (draft: MailDraftDTO) => {
    setEditing(draft);
    setIdentityId(draft.identityId);
    setToAddress(draft.toAddress);
    setSubject(draft.subject);
    setBody(draft.body);
    setEditorOpen(true);
  };

  const saveDraft = async (event: FormEvent) => {
    event.preventDefault();
    if (!identityId || !toAddress.trim() || !subject.trim()) return;
    setSaving(true);
    try {
      if (editing) {
        const updated = await gatewayApi.updateMailDraft(editing.id, {
          identityId,
          toAddress: toAddress.trim(),
          subject: subject.trim(),
          body,
        });
        setDrafts((cur) => cur.map((d) => (d.id === updated.id ? updated : d)));
        toast.push(t('gwDraft.toastUpdated'), 'success');
      } else {
        const created = await gatewayApi.createMailDraft({
          identityId,
          toAddress: toAddress.trim(),
          subject: subject.trim(),
          body,
        });
        setDrafts((cur) => [created, ...cur]);
        toast.push(t('gwDraft.toastCreated'), 'success');
      }
      setEditorOpen(false);
    } catch (err) {
      toast.push(errorMessage(err), 'error');
    } finally {
      setSaving(false);
    }
  };

  const handleSend = async (draft: MailDraftDTO, manual = false) => {
    setSendingId(draft.id);
    try {
      const res = await gatewayApi.sendMailDraft(
        draft.id,
        manual ? { markSentManually: true } : { credentialId: selectedCredId || undefined },
      );
      setDrafts((cur) => cur.map((d) => (d.id === res.draft.id ? res.draft : d)));
      toast.push(
        manual
          ? t('gwDraft.toastMarkedSent')
          : res.fallbackFrom
            ? t('gwDraft.toastSentFallback', {
                provider: res.provider ?? 'provider',
                from: res.fallbackFrom,
              })
            : t('gwDraft.toastSentVia', { provider: res.provider ?? 'Cloudflare Email Sending' }),
        'success',
      );
      await onRefreshActivity();
    } catch (err) {
      toast.push(errorMessage(err), 'error');
      await loadDrafts();
    } finally {
      setSendingId(null);
    }
  };

  const handleDelete = async () => {
    if (!deletingDraft) return;
    setDeleting(true);
    try {
      await gatewayApi.deleteMailDraft(deletingDraft.id);
      setDrafts((cur) => cur.filter((d) => d.id !== deletingDraft.id));
      setDeletingDraft(null);
      toast.push(t('gwDraft.toastDeleted'), 'success');
    } catch (err) {
      toast.push(errorMessage(err), 'error');
    } finally {
      setDeleting(false);
    }
  };

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="font-display text-xl text-mist-50">{t('gwDraft.title')}</h2>
          <p className="mt-1 text-xs text-mist-400">{t('gwDraft.desc')}</p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          {outboundCreds.length > 0 ? (
            <Select
              value={selectedCredId}
              onChange={(e) => setSelectedCredId(e.target.value)}
              aria-label={t('gwDraft.providerAria')}
              className="w-60"
            >
              <option value="">{t('gwDraft.providerNative')}</option>
              {outboundCreds.map((c) => (
                <option key={c.id} value={c.id}>
                  {c.service} · {c.label}
                </option>
              ))}
            </Select>
          ) : null}
          <Button
            variant="ghost"
            size="sm"
            onClick={() => void loadDrafts(true)}
            disabled={refreshing}
          >
            <RefreshIcon className={cn('h-3.5 w-3.5', refreshing && 'animate-spin')} />
            {t('common.refresh')}
          </Button>
          <Button size="sm" onClick={openCreate} disabled={identities.length === 0}>
            <PlusIcon className="h-3.5 w-3.5" />
            {t('gwDraft.newBtn')}
          </Button>
        </div>
      </div>

      {outboundCreds.length === 0 ? (
        <Callout tone="info" title={t('gwDraft.noProviderTitle')}>
          {t('gwDraft.noProviderDesc')}
        </Callout>
      ) : null}

      {!selectedCredId ? (
        <Callout tone="warning" title={t('mx.emailPreviewWarningTitle')}>
          {t('mx.emailPreviewWarningBody')}
        </Callout>
      ) : null}

      {loading ? (
        <div className="space-y-3">
          <Skeleton className="h-24 w-full" />
          <Skeleton className="h-24 w-full" />
        </div>
      ) : drafts.length === 0 ? (
        <EmptyState
          icon={<MailIcon className="h-5 w-5" />}
          title={t('gwDraft.emptyTitle')}
          description={t('gwDraft.emptyDesc')}
        />
      ) : (
        <div className="space-y-3">
          {drafts.map((draft) => {
            const ident = identityMap.get(draft.identityId);
            const author =
              draft.agentId === 'owner-console'
                ? t('gwDraft.authorOwner')
                : agentMap.get(draft.agentId) ?? draft.agentId;
            const isSent = draft.status === 'sent';
            return (
              <Card key={draft.id} className="p-4">
                <div className="flex flex-wrap items-start justify-between gap-3">
                  <div className="min-w-0 flex-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-medium text-mist-100">{draft.subject}</span>
                      <Badge tone={isSent ? 'green' : 'brass'}>
                        {isSent ? t('gwDraft.statusSent') : t('gwDraft.statusDraft')}
                      </Badge>
                      <Badge tone="neutral">{author}</Badge>
                    </div>
                    <div className="mt-1.5 flex flex-wrap items-center gap-x-3 gap-y-1 text-xs text-mist-400">
                      <span className="font-mono">
                        {t('gwDraft.fromLabel')}: {ident?.alias ?? draft.identityId}
                      </span>
                      <span className="font-mono">
                        {t('gwDraft.toLabel')}: {draft.toAddress}
                      </span>
                      <span className="text-[11px] text-mist-500">
                        {formatDateTime(draft.updatedAt, locale)}
                      </span>
                    </div>
                    {draft.body ? (
                      <pre className="mt-2.5 max-h-32 overflow-auto whitespace-pre-wrap rounded-lg border border-white/[0.06] bg-ink-950/50 p-3 font-sans text-xs leading-relaxed text-mist-300">
                        {draft.body}
                      </pre>
                    ) : null}
                    {draft.sendError ? (
                      <p className="mt-2 text-xs text-coral-300">{draft.sendError}</p>
                    ) : null}
                    {draft.sentAt ? (
                      <p className="mt-2 text-[11px] text-mint-300">
                        {t('gwDraft.sentMeta', {
                          via: draft.sentVia ?? 'manual',
                          at: formatDateTime(draft.sentAt, locale),
                        })}
                      </p>
                    ) : null}
                  </div>
                  <div className="flex flex-wrap items-center gap-1.5">
                    {!isSent ? (
                      <Button
                        size="sm"
                        loading={sendingId === draft.id}
                        onClick={() => void handleSend(draft, false)}
                      >
                        <ArrowRightIcon className="h-3.5 w-3.5" />
                        {t('gwDraft.sendBtn')}
                      </Button>
                    ) : null}
                    {!isSent ? (
                      <Button
                        variant="secondary"
                        size="sm"
                        loading={sendingId === draft.id}
                        onClick={() => void handleSend(draft, true)}
                      >
                        <CheckIcon className="h-3.5 w-3.5" />
                        {t('gwDraft.markSentBtn')}
                      </Button>
                    ) : null}
                    <Button variant="secondary" size="sm" onClick={() => openEdit(draft)}>
                      {t('gwDraft.editBtn')}
                    </Button>
                    <a
                      href={gatewayApi.mailDraftEmlUrl(draft.id)}
                      download={`clavis-draft-${draft.id}.eml`}
                      className={buttonClass('secondary', 'sm')}
                    >
                      <DownloadIcon className="h-3.5 w-3.5" />
                      .eml
                    </a>
                    <Button
                      variant="danger"
                      size="sm"
                      onClick={() => setDeletingDraft(draft)}
                    >
                      <TrashIcon className="h-3.5 w-3.5" />
                    </Button>
                  </div>
                </div>
              </Card>
            );
          })}
        </div>
      )}

      <Modal
        open={editorOpen}
        onClose={() => setEditorOpen(false)}
        title={editing ? t('gwDraft.editModalTitle') : t('gwDraft.createModalTitle')}
      >
        <form className="space-y-4" onSubmit={saveDraft}>
          <Field label={t('gwDraft.fromField')} htmlFor="draft-identity">
            <Select
              id="draft-identity"
              value={identityId}
              onChange={(e) => setIdentityId(e.target.value)}
              required
            >
              {identities.map((i) => (
                <option key={i.id} value={i.id}>
                  {i.label} · {i.alias}
                </option>
              ))}
            </Select>
          </Field>
          <Field label={t('gwDraft.toField')} htmlFor="draft-to">
            <Input
              id="draft-to"
              type="email"
              value={toAddress}
              onChange={(e) => setToAddress(e.target.value)}
              placeholder="recipient@example.com"
              required
            />
          </Field>
          <Field label={t('gwDraft.subjectField')} htmlFor="draft-subject">
            <Input
              id="draft-subject"
              value={subject}
              onChange={(e) => setSubject(e.target.value)}
              placeholder={t('gwDraft.subjectPlaceholder')}
              required
            />
          </Field>
          <Field label={t('gwDraft.bodyField')} htmlFor="draft-body">
            <Textarea
              id="draft-body"
              rows={6}
              value={body}
              onChange={(e) => setBody(e.target.value)}
              placeholder={t('gwDraft.bodyPlaceholder')}
            />
          </Field>
          <div className="flex justify-end gap-2 pt-2">
            <Button type="button" variant="secondary" onClick={() => setEditorOpen(false)}>
              {t('common.cancel')}
            </Button>
            <Button type="submit" loading={saving}>
              {t('common.save')}
            </Button>
          </div>
        </form>
      </Modal>

      <ConfirmModal
        open={Boolean(deletingDraft)}
        onClose={() => setDeletingDraft(null)}
        onConfirm={() => void handleDelete()}
        title={t('gwDraft.deleteModalTitle')}
        description={t('gwDraft.deleteModalDesc')}
        confirmLabel={t('common.delete')}
        loading={deleting}
      >
        {deletingDraft ? (
          <div className="rounded-lg border border-white/[0.08] bg-white/[0.02] p-3 text-xs text-mist-300">
            {deletingDraft.subject} → {deletingDraft.toAddress}
          </div>
        ) : null}
      </ConfirmModal>
    </div>
  );
}
