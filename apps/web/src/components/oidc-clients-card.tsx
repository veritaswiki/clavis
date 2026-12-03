import { useCallback, useEffect, useState, type FormEvent } from 'react';
import {
  errorMessage,
  type IdentityDTO,
  type OidcClientCreatedDTO,
  type OidcClientDTO,
} from '@clavis/shared';
import { api } from '../lib/api';
import { useI18n } from '../lib/i18n';
import { useSession } from '../lib/session';
import { useToast } from '../lib/toast';
import { CopyButton } from './clavis-widgets';
import { PlusIcon, ShieldIcon, TrashIcon } from './icons';
import { ConfirmModal } from './modal';
import {
  Badge,
  Button,
  Callout,
  Card,
  Field,
  Input,
  Select,
  Skeleton,
  Textarea,
} from './ui';

export function OidcClientsCard({ onAuditChange }: { onAuditChange?: () => void }) {
  const { t } = useI18n();
  const { session } = useSession();
  const toast = useToast();
  const [clients, setClients] = useState<OidcClientDTO[]>([]);
  const [identities, setIdentities] = useState<IdentityDTO[]>([]);
  const [issuer, setIssuer] = useState<string>(() =>
    typeof window !== 'undefined' ? window.location.origin : '',
  );
  const [loading, setLoading] = useState(true);
  const [name, setName] = useState('');
  const [redirectUrisText, setRedirectUrisText] = useState('');
  const [confidential, setConfidential] = useState(false);
  const [defaultIdentityId, setDefaultIdentityId] = useState('');
  const [creating, setCreating] = useState(false);
  const [createdSecret, setCreatedSecret] = useState<OidcClientCreatedDTO | null>(null);
  const [deletingTarget, setDeletingTarget] = useState<OidcClientDTO | null>(null);
  const [deleting, setDeleting] = useState(false);

  const load = useCallback(async () => {
    try {
      const [oidcRes, idRes] = await Promise.all([api.listOidcClients(), api.listIdentities()]);
      setClients(oidcRes.items);
      setIssuer(oidcRes.issuer);
      setIdentities(idRes.items.filter((item) => item.status === 'active'));
    } catch (error) {
      toast.push(errorMessage(error), 'error');
    } finally {
      setLoading(false);
    }
  }, [toast]);

  useEffect(() => {
    void load();
  }, [load]);

  const handleCreate = async (event: FormEvent) => {
    event.preventDefault();
    const trimmedName = name.trim();
    const redirectUris = redirectUrisText
      .split(/[\n,]+/)
      .map((item) => item.trim())
      .filter(Boolean);
    if (!trimmedName || redirectUris.length === 0) {
      toast.push(t('oidc.errMissingFields'), 'error');
      return;
    }
    setCreating(true);
    try {
      const created = await api.createOidcClient({
        name: trimmedName,
        redirectUris,
        confidential,
        identityId: defaultIdentityId || null,
      });
      setCreatedSecret(created);
      setName('');
      setRedirectUrisText('');
      setConfidential(false);
      setDefaultIdentityId('');
      toast.push(t('oidc.toastCreated'), 'success');
      await load();
      onAuditChange?.();
    } catch (error) {
      toast.push(errorMessage(error), 'error');
    } finally {
      setCreating(false);
    }
  };

  const handleDelete = async () => {
    if (!deletingTarget) return;
    setDeleting(true);
    try {
      await api.deleteOidcClient(deletingTarget.clientId);
      if (createdSecret?.clientId === deletingTarget.clientId) setCreatedSecret(null);
      setDeletingTarget(null);
      toast.push(t('oidc.toastDeleted'), 'success');
      await load();
      onAuditChange?.();
    } catch (error) {
      toast.push(errorMessage(error), 'error');
    } finally {
      setDeleting(false);
    }
  };

  const discoveryUrl = `${issuer}/.well-known/openid-configuration`;
  const jwksUrl = `${issuer}/oauth/jwks`;

  return (
    <Card className="p-6">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <ShieldIcon className="h-4 w-4 text-brass-300" />
          <h2 className="font-display text-xl text-mist-50">{t('oidc.title')}</h2>
        </div>
        <Badge tone="green">{t('oidc.badgeActive')}</Badge>
      </div>
      <p className="mt-1 text-xs leading-relaxed text-mist-500">{t('oidc.desc')}</p>

      <div className="mt-4 space-y-2 rounded-xl border border-white/[0.06] bg-white/[0.02] p-3 text-xs">
        <EndpointRow label={t('oidc.issuerLabel')} value={issuer} copyLabel={t('oidc.copyUrl')} />
        <EndpointRow
          label={t('oidc.discoveryLabel')}
          value={discoveryUrl}
          copyLabel={t('oidc.copyUrl')}
        />
        <EndpointRow label={t('oidc.jwksLabel')} value={jwksUrl} copyLabel={t('oidc.copyUrl')} />
      </div>

      {createdSecret?.clientSecret ? (
        <div className="mt-4">
          <Callout tone="warning" title={t('oidc.secretOnceTitle')}>
            <p className="text-xs leading-relaxed">{t('oidc.secretOnceDesc')}</p>
            <div className="mt-2 flex flex-wrap items-center gap-2">
              <code className="break-all rounded bg-ink-950/80 px-2 py-1 font-mono text-[11px] text-mist-100">
                {createdSecret.clientSecret}
              </code>
              <CopyButton value={createdSecret.clientSecret} label={t('oidc.copySecret')} sensitive />
            </div>
          </Callout>
        </div>
      ) : null}

      <form className="mt-5 space-y-3" onSubmit={handleCreate}>
        <div className="grid gap-3 sm:grid-cols-2">
          <Field label={t('oidc.clientNameLabel')} htmlFor="oidc-client-name">
            <Input
              id="oidc-client-name"
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder={t('oidc.clientNamePlaceholder')}
              required
            />
          </Field>
          <Field label={t('oidc.defaultAliasLabel')} htmlFor="oidc-default-alias">
            <Select
              id="oidc-default-alias"
              value={defaultIdentityId}
              onChange={(e) => setDefaultIdentityId(e.target.value)}
            >
              <option value="">
                {t('oidc.ownerEmailOption', { email: session?.owner?.email ?? 'owner' })}
              </option>
              {identities.map((item) => (
                <option key={item.id} value={item.id}>
                  {item.alias} ({item.label || item.site})
                </option>
              ))}
            </Select>
          </Field>
        </div>

        <Field
          label={t('oidc.redirectUrisLabel')}
          hint={t('oidc.redirectUrisHint')}
          htmlFor="oidc-redirect-uris"
        >
          <Textarea
            id="oidc-redirect-uris"
            rows={2}
            value={redirectUrisText}
            onChange={(e) => setRedirectUrisText(e.target.value)}
            placeholder={t('oidc.redirectUrisPlaceholder')}
            className="font-mono text-xs"
            required
          />
        </Field>

        <div className="flex flex-wrap items-center justify-between gap-3">
          <label className="flex cursor-pointer items-center gap-2 text-xs text-mist-300">
            <input
              type="checkbox"
              checked={confidential}
              onChange={(e) => setConfidential(e.target.checked)}
              className="h-4 w-4 rounded border-white/20 bg-ink-950 accent-brass-300"
            />
            <span>{t('oidc.confidentialLabel')}</span>
            <span className="text-[11px] text-mist-500">({t('oidc.confidentialHint')})</span>
          </label>
          <Button type="submit" size="sm" loading={creating}>
            <PlusIcon className="h-3.5 w-3.5" />
            {t('oidc.createBtn')}
          </Button>
        </div>
      </form>

      <div className="mt-5 space-y-2">
        {loading ? (
          <Skeleton className="h-14 w-full" />
        ) : clients.length === 0 ? (
          <div className="rounded-xl border border-dashed border-white/[0.08] p-4 text-center text-xs text-mist-500">
            {t('oidc.emptyClients')}
          </div>
        ) : (
          clients.map((client) => (
            <div
              key={client.clientId}
              className="flex flex-wrap items-start justify-between gap-3 rounded-xl border border-white/[0.06] bg-white/[0.015] p-3"
            >
              <div className="min-w-0 flex-1 space-y-1">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="text-xs font-medium text-mist-100">{client.name}</span>
                  <Badge tone={client.confidential ? 'brass' : 'neutral'}>
                    {client.confidential ? t('oidc.typeConfidential') : t('oidc.typePublic')}
                  </Badge>
                </div>
                <div className="flex flex-wrap items-center gap-2 font-mono text-[11px] text-mist-400">
                  <span className="truncate">{client.clientId}</span>
                  <CopyButton value={client.clientId} label={t('oidc.copyClientId')} />
                </div>
                <div className="truncate font-mono text-[10px] text-mist-500">
                  {client.redirectUris.join(' · ')}
                </div>
              </div>
              <Button
                type="button"
                variant="ghost"
                size="sm"
                aria-label={t('oidc.deleteAria', { name: client.name })}
                onClick={() => setDeletingTarget(client)}
              >
                <TrashIcon className="h-3.5 w-3.5 text-rose-400" />
              </Button>
            </div>
          ))
        )}
      </div>

      <ConfirmModal
        open={Boolean(deletingTarget)}
        onClose={() => setDeletingTarget(null)}
        onConfirm={() => void handleDelete()}
        title={t('oidc.deleteModalTitle')}
        description={t('oidc.deleteModalDesc', { name: deletingTarget?.name ?? '' })}
        confirmLabel={t('oidc.deleteConfirm')}
        loading={deleting}
      />
    </Card>
  );
}

function EndpointRow({
  label,
  value,
  copyLabel,
}: {
  label: string;
  value: string;
  copyLabel: string;
}) {
  return (
    <div className="flex flex-wrap items-center justify-between gap-2">
      <span className="text-mist-500">{label}</span>
      <div className="flex min-w-0 items-center gap-2">
        <span className="truncate font-mono text-[11px] text-mist-300">{value}</span>
        <CopyButton value={value} label={copyLabel} />
      </div>
    </div>
  );
}
