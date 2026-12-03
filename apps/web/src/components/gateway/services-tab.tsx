import { useMemo, useState, type Dispatch, type SetStateAction } from 'react';
import { errorMessage, type IdentityDTO, type ServiceCredentialDTO } from '@clavis/shared';
import { formatPathPolicySummary, isEdgeSigningMode } from '../../lib/credential-policy';
import { formatRelative as relativeTime } from '../../lib/format';
import { gatewayApi } from '../../lib/gateway-api';
import { useI18n } from '../../lib/i18n';
import { useToast } from '../../lib/toast';
import { useOptimisticToggle } from '../../lib/use-optimistic-toggle';
import { StatusPill } from '../clavis-widgets';
import { BoltIcon, DownloadIcon, KeyIcon, PlusIcon, ShieldIcon, TrashIcon } from '../icons';
import { ConfirmModal } from '../modal';
import { Badge, Button, Card, EmptyState, KeyValueRow } from '../ui';
import { VarlockSchemaModal } from './varlock-schema-modal';

const SIGN_BADGE_KEYS = {
  'hmac-sha256': 'gwSvc.signBadgeHmac256',
  'hmac-sha512': 'gwSvc.signBadgeHmac512',
  'aws-sigv4': 'gwSvc.signBadgeAwsSigV4',
} as const;

export function GatewayServicesTab({
  credentials,
  identities,
  onCredentialsChange,
  onAddCredential,
  onEditCredential,
  onRefreshServices,
  onCredentialDeleted,
  onRefreshActivity,
}: {
  credentials: ServiceCredentialDTO[];
  identities: ReadonlyArray<IdentityDTO>;
  onCredentialsChange: Dispatch<SetStateAction<ServiceCredentialDTO[]>>;
  onAddCredential: () => void;
  onEditCredential: (cred: ServiceCredentialDTO) => void;
  onRefreshServices: () => Promise<void>;
  onCredentialDeleted: () => Promise<void>;
  onRefreshActivity: () => Promise<void>;
}) {
  const { locale, t } = useI18n();
  const toast = useToast();
  const [probingId, setProbingId] = useState<string | null>(null);
  const [deleteTarget, setDeleteTarget] = useState<ServiceCredentialDTO | null>(null);
  const [deleting, setDeleting] = useState(false);
  const [varlockOpen, setVarlockOpen] = useState(false);

  const identityById = useMemo(
    () => new Map(identities.map((i) => [i.id, i])),
    [identities],
  );

  const { busyIds: busyCredIds, applyToggle: applyCredStatus } = useOptimisticToggle<
    ServiceCredentialDTO,
    'active' | 'paused'
  >({
    items: credentials,
    setItems: onCredentialsChange,
    getValue: (c) => (c.status === 'paused' ? 'paused' : 'active'),
    canUndo: (prev) => prev === 'active' || prev === 'paused',
    patchOptimistic: (c, next) => ({ ...c, status: next }),
    persist: (id, next) => gatewayApi.updateCredential(id, { status: next }),
    getSuccessToast: (updated, next) => ({
      message:
        next === 'paused'
          ? t('gwSvc.toastPaused', { label: updated.label })
          : t('gwSvc.toastResumed', { label: updated.label }),
      tone: 'success',
    }),
    getErrorMessage: (err) => errorMessage(err, t('gwSvc.errUpdateStatus')),
    undoLabel: t('common.undo'),
    onErrorRefresh: onRefreshServices,
  });

  const handleProbeCredential = async (cred: ServiceCredentialDTO) => {
    setProbingId(cred.id);
    try {
      const res = await gatewayApi.probeCredential(cred.id);
      if (res.ok && res.probe) {
        toast.push(
          t('gwSvc.toastProbeOk', {
            service: cred.service,
            status: res.probe.httpStatus ?? '—',
            latency: res.probe.latencyMs,
          }),
          res.probe.reachable ? 'success' : 'info',
        );
      } else {
        toast.push(res.error ?? t('gwSvc.errProbe'), 'error');
      }
      await Promise.all([onRefreshServices(), onRefreshActivity()]);
    } catch (err) {
      toast.push(errorMessage(err, t('gwSvc.errProbeReq')), 'error');
    } finally {
      setProbingId(null);
    }
  };

  const confirmDelete = async () => {
    if (!deleteTarget) return;
    setDeleting(true);
    try {
      await gatewayApi.deleteCredential(deleteTarget.id);
      toast.push(t('gwSvc.toastDeleted', { label: deleteTarget.label }), 'success');
      setDeleteTarget(null);
      await onCredentialDeleted();
    } catch (err) {
      toast.push(errorMessage(err, t('gwSvc.errDelete')), 'error');
    } finally {
      setDeleting(false);
    }
  };

  return (
    <>
      <div className="animate-panel-swap space-y-4">
        {credentials.length === 0 ? (
          <EmptyState
            icon={<KeyIcon className="h-5 w-5" />}
            title={t('gwSvc.emptyTitle')}
            description={t('gwSvc.emptyDesc')}
            action={
              <Button onClick={onAddCredential}>
                <PlusIcon className="h-4 w-4" />
                {t('gwSvc.addFirst')}
              </Button>
            }
          />
        ) : (
          <>
            <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-edge bg-surface-subtle px-3.5 py-2.5">
              <span className="text-xs text-fg-muted">{t('gwSvc.varlockBarHint')}</span>
              <Button variant="secondary" size="sm" onClick={() => setVarlockOpen(true)}>
                <DownloadIcon className="h-3.5 w-3.5" />
                {t('gwSvc.exportVarlock')}
              </Button>
            </div>
            <div className="grid gap-4 md:grid-cols-2">
              {credentials.map((cred) => {
                const linkedIdentity = cred.identityId ? identityById.get(cred.identityId) : null;
                const allowCount = cred.allowedPaths?.length ?? 0;
                const denyCount = cred.deniedPaths?.length ?? 0;
                const pathPolicyLabel = formatPathPolicySummary(allowCount, denyCount, t);
                const pathPolicyTitle = pathPolicyLabel
                  ? t('gwSvc.pathPolicyTitle', {
                      allow:
                        allowCount > 0
                          ? cred.allowedPaths!.join(', ')
                          : t('gwSvc.pathPolicyAny'),
                      deny:
                        denyCount > 0
                          ? cred.deniedPaths!.join(', ')
                          : t('gwSvc.pathPolicyNone'),
                    })
                  : undefined;
                const signMode = isEdgeSigningMode(cred.authInjection.mode)
                  ? cred.authInjection.mode
                  : null;
                return (
                  <Card
                    key={cred.id}
                    className="flex flex-col justify-between p-5 transition-[border-color,box-shadow] duration-150 ease-[var(--ease-apple)] hover:border-edge-strong"
                  >
                    <div>
                      <div className="flex items-start justify-between gap-3">
                        <div className="min-w-0">
                          <div className="flex flex-wrap items-center gap-2">
                            <h3 className="font-display text-lg text-fg-primary">{cred.service}</h3>
                            <Badge tone="neutral">
                              {t('gwSvc.groupBadge', { group: cred.groupName })}
                            </Badge>
                            <Badge
                              tone={
                                cred.ownerMode === 'shared'
                                  ? 'brass'
                                  : cred.ownerMode === 'human'
                                    ? 'blue'
                                    : 'violet'
                              }
                            >
                              {cred.ownerMode === 'shared'
                                ? t('gwSvc.ownerShared')
                                : cred.ownerMode === 'human'
                                  ? t('gwSvc.ownerHuman')
                                  : t('gwSvc.ownerAgent')}
                            </Badge>
                            {pathPolicyLabel ? (
                              <span title={pathPolicyTitle}>
                                <Badge tone="amber">{pathPolicyLabel}</Badge>
                              </span>
                            ) : null}
                            {signMode ? (
                              <Badge tone="green">
                                <ShieldIcon className="h-3 w-3" />
                                {t(SIGN_BADGE_KEYS[signMode])}
                              </Badge>
                            ) : null}
                          </div>
                          <div className="mt-1 text-xs text-fg-muted">{cred.label}</div>
                        </div>
                        <StatusPill status={cred.status} />
                      </div>

                    <div className="mt-4 space-y-2 rounded-xl border border-edge-subtle bg-surface-subtle p-3 text-xs">
                      <KeyValueRow
                        label={t('gwSvc.keyFingerprint')}
                        value={cred.secretFingerprint}
                        mono
                        valueClassName="text-xs text-fg-secondary"
                      />
                      <KeyValueRow
                        label={t('gwSvc.allowedUpstream')}
                        value={cred.allowedDomains.join(', ')}
                        mono
                        valueClassName="text-xs text-fg-secondary"
                      />
                      {linkedIdentity ? (
                        <KeyValueRow
                          label={t('gwSvc.humanLoginAlias')}
                          value={linkedIdentity.alias}
                          mono
                          valueClassName="text-xs text-mint-300"
                        />
                      ) : null}
                      <KeyValueRow
                        label={t('gwSvc.lastUsed')}
                        value={
                          cred.lastUsedAt ? relativeTime(cred.lastUsedAt, locale) : t('gwSvc.never')
                        }
                        valueClassName="text-fg-muted"
                      />
                    </div>
                  </div>

                  <div className="mt-4 flex flex-wrap items-center gap-2 border-t border-edge-subtle pt-3">
                    <Button
                      variant="secondary"
                      size="sm"
                      loading={probingId === cred.id}
                      onClick={() => handleProbeCredential(cred)}
                    >
                      <BoltIcon className="h-3.5 w-3.5 text-brass-300" />
                      {t('gwSvc.probe')}
                    </Button>
                    <Button variant="secondary" size="sm" onClick={() => onEditCredential(cred)}>
                      {t('gwSvc.rotateEdit')}
                    </Button>
                    <Button
                      variant="ghost"
                      size="sm"
                      disabled={busyCredIds.has(cred.id)}
                      onClick={() =>
                        void applyCredStatus(
                          cred.id,
                          cred.status === 'active' ? 'paused' : 'active',
                          true,
                        )
                      }
                    >
                      {cred.status === 'active' ? t('gwSvc.pause') : t('gwSvc.resume')}
                    </Button>
                    <Button
                      variant="ghost"
                      size="sm"
                      className="ml-auto text-fg-subtle hover:bg-coral-500/10 hover:text-coral-300"
                      onClick={() => setDeleteTarget(cred)}
                      aria-label={t('gwSvc.deleteAria', { label: cred.label })}
                    >
                      <TrashIcon className="h-3.5 w-3.5" />
                    </Button>
                  </div>
                </Card>
              );
            })}
            </div>
          </>
        )}
      </div>

      <VarlockSchemaModal
        open={varlockOpen}
        onClose={() => setVarlockOpen(false)}
        credentials={credentials}
      />

      <ConfirmModal
        open={deleteTarget !== null}
        onClose={() => setDeleteTarget(null)}
        onConfirm={confirmDelete}
        title={t('gwSvc.deleteTitle')}
        description={t('gwSvc.deleteDesc')}
        confirmLabel={t('gwSvc.deleteConfirm')}
        loading={deleting}
      >
        {deleteTarget ? (
          <div className="rounded-lg border border-edge bg-surface-sunken p-3 text-xs">
            <div className="font-medium text-fg-primary">
              {deleteTarget.service} · {deleteTarget.label}
            </div>
            <div className="mt-1 font-mono text-fg-subtle">{deleteTarget.secretFingerprint}</div>
          </div>
        ) : null}
      </ConfirmModal>
    </>
  );
}
