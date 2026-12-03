import { useCallback, useMemo, useRef, useState, type Dispatch, type SetStateAction } from 'react';
import { errorMessage, type IdentityDTO, type ServiceCredentialDTO } from '@clavis/shared';
import { isEdgeSigningMode } from '../../lib/credential-policy';
import { formatRelative as relativeTime } from '../../lib/format';
import { gatewayApi } from '../../lib/gateway-api';
import { useI18n } from '../../lib/i18n';
import { useToast } from '../../lib/toast';
import { StatusPill } from '../clavis-widgets';
import { BoltIcon, DownloadIcon, KeyIcon, PlusIcon, ShieldIcon, TrashIcon } from '../icons';
import { ConfirmModal } from '../modal';
import { Badge, Button, Card, EmptyState } from '../ui';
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
  const [busyCredIds, setBusyCredIds] = useState<Set<string>>(() => new Set());
  const [deleteTarget, setDeleteTarget] = useState<ServiceCredentialDTO | null>(null);
  const [deleting, setDeleting] = useState(false);
  const [varlockOpen, setVarlockOpen] = useState(false);

  const credentialsRef = useRef<ServiceCredentialDTO[]>(credentials);
  credentialsRef.current = credentials;

  const identityById = useMemo(
    () => new Map(identities.map((i) => [i.id, i])),
    [identities],
  );

  const setCredBusy = useCallback((id: string, busy: boolean) => {
    setBusyCredIds((curr) => {
      const next = new Set(curr);
      if (busy) next.add(id);
      else next.delete(id);
      return next;
    });
  }, []);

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

  const applyCredStatus = useCallback(
    async (
      credId: string,
      next: 'active' | 'paused',
      offerUndo: boolean,
      expectedStatus?: string,
    ) => {
      const live = credentialsRef.current.find((c) => c.id === credId);
      if (!live) return;
      if (expectedStatus && live.status !== expectedStatus) return;
      const prev = live.status;
      setCredBusy(credId, true);
      onCredentialsChange((list) =>
        list.map((c) => (c.id === credId ? { ...c, status: next } : c)),
      );
      try {
        const updated = await gatewayApi.updateCredential(credId, { status: next });
        onCredentialsChange((list) => list.map((c) => (c.id === updated.id ? updated : c)));
        toast.push(
          next === 'paused'
            ? t('gwSvc.toastPaused', { label: updated.label })
            : t('gwSvc.toastResumed', { label: updated.label }),
          'success',
          offerUndo && (prev === 'active' || prev === 'paused')
            ? {
                action: {
                  label: t('common.undo'),
                  onClick: () => void applyCredStatus(updated.id, prev, false, next),
                },
              }
            : undefined,
        );
      } catch (err) {
        toast.push(errorMessage(err, t('gwSvc.errUpdateStatus')), 'error');
        await onRefreshServices();
      } finally {
        setCredBusy(credId, false);
      }
    },
    [onCredentialsChange, onRefreshServices, setCredBusy, t, toast],
  );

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
            <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-white/[0.07] bg-white/[0.02] px-3.5 py-2.5">
              <span className="text-xs text-mist-400">{t('gwSvc.varlockBarHint')}</span>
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
                const hasPathPolicy = allowCount > 0 || denyCount > 0;
                const pathPolicyLabel =
                  allowCount > 0 && denyCount > 0
                    ? t('gwSvc.pathPolicyBoth', { allow: allowCount, deny: denyCount })
                    : allowCount > 0
                      ? t('gwSvc.pathPolicyAllow', { allow: allowCount })
                      : t('gwSvc.pathPolicyDeny', { deny: denyCount });
                const pathPolicyTitle = hasPathPolicy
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
                    className="flex flex-col justify-between p-5 transition-[border-color,box-shadow] duration-150 ease-[var(--ease-apple)] hover:border-white/[0.15]"
                  >
                    <div>
                      <div className="flex items-start justify-between gap-3">
                        <div className="min-w-0">
                          <div className="flex flex-wrap items-center gap-2">
                            <h3 className="font-display text-lg text-mist-50">{cred.service}</h3>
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
                            {hasPathPolicy ? (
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
                          <div className="mt-1 text-xs text-mist-400">{cred.label}</div>
                        </div>
                        <StatusPill status={cred.status} />
                      </div>

                    <div className="mt-4 space-y-2 rounded-xl border border-white/[0.06] bg-ink-925/60 p-3 text-xs">
                      <div className="flex items-center justify-between gap-2">
                        <span className="text-mist-500">{t('gwSvc.keyFingerprint')}</span>
                        <code className="font-mono text-mist-200">{cred.secretFingerprint}</code>
                      </div>
                      <div className="flex items-center justify-between gap-2">
                        <span className="text-mist-500">{t('gwSvc.allowedUpstream')}</span>
                        <span className="truncate font-mono text-mist-300">
                          {cred.allowedDomains.join(', ')}
                        </span>
                      </div>
                      {linkedIdentity ? (
                        <div className="flex items-center justify-between gap-2">
                          <span className="text-mist-500">{t('gwSvc.humanLoginAlias')}</span>
                          <span className="truncate font-mono text-mint-300">
                            {linkedIdentity.alias}
                          </span>
                        </div>
                      ) : null}
                      <div className="flex items-center justify-between gap-2">
                        <span className="text-mist-500">{t('gwSvc.lastUsed')}</span>
                        <span className="text-mist-400">
                          {cred.lastUsedAt ? relativeTime(cred.lastUsedAt, locale) : t('gwSvc.never')}
                        </span>
                      </div>
                    </div>
                  </div>

                  <div className="mt-4 flex flex-wrap items-center gap-2 border-t border-white/[0.06] pt-3">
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
                      className="ml-auto text-mist-500 hover:bg-coral-500/10 hover:text-coral-300"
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
          <div className="rounded-lg border border-white/[0.08] bg-ink-950/50 p-3 text-xs">
            <div className="font-medium text-mist-100">
              {deleteTarget.service} · {deleteTarget.label}
            </div>
            <div className="mt-1 font-mono text-mist-500">{deleteTarget.secretFingerprint}</div>
          </div>
        ) : null}
      </ConfirmModal>
    </>
  );
}
