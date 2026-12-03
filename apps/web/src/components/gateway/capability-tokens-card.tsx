import { useState, type FormEvent } from 'react';
import {
  CAPABILITY_API_TOOLS,
  errorMessage,
  type ApiPermissionTier,
  type CapabilityTokenCreatedDTO,
  type CapabilityTokenDTO,
  type ServiceCredentialDTO,
} from '@clavis/shared';
import { gatewayApi } from '../../lib/gateway-api';
import { useI18n } from '../../lib/i18n';
import { useToast } from '../../lib/toast';
import { CopyButton } from '../clavis-widgets';
import { KeyIcon, ShieldIcon } from '../icons';
import { ConfirmModal } from '../modal';
import { Badge, Button, Callout, Card, Field, Input, Select } from '../ui';

export function CapabilityTokensCard({
  credentials,
  capabilities,
  onRefresh,
}: {
  credentials: ReadonlyArray<ServiceCredentialDTO>;
  capabilities: ReadonlyArray<CapabilityTokenDTO>;
  onRefresh: () => Promise<void>;
}) {
  const { t } = useI18n();
  const toast = useToast();

  const [capLabel, setCapLabel] = useState('');
  const [capCredIds, setCapCredIds] = useState<string[]>([]);
  const [capTier, setCapTier] = useState<ApiPermissionTier>('read');
  const [capDailyLimit, setCapDailyLimit] = useState(50);
  const [capDays, setCapDays] = useState(7);
  const [creatingCap, setCreatingCap] = useState(false);
  const [createdCap, setCreatedCap] = useState<CapabilityTokenCreatedDTO | null>(null);
  const [revokeCapTarget, setRevokeCapTarget] = useState<CapabilityTokenDTO | null>(null);
  const [revokingCap, setRevokingCap] = useState(false);

  const delegatableCredentials = credentials.filter(
    (c) => c.ownerMode !== 'human' && c.status === 'active',
  );

  const toggleCapCred = (id: string) => {
    setCapCredIds((prev) => (prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id]));
  };

  const handleCreateCapability = async (e: FormEvent) => {
    e.preventDefault();
    if (!capLabel.trim() || capCredIds.length === 0) return;
    setCreatingCap(true);
    try {
      const created = await gatewayApi.createCapability({
        label: capLabel.trim(),
        credentialIds: capCredIds,
        allowedTools:
          capTier === 'read' ? ['http.get', 'credential.probe'] : [...CAPABILITY_API_TOOLS],
        tier: capTier,
        dailyCallLimit: capDailyLimit,
        expiresInDays: capDays,
      });
      setCreatedCap(created);
      setCapLabel('');
      setCapCredIds([]);
      toast.push(t('gwShare.toastCapIssued'), 'success');
      await onRefresh();
    } catch (err) {
      toast.push(errorMessage(err, t('gwShare.errCapIssue')), 'error');
    } finally {
      setCreatingCap(false);
    }
  };

  const confirmRevokeCap = async () => {
    if (!revokeCapTarget) return;
    setRevokingCap(true);
    try {
      await gatewayApi.revokeCapability(revokeCapTarget.id);
      toast.push(t('gwShare.toastCapRevoked', { label: revokeCapTarget.label }), 'success');
      setRevokeCapTarget(null);
      await onRefresh();
    } catch (err) {
      toast.push(errorMessage(err, t('gwShare.errCapRevoke')), 'error');
    } finally {
      setRevokingCap(false);
    }
  };

  return (
    <>
      <Card className="p-5 sm:p-6">
        <div className="flex items-start gap-3">
          <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-xl border border-violet-400/25 bg-violet-400/10 text-violet-300">
            <ShieldIcon className="h-4 w-4" />
          </div>
          <div>
            <h2 className="font-display text-lg text-mist-50">{t('gwShare.delegateTitle')}</h2>
            <p className="mt-1 text-xs leading-relaxed text-mist-400">
              {t('gwShare.delegateDescPrefix')}
              <strong>{t('gwShare.delegateDescStrong')}</strong> (<code className="font-mono">clv_cap_</code>
              {t('gwShare.delegateDescSuffix')}
            </p>
          </div>
        </div>

        <form onSubmit={handleCreateCapability} className="mt-4 space-y-3">
          <Field label={t('gwShare.delegateNameField')}>
            <Input
              value={capLabel}
              onChange={(e) => setCapLabel(e.target.value)}
              placeholder={t('gwShare.delegateNamePlaceholder')}
              required
            />
          </Field>
          <Field label={t('gwShare.allowedServicesField')}>
            {delegatableCredentials.length === 0 ? (
              <div className="rounded-lg border border-dashed border-white/10 px-3 py-2 text-xs text-mist-500">
                {credentials.length === 0 ? t('gwShare.noServicesYet') : t('gwShare.noDelegatable')}
              </div>
            ) : (
              <div className="flex flex-wrap gap-1.5">
                {delegatableCredentials.map((cred) => {
                  const selected = capCredIds.includes(cred.id);
                  return (
                    <button
                      key={cred.id}
                      type="button"
                      onClick={() => toggleCapCred(cred.id)}
                      className={`interactive-lift rounded-lg border px-2.5 py-1 text-xs ${
                        selected
                          ? 'border-brass-300/60 bg-brass-300/15 text-brass-200'
                          : 'border-white/10 bg-white/[0.02] text-mist-400 hover:text-mist-100'
                      }`}
                    >
                      {cred.service} · {cred.label}
                    </button>
                  );
                })}
              </div>
            )}
          </Field>
          <div className="grid grid-cols-3 gap-2">
            <Field label={t('gwShare.tierField')}>
              <Select
                value={capTier}
                onChange={(e) => setCapTier(e.target.value as ApiPermissionTier)}
              >
                <option value="read">{t('gwShare.tierRead')}</option>
                <option value="full">{t('gwShare.tierFullProxy')}</option>
              </Select>
            </Field>
            <Field label={t('gwShare.dailyCapField')}>
              <Input
                type="number"
                min={1}
                max={10000}
                value={capDailyLimit}
                onChange={(e) => setCapDailyLimit(Number(e.target.value))}
              />
            </Field>
            <Field label={t('gwShare.validDaysField')}>
              <Input
                type="number"
                min={1}
                max={90}
                value={capDays}
                onChange={(e) => setCapDays(Number(e.target.value))}
              />
            </Field>
          </div>
          <Button
            type="submit"
            loading={creatingCap}
            disabled={capCredIds.length === 0}
            className="w-full"
          >
            <KeyIcon className="h-4 w-4" />
            {t('gwShare.issueTokenBtn')}
          </Button>
        </form>

        {createdCap ? (
          <Callout tone="success" title={t('gwShare.tokenOnceTitle')} className="animate-panel-swap mt-4">
            <div className="flex items-center justify-between gap-2">
              <code className="block truncate font-mono text-xs">{createdCap.token}</code>
              <CopyButton
                value={createdCap.token}
                label={t('gwConn.copyToken')}
                toastLabel={t('gwShare.tokenToast')}
                sensitive
                className="shrink-0"
              />
            </div>
          </Callout>
        ) : null}

        {capabilities.length > 0 ? (
          <div className="mt-4 space-y-2">
            {capabilities.map((cap) => (
              <div
                key={cap.id}
                className="flex items-center justify-between gap-2 rounded-lg border border-white/[0.07] bg-white/[0.02] px-3 py-2 text-xs"
              >
                <div className="min-w-0">
                  <div className="flex items-center gap-2">
                    <span className="truncate font-medium text-mist-100">{cap.label}</span>
                    <Badge tone={cap.revokedAt ? 'red' : 'violet'}>
                      {cap.tier === 'read' ? t('gw.tier.read') : t('gw.tier.full')}
                    </Badge>
                  </div>
                  <div className="mt-0.5 text-mist-500 tabular-nums">
                    {t('gwShare.capTodayMeta', {
                      used: cap.callsToday,
                      limit: cap.dailyCallLimit,
                      prefix: cap.tokenPrefix,
                    })}
                  </div>
                </div>
                {!cap.revokedAt ? (
                  <Button variant="danger" size="sm" onClick={() => setRevokeCapTarget(cap)}>
                    {t('common.revoke')}
                  </Button>
                ) : (
                  <Badge tone="red">{t('common.revoked')}</Badge>
                )}
              </div>
            ))}
          </div>
        ) : null}
      </Card>

      <ConfirmModal
        open={revokeCapTarget !== null}
        onClose={() => setRevokeCapTarget(null)}
        onConfirm={confirmRevokeCap}
        title={t('gwShare.revokeCapTitle')}
        description={t('gwShare.revokeCapDesc')}
        confirmLabel={t('gwShare.revokeCapConfirm')}
        loading={revokingCap}
      >
        {revokeCapTarget ? (
          <div className="rounded-lg border border-white/[0.08] bg-ink-950/50 p-3 text-xs">
            <div className="font-medium text-mist-100">{revokeCapTarget.label}</div>
            <div className="mt-1 font-mono text-mist-500">{revokeCapTarget.tokenPrefix}…</div>
          </div>
        ) : null}
      </ConfirmModal>
    </>
  );
}
