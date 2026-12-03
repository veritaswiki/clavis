import { useState } from 'react';
import {
  CAPABILITY_API_TOOLS, encryptSymmetricShare, errorMessage,
  type ApiPermissionTier, type CapabilityTokenCreatedDTO, type CapabilityTokenDTO,
  type SecretShareDTO, type ServiceCredentialDTO, type TrustWindowDTO, type WebAuthnCredentialDTO,
} from '@clavis/shared';
import { gatewayApi } from '../../lib/gateway-api';
import {
  detectPlatformDeviceLabel, isWebAuthnSupported, registerBiometricPasskey, signBiometricApproval,
} from '../../lib/webauthn';
import { useI18n } from '../../lib/i18n';
import { useSession } from '../../lib/session';
import { useToast } from '../../lib/toast';
import { formatRelative as relativeTime, formatTime } from '../../lib/format';
import { CopyButton } from '../clavis-widgets';
import { ConfirmModal } from '../modal';
import {
  Badge, Button, Callout, Card, Disclosure, Field, Input, PasswordInput, Select, Textarea,
} from '../ui';
import { ClockIcon, FingerprintIcon, KeyIcon, ShareIcon, ShieldIcon, TrashIcon } from '../icons';

export interface SharePasskeysTabProps {
  credentials: ServiceCredentialDTO[];
  passkeys: WebAuthnCredentialDTO[];
  trustWindows: TrustWindowDTO[];
  shares: SecretShareDTO[];
  capabilities: CapabilityTokenDTO[];
  onRefresh: () => Promise<void>;
}

export function GatewaySharePasskeysTab({
  credentials,
  passkeys,
  trustWindows,
  shares,
  capabilities,
  onRefresh,
}: SharePasskeysTabProps) {
  const { locale, t } = useI18n();
  const { session } = useSession();
  const toast = useToast();
  const webAuthnAvailable = isWebAuthnSupported();

  // Passkey registration & re-auth deletion state
  const [passkeyLabel, setPasskeyLabel] = useState(() => detectPlatformDeviceLabel());
  const [registeringPasskey, setRegisteringPasskey] = useState(false);
  const [removingPasskeyId, setRemovingPasskeyId] = useState<string | null>(null);
  const [deletePassphrase, setDeletePassphrase] = useState('');
  const [deletingPasskey, setDeletingPasskey] = useState(false);

  // E2E Human Share state
  const [shareLabel, setShareLabel] = useState('');
  const [shareSecret, setShareSecret] = useState('');
  const [burnAfterReading, setBurnAfterReading] = useState(true);
  const [expiresInHours, setExpiresInHours] = useState(24);
  const [creatingShare, setCreatingShare] = useState(false);
  const [createdShareUrl, setCreatedShareUrl] = useState<string | null>(null);

  // Scoped Capability Token state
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

  const handleRegisterPasskey = async () => {
    setRegisteringPasskey(true);
    try {
      const ch = await gatewayApi.createWebAuthnChallenge({ purpose: 'register' });
      const payload = await registerBiometricPasskey(
        session?.owner?.email ?? 'owner@clavis.local',
        ch.challenge,
        ch.userId,
      );
      await gatewayApi.registerWebAuthn({
        credentialId: payload.credentialId,
        label: passkeyLabel.trim() || 'Hardware Passkey',
        publicKeySpki: payload.publicKeySpki,
        transports: payload.transports,
        challengeId: ch.id,
        clientDataJSON: payload.clientDataJSON,
      });
      toast.push(t('gwShare.toastPasskeyReg'), 'success');
      await onRefresh();
    } catch (err) {
      toast.push(errorMessage(err, t('gwShare.errPasskeyReg')), 'error');
    } finally {
      setRegisteringPasskey(false);
    }
  };

  const handleDeletePasskeyBiometric = async (id: string) => {
    if (!webAuthnAvailable) {
      setRemovingPasskeyId(id);
      return;
    }
    setDeletingPasskey(true);
    try {
      const ch = await gatewayApi.createWebAuthnChallenge({ purpose: 'delete', targetId: id });
      const assertion = await signBiometricApproval(
        ch.challenge,
        passkeys.map((p) => p.credentialId),
      );
      await gatewayApi.deleteWebAuthn(id, { challengeId: ch.id, assertion });
      toast.push(t('gwShare.toastPasskeyRemoved'), 'success');
      setRemovingPasskeyId(null);
      await onRefresh();
    } catch {
      setRemovingPasskeyId(id);
      toast.push(t('gwShare.toastVerifyPassphrase'), 'info');
    } finally {
      setDeletingPasskey(false);
    }
  };

  const handleDeletePasskeyWithPassphrase = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!removingPasskeyId || !deletePassphrase) return;
    setDeletingPasskey(true);
    try {
      await gatewayApi.deleteWebAuthn(removingPasskeyId, { ownerPassphrase: deletePassphrase });
      toast.push(t('gwShare.toastPasskeyRemoved'), 'success');
      setRemovingPasskeyId(null);
      setDeletePassphrase('');
      await onRefresh();
    } catch (err) {
      toast.push(errorMessage(err, t('gwShare.errPasskeyRemove')), 'error');
    } finally {
      setDeletingPasskey(false);
    }
  };

  const handleRevokeWindow = async (id: string) => {
    try {
      await gatewayApi.revokeTrustWindow(id);
      toast.push(t('gwShare.toastTrustEnded'), 'success');
      await onRefresh();
    } catch (err) {
      toast.push(errorMessage(err, t('gwShare.errTrustRevoke')), 'error');
    }
  };

  const handleCreateShare = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!shareLabel.trim() || !shareSecret.trim()) return;
    setCreatingShare(true);
    try {
      const encrypted = await encryptSymmetricShare(shareSecret, shareLabel.trim());
      const created = await gatewayApi.createShare({
        label: shareLabel.trim(),
        cryptoVersion: encrypted.cryptoVersion,
        envelope: encrypted.envelope,
        burnAfterReading,
        maxViews: burnAfterReading ? 1 : 5,
        expiresInHours,
      });
      const url = `${window.location.origin}/share/${created.id}#key=${encodeURIComponent(encrypted.fragmentKey)}`;
      setCreatedShareUrl(url);
      setShareLabel('');
      setShareSecret('');
      toast.push(t('gwShare.toastShareCreated'), 'success');
      await onRefresh();
    } catch (err) {
      toast.push(errorMessage(err, t('gwShare.errShareCreate')), 'error');
    } finally {
      setCreatingShare(false);
    }
  };

  const handleRevokeShare = async (id: string) => {
    try {
      await gatewayApi.revokeShare(id);
      toast.push(t('gwShare.toastShareRevoked'), 'success');
      await onRefresh();
    } catch (err) {
      toast.push(errorMessage(err, t('gwShare.errShareRevoke')), 'error');
    }
  };

  const handleCreateCapability = async (e: React.FormEvent) => {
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

  const toggleCapCred = (id: string) => {
    setCapCredIds((prev) => (prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id]));
  };

  return (
    <div className="animate-panel-swap space-y-6">
      {/* 1. Hardware Biometrics (Passkeys) */}
      <Card className="p-5 sm:p-6">
        <div className="flex flex-wrap items-start justify-between gap-4 sm:flex-nowrap">
          <div className="flex min-w-0 items-start gap-3">
            <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-xl border border-brass-300/25 bg-brass-300/10 text-brass-300">
              <FingerprintIcon className="h-5 w-5" />
            </div>
            <div className="min-w-0">
              <h2 className="font-display text-xl text-mist-50">{t('gwShare.passkeysTitle')}</h2>
              <p className="mt-1 text-sm text-mist-400">
                {t('gwShare.passkeysDescPrefix')}
                <code className="font-mono text-xs">ES256 · UV required</code>
                {t('gwShare.passkeysDescSuffix')}
              </p>
            </div>
          </div>
          <Badge tone={passkeys.length > 0 ? 'green' : 'amber'} className="shrink-0 whitespace-nowrap">
            {passkeys.length > 0
              ? t('gwShare.activeCount', { count: passkeys.length })
              : t('gwShare.notRegistered')}
          </Badge>
        </div>

        {webAuthnAvailable ? (
          <div className="mt-5 flex flex-col gap-3 sm:flex-row sm:items-end">
            <Field label={t('gwShare.deviceLabel')} className="flex-1">
              <Input
                value={passkeyLabel}
                onChange={(e) => setPasskeyLabel(e.target.value)}
                placeholder="Mac · Touch ID"
              />
            </Field>
            <Button onClick={handleRegisterPasskey} loading={registeringPasskey}>
              <FingerprintIcon className="h-4 w-4" />
              {t('gwShare.registerBtn')}
            </Button>
          </div>
        ) : (
          <Callout tone="info" className="mt-4">
            {t('gwShare.unsupportedBrowser')}
          </Callout>
        )}

        {passkeys.length > 0 ? (
          <div className="mt-4 divide-y divide-white/[0.06] rounded-xl border border-white/[0.08]">
            {passkeys.map((pk) => (
              <div key={pk.id} className="px-4 py-3">
                <div className="flex items-center justify-between gap-3">
                  <div className="min-w-0">
                    <div className="text-sm font-medium text-mist-100">{pk.label}</div>
                    <div className="mt-0.5 text-xs text-mist-500">
                      {t('gwShare.passkeyMeta', {
                        alg: pk.algorithm,
                        count: pk.signCount,
                        time: relativeTime(pk.createdAt, locale),
                      })}
                    </div>
                  </div>
                  <Button
                    variant="ghost"
                    size="sm"
                    disabled={deletingPasskey}
                    onClick={() => void handleDeletePasskeyBiometric(pk.id)}
                    className="text-mist-400 hover:bg-coral-500/10 hover:text-coral-300"
                  >
                    <TrashIcon className="h-3.5 w-3.5" />
                    {t('gwShare.removeBtn')}
                  </Button>
                </div>
                <Disclosure open={removingPasskeyId === pk.id}>
                  <form
                    onSubmit={handleDeletePasskeyWithPassphrase}
                    className="mt-3 flex flex-col gap-2 rounded-lg border border-white/10 bg-ink-925/70 p-3 sm:flex-row sm:items-center"
                  >
                    <div className="flex-1">
                      <PasswordInput
                        value={deletePassphrase}
                        onChange={(e) => setDeletePassphrase(e.target.value)}
                        placeholder={t('gwShare.passphrasePlaceholder')}
                        required
                      />
                    </div>
                    <div className="flex shrink-0 items-center gap-2">
                      <Button type="submit" variant="danger" size="sm" loading={deletingPasskey}>
                        {t('gwShare.confirmRemove')}
                      </Button>
                      <Button
                        type="button"
                        variant="ghost"
                        size="sm"
                        onClick={() => {
                          setRemovingPasskeyId(null);
                          setDeletePassphrase('');
                        }}
                      >
                        {t('common.cancel')}
                      </Button>
                    </div>
                  </form>
                </Disclosure>
              </div>
            ))}
          </div>
        ) : null}

        {trustWindows.length > 0 ? (
          <div className="mt-5">
            <div className="mb-2 flex items-center gap-2 text-xs font-medium uppercase tracking-[0.14em] text-mist-500">
              <ClockIcon className="h-3.5 w-3.5" />
              {t('gwShare.trustHeading')}
            </div>
            <div className="space-y-2">
              {trustWindows.map((tw) => (
                <div
                  key={tw.id}
                  className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-mint-400/20 bg-mint-400/[0.05] px-4 py-2.5 text-xs"
                >
                  <div className="text-mist-200">
                    {t('gwShare.trustScopePrefix')}
                    <strong className="font-mono text-mint-300">{tw.scope}</strong>
                    {t('gwShare.trustExpiresSuffix', { time: formatTime(tw.expiresAt, locale) })}
                  </div>
                  <Button variant="ghost" size="sm" onClick={() => handleRevokeWindow(tw.id)}>
                    {t('gwShare.endNow')}
                  </Button>
                </div>
              ))}
            </div>
          </div>
        ) : null}
      </Card>

      {/* 2. Share with Human (E2E Encrypted Link) & Delegate to External Agent */}
      <div className="grid gap-6 lg:grid-cols-2">
        <Card className="p-5 sm:p-6">
          <div className="flex items-start gap-3">
            <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-xl border border-sky-400/25 bg-sky-400/10 text-sky-300">
              <ShareIcon className="h-4 w-4" />
            </div>
            <div>
              <h2 className="font-display text-lg text-mist-50">{t('gwShare.humanTitle')}</h2>
              <p className="mt-1 text-xs leading-relaxed text-mist-400">
                {t('gwShare.humanDescPrefix')}
                <code className="font-mono">#key=</code>
                {t('gwShare.humanDescSuffix')}
              </p>
            </div>
          </div>

          <form onSubmit={handleCreateShare} className="mt-4 space-y-3">
            <Field label={t('gwShare.shareLabelField')}>
              <Input
                value={shareLabel}
                onChange={(e) => setShareLabel(e.target.value)}
                placeholder={t('gwShare.shareLabelPlaceholder')}
                required
              />
            </Field>
            <Field label={t('gwShare.secretField')}>
              <Textarea
                value={shareSecret}
                onChange={(e) => setShareSecret(e.target.value)}
                placeholder={t('gwShare.secretPlaceholder')}
                className="min-h-20 font-mono text-xs"
                required
              />
            </Field>
            <div className="grid grid-cols-2 gap-3">
              <Field label={t('gwShare.expiresField')}>
                <Select
                  value={String(expiresInHours)}
                  onChange={(e) => setExpiresInHours(Number(e.target.value))}
                >
                  <option value="1">{t('gwShare.exp1h')}</option>
                  <option value="12">{t('gwShare.exp12h')}</option>
                  <option value="24">{t('gwShare.exp24h')}</option>
                  <option value="168">{t('gwShare.exp7d')}</option>
                </Select>
              </Field>
              <Field label={t('gwShare.policyField')}>
                <Select
                  value={burnAfterReading ? 'burn' : 'multi'}
                  onChange={(e) => setBurnAfterReading(e.target.value === 'burn')}
                >
                  <option value="burn">{t('gwShare.policyBurn')}</option>
                  <option value="multi">{t('gwShare.policyMulti')}</option>
                </Select>
              </Field>
            </div>
            <Button type="submit" loading={creatingShare} className="w-full">
              {t('gwShare.createLinkBtn')}
            </Button>
          </form>

          {createdShareUrl ? (
            <Callout tone="success" title={t('gwShare.linkReadyTitle')} className="animate-panel-swap mt-4">
              <div className="flex items-center justify-between gap-2">
                <code className="block truncate font-mono text-xs">{createdShareUrl}</code>
                <CopyButton
                  value={createdShareUrl}
                  label={t('gwShare.copyLink')}
                  toastLabel={t('gwShare.linkToast')}
                  className="shrink-0"
                />
              </div>
            </Callout>
          ) : null}

          {shares.length > 0 ? (
            <div className="mt-4 space-y-2">
              {shares.slice(0, 6).map((s) => {
                const inactive = Boolean(s.revokedAt) || s.viewsUsed >= s.maxViews;
                const statusText = s.revokedAt
                  ? t('common.revoked')
                  : inactive
                    ? t('gwShare.statusBurned')
                    : t('gwShare.statusExpires', { time: relativeTime(s.expiresAt, locale) });
                return (
                  <div
                    key={s.id}
                    className="flex items-center justify-between gap-2 rounded-lg border border-white/[0.07] bg-white/[0.02] px-3 py-2 text-xs"
                  >
                    <div className="min-w-0">
                      <div className="truncate font-medium text-mist-100">{s.label}</div>
                      <div className="text-mist-500 tabular-nums">
                        {t('gwShare.viewsMeta', { used: s.viewsUsed, max: s.maxViews, status: statusText })}
                      </div>
                    </div>
                    {!inactive ? (
                      <Button variant="ghost" size="sm" onClick={() => handleRevokeShare(s.id)}>
                        {t('common.revoke')}
                      </Button>
                    ) : null}
                  </div>
                );
              })}
            </div>
          ) : null}
        </Card>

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
      </div>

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
    </div>
  );
}
