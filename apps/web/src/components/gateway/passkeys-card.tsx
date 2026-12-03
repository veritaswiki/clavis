import { useState, type FormEvent } from 'react';
import {
  errorMessage,
  type TrustWindowDTO,
  type WebAuthnCredentialDTO,
} from '@clavis/shared';
import { formatRelative as relativeTime, formatTime } from '../../lib/format';
import { gatewayApi } from '../../lib/gateway-api';
import { useI18n } from '../../lib/i18n';
import { useSession } from '../../lib/session';
import { useToast } from '../../lib/toast';
import {
  detectPlatformDeviceLabel,
  isWebAuthnSupported,
  registerBiometricPasskey,
  signBiometricApproval,
} from '../../lib/webauthn';
import { ClockIcon, FingerprintIcon, TrashIcon } from '../icons';
import { Badge, Button, Callout, Card, Disclosure, Field, Input, PasswordInput } from '../ui';

export function PasskeysCard({
  passkeys,
  trustWindows,
  onRefresh,
}: {
  passkeys: ReadonlyArray<WebAuthnCredentialDTO>;
  trustWindows: ReadonlyArray<TrustWindowDTO>;
  onRefresh: () => Promise<void>;
}) {
  const { locale, t } = useI18n();
  const { session } = useSession();
  const toast = useToast();
  const webAuthnAvailable = isWebAuthnSupported();

  const [passkeyLabel, setPasskeyLabel] = useState(() => detectPlatformDeviceLabel());
  const [registeringPasskey, setRegisteringPasskey] = useState(false);
  const [removingPasskeyId, setRemovingPasskeyId] = useState<string | null>(null);
  const [deletePassphrase, setDeletePassphrase] = useState('');
  const [deletingPasskey, setDeletingPasskey] = useState(false);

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

  const handleDeletePasskeyWithPassphrase = async (e: FormEvent) => {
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

  return (
    <Card className="p-5 sm:p-6">
      <div className="flex flex-wrap items-start justify-between gap-4 sm:flex-nowrap">
        <div className="flex min-w-0 items-start gap-3">
          <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-xl border border-brass-300/25 bg-brass-300/10 text-brass-300">
            <FingerprintIcon className="h-5 w-5" />
          </div>
          <div className="min-w-0">
            <h2 className="font-display text-xl text-fg-primary">{t('gwShare.passkeysTitle')}</h2>
            <p className="mt-1 text-sm text-fg-muted">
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
        <div className="mt-4 divide-y divide-edge-subtle rounded-xl border border-edge">
          {passkeys.map((pk) => (
            <div key={pk.id} className="px-4 py-3">
              <div className="flex items-center justify-between gap-3">
                <div className="min-w-0">
                  <div className="text-sm font-medium text-fg-primary">{pk.label}</div>
                  <div className="mt-0.5 text-xs text-fg-subtle">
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
                  className="text-fg-muted hover:bg-coral-500/10 hover:text-coral-300"
                >
                  <TrashIcon className="h-3.5 w-3.5" />
                  {t('gwShare.removeBtn')}
                </Button>
              </div>
              <Disclosure open={removingPasskeyId === pk.id}>
                <form
                  onSubmit={handleDeletePasskeyWithPassphrase}
                  className="mt-3 flex flex-col gap-2 rounded-lg border border-edge bg-surface-subtle p-3 sm:flex-row sm:items-center"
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
          <div className="mb-2 flex items-center gap-2 text-xs font-medium uppercase tracking-[0.14em] text-fg-subtle">
            <ClockIcon className="h-3.5 w-3.5" />
            {t('gwShare.trustHeading')}
          </div>
          <div className="space-y-2">
            {trustWindows.map((tw) => (
              <div
                key={tw.id}
                className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-mint-400/20 bg-mint-400/[0.05] px-4 py-2.5 text-xs"
              >
                <div className="text-fg-secondary">
                  {t('gwShare.trustScopePrefix')}
                  <strong className="font-mono text-mint-300">{tw.scope}</strong>
                  {t('gwShare.trustExpiresSuffix', { time: formatTime(tw.expiresAt, locale) })}
                </div>
                <Button variant="ghost" size="sm" onClick={() => void handleRevokeWindow(tw.id)}>
                  {t('gwShare.endNow')}
                </Button>
              </div>
            ))}
          </div>
        </div>
      ) : null}
    </Card>
  );
}
