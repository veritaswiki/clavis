import { useCallback, useEffect, useState, type FormEvent } from 'react';
import {
  BW_KDF_ARGON2ID,
  BW_KDF_PBKDF2,
  createBwInitialKeyMaterial,
  errorMessage,
  rewrapBwKeyMaterial,
  vaultBridgeAad,
  wrapRawSecret,
  type BitwardenStatusDTO,
  type BwKdfType,
} from '@clavis/shared';
import { api } from '../lib/api';
import { formatCount } from '../lib/format';
import { useI18n } from '../lib/i18n';
import { useSession } from '../lib/session';
import { useToast } from '../lib/toast';
import { useVault } from '../lib/vault';
import { CopyButton } from './clavis-widgets';
import { PasswordStrengthBar } from './password-strength-bar';
import { CheckIcon, ChevronDownIcon, LockIcon, VaultIcon } from './icons';
import { ConfirmModal } from './modal';
import { Badge, Button, Card, Disclosure, Field, Input, PasswordInput, Select, cn } from './ui';

export function MobileBitwardenCard({ onAuditChange }: { onAuditChange: () => void }) {
  const { locale, t } = useI18n();
  const { session } = useSession();
  const { key: clavisVaultKey, accountId, setBridgeSymmetricKey } = useVault();
  const toast = useToast();
  const serverOrigin = window.location.origin;

  const [bwStatus, setBwStatus] = useState<BitwardenStatusDTO | null>(null);
  const [bwEmail, setBwEmail] = useState(session?.owner?.email ?? '');
  const [bwKdf, setBwKdf] = useState<BwKdfType>(BW_KDF_ARGON2ID);
  const [bwCurrentPassword, setBwCurrentPassword] = useState('');
  const [bwPassword, setBwPassword] = useState('');
  const [bwConfirm, setBwConfirm] = useState('');
  const [rotateOpen, setRotateOpen] = useState(false);
  const [savingBw, setSavingBw] = useState(false);
  const [revokeBwOpen, setRevokeBwOpen] = useState(false);
  const [revokingBw, setRevokingBw] = useState(false);

  const load = useCallback(async () => {
    try {
      const bw = await api.getBitwardenStatus();
      setBwStatus(bw);
      if (bw.configured) {
        setBwKdf(bw.kdf);
        if (bw.email) setBwEmail(bw.email);
      }
    } catch {
      // Degrade gracefully when offline.
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  useEffect(() => {
    if (session?.owner?.email && !bwEmail) {
      setBwEmail(session.owner.email);
    }
  }, [session?.owner?.email, bwEmail]);

  const handleConfigureBitwarden = async (event: FormEvent) => {
    event.preventDefault();
    if (bwPassword.length < 12) {
      toast.push(t('bw.errMinPass'), 'error');
      return;
    }
    if (bwPassword !== bwConfirm) {
      toast.push(t('bw.errMismatch'), 'error');
      return;
    }
    const email = (bwEmail || session?.owner?.email || '').trim().toLowerCase();
    if (!email) {
      toast.push(t('bw.errEmailRequired'), 'error');
      return;
    }
    const kdfConfig =
      bwKdf === BW_KDF_ARGON2ID
        ? { kdf: BW_KDF_ARGON2ID, kdfIterations: 3, kdfMemory: 64, kdfParallelism: 4 }
        : { kdf: BW_KDF_PBKDF2, kdfIterations: 600_000, kdfMemory: null, kdfParallelism: null };

    setSavingBw(true);
    try {
      const effectiveAccountId = accountId ?? session?.owner?.id ?? null;

      if (bwStatus?.configured) {
        if (!bwCurrentPassword) {
          toast.push(t('bw.errCurrentRequired'), 'error');
          return;
        }
        const existingMaterial = await api.getBitwardenKeyMaterial();
        const rotated = await rewrapBwKeyMaterial({
          currentEmail: existingMaterial.email,
          currentPassword: bwCurrentPassword,
          currentKdf: {
            kdf: existingMaterial.kdf,
            kdfIterations: existingMaterial.kdfIterations,
            kdfMemory: existingMaterial.kdfMemory,
            kdfParallelism: existingMaterial.kdfParallelism,
          },
          currentEncryptedKey: existingMaterial.key,
          newEmail: email,
          newPassword: bwPassword,
          newKdf: kdfConfig,
        });
        const bridgeKey =
          clavisVaultKey && effectiveAccountId
            ? await wrapRawSecret(
                clavisVaultKey,
                rotated.symmetricKey,
                vaultBridgeAad(effectiveAccountId),
              )
            : undefined;
        const updated = await api.rotateBitwarden({
          mode: 'rewrap',
          currentMasterPasswordHash: rotated.currentMasterPasswordHash,
          newMasterPasswordHash: rotated.newMasterPasswordHash,
          email,
          key: rotated.newEncryptedSymmetricKey,
          kdf: kdfConfig.kdf,
          kdfIterations: kdfConfig.kdfIterations,
          kdfMemory: kdfConfig.kdfMemory,
          kdfParallelism: kdfConfig.kdfParallelism,
          ...(bridgeKey ? { bridgeKey } : {}),
        });
        if (bridgeKey) setBridgeSymmetricKey(rotated.symmetricKey);
        setBwStatus(updated);
        setBwCurrentPassword('');
        setBwPassword('');
        setBwConfirm('');
        setRotateOpen(false);
        onAuditChange();
        toast.push(t('bw.toastRotated'), 'success');
      } else {
        const material = await createBwInitialKeyMaterial(email, bwPassword, kdfConfig);
        const bridgeKey =
          clavisVaultKey && effectiveAccountId
            ? await wrapRawSecret(
                clavisVaultKey,
                material.symmetricKey,
                vaultBridgeAad(effectiveAccountId),
              )
            : null;
        const updated = await api.configureBitwarden({
          email,
          name: 'Clavis Owner',
          masterPasswordHash: material.masterPasswordHash,
          key: material.encryptedSymmetricKey,
          kdf: kdfConfig.kdf,
          kdfIterations: kdfConfig.kdfIterations,
          kdfMemory: kdfConfig.kdfMemory,
          kdfParallelism: kdfConfig.kdfParallelism,
          bridgeKey,
        });
        if (bridgeKey) setBridgeSymmetricKey(material.symmetricKey);
        setBwStatus(updated);
        setBwPassword('');
        setBwConfirm('');
        onAuditChange();
        toast.push(
          bridgeKey ? t('bw.toastEnabledBridged') : t('bw.toastEnabledUnbridged'),
          'success',
        );
      }
    } catch (error) {
      toast.push(errorMessage(error), 'error');
    } finally {
      setSavingBw(false);
    }
  };

  const confirmRevokeBw = async () => {
    setRevokingBw(true);
    try {
      await api.revokeBitwardenSessions();
      setRevokeBwOpen(false);
      onAuditChange();
      toast.push(t('bw.toastRevoked'), 'success');
    } catch (error) {
      toast.push(errorMessage(error), 'error');
    } finally {
      setRevokingBw(false);
    }
  };

  const showBwForm = !bwStatus?.configured || rotateOpen;

  return (
    <>
      <Card className="p-6">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <VaultIcon className="h-4 w-4 text-brass-300" />
            <h2 className="font-display text-xl text-fg-primary">{t('bw.title')}</h2>
          </div>
          <div className="flex items-center gap-2">
            {bwStatus?.configured && bwStatus.hasBridgeKey ? (
              <Badge tone="brass">{t('bw.bridgeActive')}</Badge>
            ) : null}
            <Badge tone={bwStatus?.configured ? 'green' : 'neutral'}>
              {bwStatus?.configured ? (
                <>
                  <CheckIcon className="h-3 w-3" />
                  {t('bw.activeCiphers', { count: formatCount(bwStatus.cipherCount, locale) })}
                </>
              ) : (
                t('bw.notConfigured')
              )}
            </Badge>
          </div>
        </div>
        <p className="mt-1 text-xs leading-relaxed text-fg-subtle">{t('bw.desc')}</p>

        <div className="mt-4 flex flex-wrap items-center justify-between gap-2 rounded-lg border border-edge-subtle bg-surface-subtle px-3 py-2.5 text-xs">
          <div className="min-w-0">
            <div className="text-[10px] uppercase tracking-[0.14em] text-fg-subtle">
              {t('bw.serverUrlLabel')}
            </div>
            <div className="truncate font-mono text-fg-secondary">{serverOrigin}</div>
          </div>
          <CopyButton
            value={serverOrigin}
            label={t('bw.copyUrl')}
            toastLabel={t('bw.serverUrlToast')}
          />
        </div>

        {bwStatus?.configured ? (
          <div className="mt-4 flex flex-wrap items-center gap-2">
            <Button
              type="button"
              variant="secondary"
              size="sm"
              onClick={() => setRotateOpen((v) => !v)}
              aria-expanded={rotateOpen}
            >
              <LockIcon className="h-3.5 w-3.5" />
              {rotateOpen ? t('bw.hideRotate') : t('bw.rotatePass')}
              <ChevronDownIcon
                className={cn(
                  'h-3.5 w-3.5 transition-transform duration-200 ease-[var(--ease-apple)]',
                  rotateOpen && 'rotate-180',
                )}
              />
            </Button>
            <Button
              type="button"
              variant="ghost"
              size="sm"
              onClick={() => setRevokeBwOpen(true)}
              className="text-fg-muted hover:bg-coral-500/10 hover:text-coral-300"
            >
              {t('bw.revokeSessions')}
            </Button>
          </div>
        ) : null}

        <Disclosure open={showBwForm}>
          <form className="mt-4 space-y-3" onSubmit={handleConfigureBitwarden}>
            <div className="grid gap-3 sm:grid-cols-2">
              <Field label={t('bw.accountEmail')}>
                <Input
                  type="email"
                  value={bwEmail}
                  onChange={(event) => setBwEmail(event.target.value)}
                  placeholder="you@example.com"
                  autoComplete="email"
                />
              </Field>
              <Field
                label="KDF"
                hint={
                  bwStatus?.configured
                    ? bwStatus.kdf === BW_KDF_ARGON2ID
                      ? t('bw.kdfActiveArgon', {
                          memory: bwStatus.kdfMemory ?? 64,
                          iterations: bwStatus.kdfIterations,
                        })
                      : t('bw.kdfActivePbkdf2', {
                          iterations: formatCount(bwStatus.kdfIterations, locale),
                        })
                    : t('bw.kdfRecommended')
                }
              >
                <Select
                  value={String(bwKdf)}
                  onChange={(event) =>
                    setBwKdf(
                      Number(event.target.value) === BW_KDF_PBKDF2
                        ? BW_KDF_PBKDF2
                        : BW_KDF_ARGON2ID,
                    )
                  }
                >
                  <option value={String(BW_KDF_ARGON2ID)}>Argon2id (64 MiB)</option>
                  <option value={String(BW_KDF_PBKDF2)}>PBKDF2-SHA256 (600k)</option>
                </Select>
              </Field>
            </div>
            {bwStatus?.configured ? (
              <Field label={t('bw.currentPassLabel')} hint={t('bw.currentPassHint')}>
                <PasswordInput
                  value={bwCurrentPassword}
                  onChange={(event) => setBwCurrentPassword(event.target.value)}
                  placeholder={t('bw.currentPassPlaceholder')}
                  autoComplete="current-password"
                />
              </Field>
            ) : null}
            <div className="grid gap-3 sm:grid-cols-2">
              <Field label={bwStatus?.configured ? t('bw.newPassLabel') : t('bw.syncPassLabel')}>
                <PasswordInput
                  value={bwPassword}
                  onChange={(event) => setBwPassword(event.target.value)}
                  placeholder={t('bw.passMinPlaceholder')}
                  autoComplete="new-password"
                />
                <PasswordStrengthBar password={bwPassword} confirmPassword={bwConfirm} />
              </Field>
              <Field label={t('bw.confirmPassLabel')}>
                <PasswordInput
                  value={bwConfirm}
                  onChange={(event) => setBwConfirm(event.target.value)}
                  placeholder={t('bw.repeatPassPlaceholder')}
                  autoComplete="new-password"
                />
              </Field>
            </div>
            <div className="flex flex-wrap items-center gap-2 pt-1">
              <Button type="submit" loading={savingBw}>
                <LockIcon className="h-3.5 w-3.5" />
                {bwStatus?.configured ? t('bw.saveRotated') : t('bw.enableSync')}
              </Button>
              {bwStatus?.configured ? (
                <Button
                  type="button"
                  variant="ghost"
                  onClick={() => {
                    setRotateOpen(false);
                    setBwCurrentPassword('');
                    setBwPassword('');
                    setBwConfirm('');
                  }}
                >
                  {t('common.cancel')}
                </Button>
              ) : null}
            </div>
          </form>
        </Disclosure>
      </Card>

      <ConfirmModal
        open={revokeBwOpen}
        onClose={() => setRevokeBwOpen(false)}
        onConfirm={confirmRevokeBw}
        title={t('bw.revokeModalTitle')}
        description={t('bw.revokeModalDesc')}
        confirmLabel={t('bw.revokeConfirm')}
        loading={revokingBw}
      />
    </>
  );
}
