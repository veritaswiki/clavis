import { useEffect, useMemo, useState, type FormEvent } from 'react';
import {
  createArgon2idVaultKdf,
  createVaultCheck,
  deriveVaultKey,
  errorMessage,
  isWorkersDevHost,
  normalizeUserDomain,
  suggestCustomDomainFromEmail,
} from '@clavis/shared';
import { api } from '../lib/api';
import { useI18n } from '../lib/i18n';
import { Link, useRouter } from '../lib/router';
import { useSession } from '../lib/session';
import { useToast } from '../lib/toast';
import { useVault } from '../lib/vault';
import { ArrowRightIcon, LockIcon } from '../components/icons';
import { PasswordStrengthBar } from '../components/password-strength-bar';
import { CloudflareConnectCard } from '../components/cloudflare-connect-card';
import { SetupHero } from '../components/setup-hero';
import {
  Badge,
  Button,
  Callout,
  Card,
  Checkbox,
  DisclosureSection,
  Field,
  Input,
  PasswordInput,
  StandaloneLayout,
  buttonClass,
} from '../components/ui';

const EMAIL_LOCAL_RE = /^[a-zA-Z0-9.!#$%&'*+/=?^_`{|}~-]{1,64}$/;

export function SetupPage() {
  const { t } = useI18n();
  const { session, setSession, updateSetup, refresh } = useSession();
  const { applyUnlockedKey } = useVault();
  const { navigate } = useRouter();
  const toast = useToast();

  const defaultDomain = session?.setup.domain || session?.setup.suggestedDomain || '';
  const [emailPrefix, setEmailPrefix] = useState('admin');
  const [useCustomEmail, setUseCustomEmail] = useState(false);
  const [fullEmail, setFullEmail] = useState('');
  const [domainInput, setDomainInput] = useState(defaultDomain);
  const [domainTouched, setDomainTouched] = useState(false);
  const [secret, setSecret] = useState('');
  const [confirmSecret, setConfirmSecret] = useState('');
  const [advancedOpen, setAdvancedOpen] = useState(false);
  const [separateVaultPass, setSeparateVaultPass] = useState(false);
  const [vaultMaster, setVaultMaster] = useState('');
  const [confirmVaultMaster, setConfirmVaultMaster] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const alreadyInitialized = Boolean(session?.setup.ownerCreated && !session.authenticated);
  const needsPartialFinish = Boolean(
    session?.setup.ownerCreated && session.authenticated && !session.setup.completed,
  );
  const completed = Boolean(session?.setup.completed);

  useEffect(() => {
    if (!domainTouched && defaultDomain) {
      setDomainInput(defaultDomain);
    }
  }, [defaultDomain, domainTouched]);

  const cleanedDomain = useMemo(() => {
    const explicit = normalizeUserDomain(domainInput);
    if (explicit) return explicit;
    if (useCustomEmail || !defaultDomain) {
      return suggestCustomDomainFromEmail(fullEmail) ?? '';
    }
    return '';
  }, [domainInput, useCustomEmail, defaultDomain, fullEmail]);

  const prefixMode = Boolean(cleanedDomain && !useCustomEmail && defaultDomain);
  const resolvedEmail = prefixMode
    ? `${emailPrefix.trim().toLowerCase() || 'admin'}@${cleanedDomain}`
    : fullEmail.trim().toLowerCase();

  const submitOneStep = async (event: FormEvent) => {
    event.preventDefault();
    setError(null);

    if (prefixMode) {
      const local = emailPrefix.trim() || 'admin';
      if (!EMAIL_LOCAL_RE.test(local)) {
        setError(t('setup.errEmailPrefixInvalid'));
        return;
      }
    } else if (!resolvedEmail || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(resolvedEmail)) {
      setError(t('setup.errEmailInvalid'));
      return;
    }

    if (!cleanedDomain) {
      setError(t('setup.errDomainInvalid'));
      return;
    }
    if (secret.length < 12) {
      setError(t('setup.errOwnerMin'));
      return;
    }
    if (secret !== confirmSecret) {
      setError(t('setup.errPassMismatch'));
      return;
    }

    const vaultPass = separateVaultPass ? vaultMaster : secret;
    if (separateVaultPass) {
      if (vaultMaster.length < 12) {
        setError(t('setup.errMasterMin'));
        return;
      }
      if (vaultMaster !== confirmVaultMaster) {
        setError(t('setup.errMasterMismatch'));
        return;
      }
    }

    setBusy(true);
    try {
      const kdf = createArgon2idVaultKdf();
      const key = await deriveVaultKey(vaultPass, kdf);
      const check = await createVaultCheck(key);
      const result = await api.createOwner({
        email: resolvedEmail,
        secret,
        domain: cleanedDomain,
        vault: { kdf, check },
        complete: true,
      });
      setSession(result.session);
      applyUnlockedKey(key, kdf, result.session.owner?.id ?? null);
      setSecret('');
      setConfirmSecret('');
      setVaultMaster('');
      setConfirmVaultMaster('');
      toast.push(t('setup.toastReady'), 'success');
      navigate('/', { replace: true });
    } catch (cause) {
      setError(errorMessage(cause));
    } finally {
      setBusy(false);
    }
  };

  const submitResumeFinish = async (event: FormEvent) => {
    event.preventDefault();
    setError(null);
    const needDomain = !session?.setup.domain;
    const needVault = !session?.setup.vaultConfigured;
    const targetDomain = needDomain ? normalizeUserDomain(domainInput) : session?.setup.domain;
    if (needDomain && !targetDomain) {
      setError(t('setup.errDomainInvalid'));
      return;
    }
    if (needVault) {
      if (vaultMaster.length < 12) {
        setError(t('setup.errMasterMin'));
        return;
      }
      if (vaultMaster !== confirmVaultMaster) {
        setError(t('setup.errMasterMismatch'));
        return;
      }
    }
    setBusy(true);
    try {
      if (needDomain && targetDomain) {
        const res = await api.configureDomain(targetDomain);
        updateSetup(res.setup);
      }
      if (needVault) {
        const kdf = createArgon2idVaultKdf();
        const key = await deriveVaultKey(vaultMaster, kdf);
        const check = await createVaultCheck(key);
        const res = await api.configureVault(kdf, check);
        applyUnlockedKey(key, kdf, session?.owner?.id ?? null);
        updateSetup(res.setup);
      }
      const done = await api.completeSetup();
      updateSetup(done.setup);
      await refresh();
      toast.push(t('setup.toastReady'), 'success');
      navigate('/', { replace: true });
    } catch (cause) {
      setError(errorMessage(cause));
    } finally {
      setBusy(false);
    }
  };

  if (alreadyInitialized) {
    return (
      <StandaloneLayout centered={false}>
        <Card className="animate-rise mx-auto mt-12 w-full max-w-md p-7 text-center">
          <div className="mx-auto mb-4 flex h-12 w-12 items-center justify-center rounded-2xl border border-brass-300/20 bg-brass-300/[0.07] text-brass-300">
            <LockIcon className="h-5 w-5" />
          </div>
          <h1 className="font-display text-2xl text-fg-primary">{t('setup.alreadyInitTitle')}</h1>
          <p className="mt-2 text-sm leading-relaxed text-fg-muted">{t('setup.alreadyInitDesc')}</p>
          <Link to="/login" className={buttonClass('primary', 'lg', 'mt-6 w-full')}>
            {t('setup.goToSignIn')}
            <ArrowRightIcon className="h-4 w-4" />
          </Link>
        </Card>
      </StandaloneLayout>
    );
  }

  return (
    <StandaloneLayout centered={false}>
      <div className="mx-auto grid w-full max-w-6xl gap-8 lg:grid-cols-[minmax(0,0.9fr)_minmax(0,1.1fr)] lg:items-start">
        <SetupHero />

        <Card className="animate-rise overflow-hidden">
          <div className="border-b border-edge-subtle px-5 py-5 sm:px-7">
            <div className="flex items-center justify-between gap-4">
              <div>
                <div className="text-[11px] font-semibold uppercase tracking-[0.2em] text-brass-400">
                  {t('setup.eyebrow')}
                </div>
                <h2 className="mt-1 font-display text-2xl text-fg-primary">
                  {completed
                    ? t('setup.allSetTitle')
                    : needsPartialFinish
                      ? t('setup.resumeTitle')
                      : t('setup.quickTitle')}
                </h2>
              </div>
              <Badge tone="brass">{completed ? t('setup.stepDone') : t('setup.quickBadge')}</Badge>
            </div>
            {!completed ? (
              <p className="mt-2 text-xs leading-relaxed text-fg-muted">
                {needsPartialFinish ? t('setup.resumeDesc') : t('setup.quickDesc')}
              </p>
            ) : null}
          </div>

          <div className="px-5 py-6 sm:px-7">
            {error ? (
              <div className="mb-4">
                <Callout tone="danger">{error}</Callout>
              </div>
            ) : null}

            {completed ? (
              <div className="space-y-4">
                <p className="text-sm text-fg-secondary">{t('setup.readyDescUnlocked')}</p>
                <Button size="lg" className="w-full" onClick={() => navigate('/')}>
                  {t('setup.openOverviewBtn')}
                  <ArrowRightIcon className="h-4 w-4" />
                </Button>
              </div>
            ) : needsPartialFinish ? (
              <form className="space-y-4" onSubmit={submitResumeFinish}>
                {!session?.setup.domain ? (
                  <Field label={t('setup.domainLabel')} htmlFor="setup-domain">
                    <Input
                      id="setup-domain"
                      value={domainInput}
                      onChange={(e) => {
                        setDomainTouched(true);
                        setDomainInput(e.target.value);
                      }}
                      placeholder="example.com"
                      className="font-mono"
                      required
                    />
                  </Field>
                ) : null}
                {!session?.setup.vaultConfigured ? (
                  <>
                    <Field
                      label={t('setup.masterPassLabel')}
                      htmlFor="setup-master"
                      hint={t('setup.masterPassHint')}
                    >
                      <PasswordInput
                        id="setup-master"
                        autoComplete="new-password"
                        value={vaultMaster}
                        onChange={(e) => setVaultMaster(e.target.value)}
                        placeholder={t('setup.masterPassPlaceholder')}
                        required
                      />
                      <PasswordStrengthBar password={vaultMaster} confirmPassword={confirmVaultMaster} />
                    </Field>
                    <Field label={t('setup.confirmMasterPass')} htmlFor="setup-master-confirm">
                      <PasswordInput
                        id="setup-master-confirm"
                        autoComplete="new-password"
                        value={confirmVaultMaster}
                        onChange={(e) => setConfirmVaultMaster(e.target.value)}
                        placeholder={t('setup.repeatPlaceholder')}
                        required
                      />
                    </Field>
                  </>
                ) : null}
                <Button type="submit" size="lg" className="w-full" loading={busy}>
                  {t('setup.launchBtn')}
                  <ArrowRightIcon className="h-4 w-4" />
                </Button>
              </form>
            ) : (
              <div className="space-y-5">
                <CloudflareConnectCard
                  mode="setup"
                  defaultOpen={isWorkersDevHost(window.location.hostname)}
                  onConnected={async (res) => {
                    setDomainInput(res.mailDomain);
                    setDomainTouched(true);
                    await refresh();
                  }}
                />
                <form className="space-y-4" onSubmit={submitOneStep}>
                {prefixMode ? (
                  <Field
                    label={t('setup.emailLabel')}
                    htmlFor="setup-email-prefix"
                    hint={t('setup.prefixEmailHint', { domain: cleanedDomain })}
                  >
                    <div className="flex items-stretch overflow-hidden rounded-xl border border-edge bg-surface-sunken focus-within:border-brass-300/60 focus-within:ring-2 focus-within:ring-brass-300/20">
                      <input
                        id="setup-email-prefix"
                        type="text"
                        autoComplete="username"
                        value={emailPrefix}
                        onChange={(e) => setEmailPrefix(e.target.value)}
                        placeholder="admin"
                        autoFocus
                        required
                        className="min-w-0 flex-1 bg-transparent px-3.5 py-2.5 font-mono text-sm text-fg-primary placeholder:text-fg-subtle focus:outline-none"
                      />
                      <span className="flex items-center border-l border-edge bg-surface-subtle px-3 font-mono text-xs text-fg-secondary">
                        @{cleanedDomain}
                      </span>
                    </div>
                  </Field>
                ) : (
                  <>
                    <Field label={t('setup.emailLabel')} htmlFor="setup-email" hint={t('setup.emailHint')}>
                      <Input
                        id="setup-email"
                        type="email"
                        autoComplete="username"
                        value={fullEmail}
                        onChange={(e) => setFullEmail(e.target.value)}
                        placeholder="admin@example.com"
                        autoFocus
                        required
                      />
                    </Field>
                    <Field
                      label={t('setup.domainLabel')}
                      htmlFor="setup-domain"
                      hint={t('setup.domainExampleHint')}
                    >
                      <Input
                        id="setup-domain"
                        value={domainInput}
                        onChange={(e) => {
                          setDomainTouched(true);
                          setDomainInput(e.target.value);
                        }}
                        placeholder={suggestCustomDomainFromEmail(fullEmail) ?? 'example.com'}
                        className="font-mono"
                        required={!cleanedDomain}
                      />
                    </Field>
                  </>
                )}

                <Field
                  label={t('setup.singlePassLabel')}
                  htmlFor="setup-secret"
                  hint={
                    separateVaultPass
                      ? t('setup.ownerPassHint')
                      : t('setup.singlePassHint')
                  }
                >
                  <PasswordInput
                    id="setup-secret"
                    autoComplete="new-password"
                    value={secret}
                    onChange={(e) => setSecret(e.target.value)}
                    placeholder={t('setup.ownerPassPlaceholder')}
                    required
                  />
                  <PasswordStrengthBar password={secret} confirmPassword={confirmSecret} />
                </Field>

                <Field label={t('setup.confirmOwnerPass')} htmlFor="setup-secret-confirm">
                  <PasswordInput
                    id="setup-secret-confirm"
                    autoComplete="new-password"
                    value={confirmSecret}
                    onChange={(e) => setConfirmSecret(e.target.value)}
                    placeholder={t('setup.repeatPlaceholder')}
                    required
                  />
                </Field>

                <DisclosureSection
                  open={advancedOpen}
                  onToggle={() => setAdvancedOpen((v) => !v)}
                  className="rounded-xl border border-edge-subtle bg-surface-subtle px-3.5 py-2.5"
                  buttonClassName="text-xs font-medium text-fg-secondary hover:text-fg-primary"
                  chevronClassName="text-fg-subtle"
                  bodyClassName="space-y-4 pt-4"
                  header={<span>{t('setup.advancedToggle')}</span>}
                >
                  {defaultDomain ? (
                    <div className="space-y-3">
                      <Field
                        label={t('setup.domainLabel')}
                        htmlFor="setup-domain-adv"
                        hint={t('setup.domainExampleHint')}
                      >
                        <Input
                          id="setup-domain-adv"
                          value={domainInput}
                          onChange={(e) => {
                            setDomainTouched(true);
                            setDomainInput(e.target.value);
                          }}
                          placeholder={defaultDomain}
                          className="font-mono"
                        />
                      </Field>
                      <Checkbox
                        checked={useCustomEmail}
                        onChange={(next) => {
                          setUseCustomEmail(next);
                          if (next && !fullEmail && cleanedDomain) {
                            setFullEmail(`${emailPrefix.trim() || 'admin'}@${cleanedDomain}`);
                          }
                        }}
                        label={t('setup.useFullEmailOpt')}
                      />
                    </div>
                  ) : null}

                  <Checkbox
                    checked={separateVaultPass}
                    onChange={setSeparateVaultPass}
                    label={t('setup.separateVaultOpt')}
                  />

                  {separateVaultPass ? (
                    <div className="space-y-3">
                      <Field
                        label={t('setup.masterPassLabel')}
                        htmlFor="setup-master"
                        hint={t('setup.masterPassHint')}
                      >
                        <PasswordInput
                          id="setup-master"
                          autoComplete="new-password"
                          value={vaultMaster}
                          onChange={(e) => setVaultMaster(e.target.value)}
                          placeholder={t('setup.masterPassPlaceholder')}
                          required={separateVaultPass}
                        />
                        <PasswordStrengthBar
                          password={vaultMaster}
                          confirmPassword={confirmVaultMaster}
                        />
                      </Field>
                      <Field label={t('setup.confirmMasterPass')} htmlFor="setup-master-confirm">
                        <PasswordInput
                          id="setup-master-confirm"
                          autoComplete="new-password"
                          value={confirmVaultMaster}
                          onChange={(e) => setConfirmVaultMaster(e.target.value)}
                          placeholder={t('setup.repeatPlaceholder')}
                          required={separateVaultPass}
                        />
                      </Field>
                    </div>
                  ) : null}
                </DisclosureSection>

                <Button type="submit" size="lg" className="w-full" loading={busy}>
                  {t('setup.launchBtn')}
                  <ArrowRightIcon className="h-4 w-4" />
                </Button>
                <p className="text-center text-[11px] text-fg-subtle">{t('setup.singleOwnerNote')}</p>
              </form>
              </div>
            )}
          </div>
        </Card>
      </div>
    </StandaloneLayout>
  );
}
