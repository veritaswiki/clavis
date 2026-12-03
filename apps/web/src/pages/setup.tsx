import { useEffect, useMemo, useState, type FormEvent, type ReactNode } from 'react';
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
import {
  ArrowRightIcon,
  ChevronDownIcon,
  KeyIcon,
  LockIcon,
  MailIcon,
  ShieldIcon,
} from '../components/icons';
import { PasswordStrengthBar, ThemeControl, Wordmark } from '../components/clavis-widgets';
import { CloudflareConnectCard } from '../components/cloudflare-connect-card';
import { LanguageControl } from '../components/language-control';
import {
  Badge,
  Button,
  Callout,
  Card,
  Disclosure,
  Field,
  Input,
  PasswordInput,
  buttonClass,
  cn,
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
      <Standalone>
        <Card className="animate-rise mx-auto mt-12 w-full max-w-md p-7 text-center">
          <div className="mx-auto mb-4 flex h-12 w-12 items-center justify-center rounded-2xl border border-brass-300/20 bg-brass-300/[0.07] text-brass-300">
            <LockIcon className="h-5 w-5" />
          </div>
          <h1 className="font-display text-2xl text-mist-50">{t('setup.alreadyInitTitle')}</h1>
          <p className="mt-2 text-sm leading-relaxed text-mist-400">{t('setup.alreadyInitDesc')}</p>
          <Link to="/login" className={buttonClass('primary', 'lg', 'mt-6 w-full')}>
            {t('setup.goToSignIn')}
            <ArrowRightIcon className="h-4 w-4" />
          </Link>
        </Card>
      </Standalone>
    );
  }

  return (
    <Standalone>
      <div className="mx-auto grid w-full max-w-6xl gap-8 lg:grid-cols-[minmax(0,0.9fr)_minmax(0,1.1fr)] lg:items-start">
        <div className="pt-2 lg:sticky lg:top-10">
          <Wordmark />
          <h1 className="mt-10 max-w-lg font-display text-4xl leading-[1.08] text-mist-50 sm:text-5xl">
            {t('setup.heroLine1')}
            <br />
            {t('setup.heroLine2')}
            <br />
            <span className="text-brass-300">{t('setup.heroLine3')}</span>
          </h1>
          <p className="mt-5 max-w-md text-sm leading-relaxed text-mist-400">
            {t('setup.heroDesc')}
          </p>
          <div className="mt-8 space-y-3">
            {[
              { icon: MailIcon, title: t('setup.pillar1Title'), text: t('setup.pillar1Text') },
              { icon: ShieldIcon, title: t('setup.pillar2Title'), text: t('setup.pillar2Text') },
              { icon: KeyIcon, title: t('setup.pillar3Title'), text: t('setup.pillar3Text') },
            ].map((item) => (
              <div key={item.title} className="flex gap-3">
                <div className="mt-0.5 flex h-8 w-8 shrink-0 items-center justify-center rounded-lg border border-white/[0.07] bg-white/[0.03] text-brass-300">
                  <item.icon className="h-4 w-4" />
                </div>
                <div>
                  <div className="text-sm text-mist-200">{item.title}</div>
                  <div className="mt-0.5 text-xs leading-relaxed text-mist-500">{item.text}</div>
                </div>
              </div>
            ))}
          </div>
          <div className="mt-8 flex items-center gap-2 text-[11px] text-mist-600">
            <ShieldIcon className="h-3.5 w-3.5" />
            {t('setup.runsInCloudflare')}
          </div>
        </div>

        <Card className="animate-rise overflow-hidden">
          <div className="border-b border-white/[0.06] px-5 py-5 sm:px-7">
            <div className="flex items-center justify-between gap-4">
              <div>
                <div className="text-[11px] font-semibold uppercase tracking-[0.2em] text-brass-400">
                  {t('setup.eyebrow')}
                </div>
                <h2 className="mt-1 font-display text-2xl text-mist-50">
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
              <p className="mt-2 text-xs leading-relaxed text-mist-400">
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
                <p className="text-sm text-mist-300">{t('setup.readyDescUnlocked')}</p>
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
                    <div className="flex items-stretch overflow-hidden rounded-xl border border-white/10 bg-ink-950/70 focus-within:border-brass-300/60 focus-within:ring-2 focus-within:ring-brass-300/20">
                      <input
                        id="setup-email-prefix"
                        type="text"
                        autoComplete="username"
                        value={emailPrefix}
                        onChange={(e) => setEmailPrefix(e.target.value)}
                        placeholder="admin"
                        autoFocus
                        required
                        className="min-w-0 flex-1 bg-transparent px-3.5 py-2.5 font-mono text-sm text-mist-100 placeholder:text-mist-600 focus:outline-none"
                      />
                      <span className="flex items-center border-l border-white/10 bg-white/[0.03] px-3 font-mono text-xs text-mist-300">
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

                <div className="rounded-xl border border-white/[0.06] bg-white/[0.015] px-3.5 py-2.5">
                  <button
                    type="button"
                    onClick={() => setAdvancedOpen((v) => !v)}
                    aria-expanded={advancedOpen}
                    className="flex w-full items-center justify-between text-xs font-medium text-mist-300 transition hover:text-mist-100"
                  >
                    <span>{t('setup.advancedToggle')}</span>
                    <ChevronDownIcon
                      className={cn(
                        'h-4 w-4 text-mist-500 transition-transform duration-150',
                        advancedOpen && 'rotate-180',
                      )}
                    />
                  </button>
                  <Disclosure open={advancedOpen}>
                    <div className="space-y-4 pt-4">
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
                          <label className="flex cursor-pointer items-center gap-2 text-xs text-mist-300">
                            <input
                              type="checkbox"
                              checked={useCustomEmail}
                              onChange={(e) => {
                                const next = e.target.checked;
                                setUseCustomEmail(next);
                                if (next && !fullEmail && cleanedDomain) {
                                  setFullEmail(`${emailPrefix.trim() || 'admin'}@${cleanedDomain}`);
                                }
                              }}
                              className="h-4 w-4 rounded border-white/20 bg-ink-950 accent-brass-300"
                            />
                            <span>{t('setup.useFullEmailOpt')}</span>
                          </label>
                        </div>
                      ) : null}

                      <label className="flex cursor-pointer items-center gap-2 text-xs text-mist-300">
                        <input
                          type="checkbox"
                          checked={separateVaultPass}
                          onChange={(e) => setSeparateVaultPass(e.target.checked)}
                          className="h-4 w-4 rounded border-white/20 bg-ink-950 accent-brass-300"
                        />
                        <span>{t('setup.separateVaultOpt')}</span>
                      </label>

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
                    </div>
                  </Disclosure>
                </div>

                <Button type="submit" size="lg" className="w-full" loading={busy}>
                  {t('setup.launchBtn')}
                  <ArrowRightIcon className="h-4 w-4" />
                </Button>
                <p className="text-center text-[11px] text-mist-500">{t('setup.singleOwnerNote')}</p>
              </form>
              </div>
            )}
          </div>
        </Card>
      </div>
    </Standalone>
  );
}

function Standalone({ children }: { children: ReactNode }) {
  return (
    <div className="grain relative min-h-screen px-4 py-8 sm:px-6 sm:py-12">
      <div className="mx-auto mb-6 flex w-full max-w-6xl justify-end gap-2">
        <LanguageControl />
        <ThemeControl />
      </div>
      {children}
    </div>
  );
}
