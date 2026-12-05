import { useEffect, useMemo, useRef, useState, type FormEvent } from 'react';
import {
  createArgon2idVaultKdf,
  createVaultCheck,
  deriveVaultKey,
  errorMessage,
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

type SetupFieldKey =
  | 'emailPrefix'
  | 'email'
  | 'domain'
  | 'secret'
  | 'confirmSecret'
  | 'vaultMaster'
  | 'confirmVaultMaster';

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
  const [fieldErrors, setFieldErrors] = useState<Partial<Record<SetupFieldKey, string>>>({});
  const [busy, setBusy] = useState(false);
  const errorSummaryRef = useRef<HTMLDivElement | null>(null);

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

  const clearFieldError = (key: SetupFieldKey) => {
    setFieldErrors((prev) => {
      if (!prev[key]) return prev;
      const next = { ...prev };
      delete next[key];
      return next;
    });
  };

  const failValidation = (message: string, field?: SetupFieldKey) => {
    setError(message);
    setFieldErrors(field ? { [field]: message } : {});
    if (
      (field === 'domain' && defaultDomain && !useCustomEmail) ||
      field === 'vaultMaster' ||
      field === 'confirmVaultMaster'
    ) {
      setAdvancedOpen(true);
    }
    requestAnimationFrame(() => errorSummaryRef.current?.focus());
  };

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
    setFieldErrors({});

    if (prefixMode) {
      const local = emailPrefix.trim() || 'admin';
      if (!EMAIL_LOCAL_RE.test(local)) {
        failValidation(t('setup.errEmailPrefixInvalid'), 'emailPrefix');
        return;
      }
    } else if (!resolvedEmail || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(resolvedEmail)) {
      failValidation(t('setup.errEmailInvalid'), 'email');
      return;
    }

    if (!cleanedDomain) {
      failValidation(t('setup.errDomainInvalid'), 'domain');
      return;
    }
    if (secret.length < 12) {
      failValidation(t('setup.errOwnerMin'), 'secret');
      return;
    }
    if (secret !== confirmSecret) {
      failValidation(t('setup.errPassMismatch'), 'confirmSecret');
      return;
    }

    const vaultPass = separateVaultPass ? vaultMaster : secret;
    if (separateVaultPass) {
      if (vaultMaster.length < 12) {
        failValidation(t('setup.errMasterMin'), 'vaultMaster');
        return;
      }
      if (vaultMaster !== confirmVaultMaster) {
        failValidation(t('setup.errMasterMismatch'), 'confirmVaultMaster');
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
      failValidation(errorMessage(cause));
    } finally {
      setBusy(false);
    }
  };

  const submitResumeFinish = async (event: FormEvent) => {
    event.preventDefault();
    setError(null);
    setFieldErrors({});
    const needDomain = !session?.setup.domain;
    const needVault = !session?.setup.vaultConfigured;
    const targetDomain = needDomain ? normalizeUserDomain(domainInput) : session?.setup.domain;
    if (needDomain && !targetDomain) {
      failValidation(t('setup.errDomainInvalid'), 'domain');
      return;
    }
    if (needVault) {
      if (vaultMaster.length < 12) {
        failValidation(t('setup.errMasterMin'), 'vaultMaster');
        return;
      }
      if (vaultMaster !== confirmVaultMaster) {
        failValidation(t('setup.errMasterMismatch'), 'confirmVaultMaster');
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
      failValidation(errorMessage(cause));
    } finally {
      setBusy(false);
    }
  };

  if (alreadyInitialized) {
    return (
      <StandaloneLayout centered={false}>
        <Card className="animate-rise mx-auto mt-10 w-full max-w-[520px] p-7 text-center">
          <div className="mx-auto mb-4 flex h-11 w-11 items-center justify-center rounded-xl border border-edge bg-surface-subtle text-brass-300">
            <LockIcon className="h-5 w-5" />
          </div>
          <h1 className="font-display text-2xl text-fg-primary text-balance">
            {t('setup.alreadyInitTitle')}
          </h1>
          <p className="mt-2 text-sm leading-relaxed text-fg-muted text-pretty">
            {t('setup.alreadyInitDesc')}
          </p>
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
      <div className="mx-auto w-full max-w-[520px] space-y-6 pb-8">
        <SetupHero />

        <Card className="animate-rise overflow-hidden">
          <div className="border-b border-edge-subtle px-5 py-4 sm:px-6">
            <div className="flex items-center justify-between gap-3">
              <h2 className="font-display text-xl text-fg-primary">
                {completed
                  ? t('setup.allSetTitle')
                  : needsPartialFinish
                    ? t('setup.resumeTitle')
                    : t('setup.quickTitle')}
              </h2>
              <Badge tone="brass">{completed ? t('setup.stepDone') : t('setup.quickBadge')}</Badge>
            </div>
            {!completed ? (
              <p className="mt-1.5 text-xs leading-relaxed text-fg-muted text-pretty">
                {needsPartialFinish ? t('setup.resumeDesc') : t('setup.quickDesc')}
              </p>
            ) : null}
          </div>

          <div className="px-5 py-5 sm:px-6">
            {error ? (
              <div
                ref={errorSummaryRef}
                tabIndex={-1}
                role="alert"
                className="mb-4 rounded-xl focus:outline-none focus:ring-2 focus:ring-coral-300/60"
              >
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
              <form className="space-y-4" onSubmit={submitResumeFinish} noValidate>
                {!session?.setup.domain ? (
                  <Field
                    label={t('setup.domainLabel')}
                    htmlFor="setup-domain"
                    error={fieldErrors.domain}
                  >
                    <Input
                      id="setup-domain"
                      value={domainInput}
                      onChange={(e) => {
                        clearFieldError('domain');
                        setDomainTouched(true);
                        setDomainInput(e.target.value);
                      }}
                      placeholder="example.com"
                      className="font-mono"
                      aria-invalid={Boolean(fieldErrors.domain) || undefined}
                      aria-describedby={fieldErrors.domain ? 'setup-domain-error' : undefined}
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
                      error={fieldErrors.vaultMaster}
                    >
                      <PasswordInput
                        id="setup-master"
                        autoComplete="new-password"
                        value={vaultMaster}
                        onChange={(e) => {
                          clearFieldError('vaultMaster');
                          setVaultMaster(e.target.value);
                        }}
                        placeholder={t('setup.masterPassPlaceholder')}
                        aria-invalid={Boolean(fieldErrors.vaultMaster) || undefined}
                        aria-describedby={
                          fieldErrors.vaultMaster ? 'setup-master-error' : 'setup-master-hint'
                        }
                        required
                      />
                      <PasswordStrengthBar password={vaultMaster} confirmPassword={confirmVaultMaster} />
                    </Field>
                    <Field
                      label={t('setup.confirmMasterPass')}
                      htmlFor="setup-master-confirm"
                      error={fieldErrors.confirmVaultMaster}
                    >
                      <PasswordInput
                        id="setup-master-confirm"
                        autoComplete="new-password"
                        value={confirmVaultMaster}
                        onChange={(e) => {
                          clearFieldError('confirmVaultMaster');
                          setConfirmVaultMaster(e.target.value);
                        }}
                        placeholder={t('setup.repeatPlaceholder')}
                        aria-invalid={Boolean(fieldErrors.confirmVaultMaster) || undefined}
                        aria-describedby={
                          fieldErrors.confirmVaultMaster ? 'setup-master-confirm-error' : undefined
                        }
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
              <form className="space-y-4" onSubmit={submitOneStep} noValidate>
                {prefixMode ? (
                  <Field
                    label={t('setup.emailLabel')}
                    htmlFor="setup-email-prefix"
                    hint={t('setup.prefixEmailHint', { domain: cleanedDomain })}
                    error={fieldErrors.emailPrefix}
                  >
                    <div className="flex items-stretch overflow-hidden rounded-lg border border-edge bg-surface-input focus-within:border-edge-accent focus-within:ring-2 focus-within:ring-brass-300/20">
                      <input
                        id="setup-email-prefix"
                        name="emailPrefix"
                        type="text"
                        autoComplete="username"
                        spellCheck={false}
                        value={emailPrefix}
                        onChange={(e) => {
                          clearFieldError('emailPrefix');
                          setEmailPrefix(e.target.value);
                        }}
                        placeholder="admin"
                        autoFocus
                        aria-invalid={Boolean(fieldErrors.emailPrefix) || undefined}
                        aria-describedby={
                          fieldErrors.emailPrefix
                            ? 'setup-email-prefix-error'
                            : 'setup-email-prefix-hint'
                        }
                        required
                        className="min-w-0 flex-1 bg-transparent px-3 py-2 font-mono text-base text-fg-primary placeholder:text-fg-subtle focus:outline-none sm:text-sm"
                      />
                      <span className="flex items-center border-l border-edge bg-surface-subtle px-3 font-mono text-xs text-fg-secondary">
                        @{cleanedDomain}
                      </span>
                    </div>
                  </Field>
                ) : (
                  <>
                    <Field
                      label={t('setup.emailLabel')}
                      htmlFor="setup-email"
                      hint={t('setup.emailHint')}
                      error={fieldErrors.email}
                    >
                      <Input
                        id="setup-email"
                        name="email"
                        type="email"
                        autoComplete="username"
                        spellCheck={false}
                        value={fullEmail}
                        onChange={(e) => {
                          clearFieldError('email');
                          setFullEmail(e.target.value);
                        }}
                        placeholder="admin@example.com"
                        autoFocus
                        aria-invalid={Boolean(fieldErrors.email) || undefined}
                        aria-describedby={
                          fieldErrors.email ? 'setup-email-error' : 'setup-email-hint'
                        }
                        required
                      />
                    </Field>
                    <Field
                      label={t('setup.domainLabel')}
                      htmlFor="setup-domain"
                      hint={t('setup.domainExampleHint')}
                      error={fieldErrors.domain}
                    >
                      <Input
                        id="setup-domain"
                        name="domain"
                        autoComplete="off"
                        spellCheck={false}
                        value={domainInput}
                        onChange={(e) => {
                          clearFieldError('domain');
                          setDomainTouched(true);
                          setDomainInput(e.target.value);
                        }}
                        placeholder={suggestCustomDomainFromEmail(fullEmail) ?? 'example.com'}
                        className="font-mono"
                        aria-invalid={Boolean(fieldErrors.domain) || undefined}
                        aria-describedby={
                          fieldErrors.domain ? 'setup-domain-error' : 'setup-domain-hint'
                        }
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
                  error={fieldErrors.secret}
                >
                  <PasswordInput
                    id="setup-secret"
                    autoComplete="new-password"
                    value={secret}
                    onChange={(e) => {
                      clearFieldError('secret');
                      setSecret(e.target.value);
                    }}
                    placeholder={t('setup.ownerPassPlaceholder')}
                    aria-invalid={Boolean(fieldErrors.secret) || undefined}
                    aria-describedby={
                      fieldErrors.secret ? 'setup-secret-error' : 'setup-secret-hint'
                    }
                    required
                  />
                  <PasswordStrengthBar password={secret} confirmPassword={confirmSecret} />
                </Field>

                <Field
                  label={t('setup.confirmOwnerPass')}
                  htmlFor="setup-secret-confirm"
                  error={fieldErrors.confirmSecret}
                >
                  <PasswordInput
                    id="setup-secret-confirm"
                    autoComplete="new-password"
                    value={confirmSecret}
                    onChange={(e) => {
                      clearFieldError('confirmSecret');
                      setConfirmSecret(e.target.value);
                    }}
                    placeholder={t('setup.repeatPlaceholder')}
                    aria-invalid={Boolean(fieldErrors.confirmSecret) || undefined}
                    aria-describedby={
                      fieldErrors.confirmSecret ? 'setup-secret-confirm-error' : undefined
                    }
                    required
                  />
                </Field>

                <DisclosureSection
                  open={advancedOpen}
                  onToggle={() => setAdvancedOpen((v) => !v)}
                  className="rounded-xl border border-edge-subtle bg-surface-subtle px-3.5 py-2.5"
                  buttonClassName="min-h-[32px] text-xs font-medium text-fg-secondary hover:text-fg-primary"
                  chevronClassName="text-fg-subtle"
                  bodyClassName="space-y-4 pt-3.5"
                  header={<span>{t('setup.advancedToggle')}</span>}
                >
                  {defaultDomain ? (
                    <div className="space-y-3">
                      <Field
                        label={t('setup.domainLabel')}
                        htmlFor="setup-domain-adv"
                        hint={t('setup.domainExampleHint')}
                        error={fieldErrors.domain}
                      >
                        <Input
                          id="setup-domain-adv"
                          value={domainInput}
                          onChange={(e) => {
                            clearFieldError('domain');
                            setDomainTouched(true);
                            setDomainInput(e.target.value);
                          }}
                          placeholder={defaultDomain}
                          className="font-mono"
                          aria-invalid={Boolean(fieldErrors.domain) || undefined}
                          aria-describedby={
                            fieldErrors.domain ? 'setup-domain-adv-error' : 'setup-domain-adv-hint'
                          }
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
                        error={fieldErrors.vaultMaster}
                      >
                        <PasswordInput
                          id="setup-master"
                          autoComplete="new-password"
                          value={vaultMaster}
                          onChange={(e) => {
                            clearFieldError('vaultMaster');
                            setVaultMaster(e.target.value);
                          }}
                          placeholder={t('setup.masterPassPlaceholder')}
                          aria-invalid={Boolean(fieldErrors.vaultMaster) || undefined}
                          aria-describedby={
                            fieldErrors.vaultMaster ? 'setup-master-error' : 'setup-master-hint'
                          }
                          required={separateVaultPass}
                        />
                        <PasswordStrengthBar
                          password={vaultMaster}
                          confirmPassword={confirmVaultMaster}
                        />
                      </Field>
                      <Field
                        label={t('setup.confirmMasterPass')}
                        htmlFor="setup-master-confirm"
                        error={fieldErrors.confirmVaultMaster}
                      >
                        <PasswordInput
                          id="setup-master-confirm"
                          autoComplete="new-password"
                          value={confirmVaultMaster}
                          onChange={(e) => {
                            clearFieldError('confirmVaultMaster');
                            setConfirmVaultMaster(e.target.value);
                          }}
                          placeholder={t('setup.repeatPlaceholder')}
                          aria-invalid={Boolean(fieldErrors.confirmVaultMaster) || undefined}
                          aria-describedby={
                            fieldErrors.confirmVaultMaster ? 'setup-master-confirm-error' : undefined
                          }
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
                <p className="text-center text-xs text-fg-subtle">
                  {t('setup.singleOwnerNote')} {t('setup.runsInCloudflare')}
                </p>
              </form>
            )}
          </div>
        </Card>
      </div>
    </StandaloneLayout>
  );
}
