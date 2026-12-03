import { useEffect, useState, type FormEvent } from 'react';
import { errorMessage } from '@clavis/shared';
import { api } from '../lib/api';
import { useI18n } from '../lib/i18n';
import { Link, resolveSafeNextPath, useRouter } from '../lib/router';
import { useSession } from '../lib/session';
import { isWebAuthnSupported, signBiometricApproval } from '../lib/webauthn';
import {
  ArrowRightIcon,
  FingerprintIcon,
  KeyIcon,
  LockIcon,
  ShieldIcon,
} from '../components/icons';
import { LogoMark, ThemeControl, Wordmark } from '../components/clavis-widgets';
import { LanguageControl } from '../components/language-control';
import { Badge, Button, Callout, Field, Input, PasswordInput } from '../components/ui';

export function LoginPage() {
  const { t } = useI18n();
  const { session, setSession, refresh } = useSession();
  const { navigate, searchParams } = useRouter();
  const [email, setEmail] = useState('');
  const [secret, setSecret] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [passkeyAvailable, setPasskeyAvailable] = useState(false);
  const [passkeyBusy, setPasskeyBusy] = useState(false);

  const ownerCreated = Boolean(session?.setup.ownerCreated);
  const nextPath = resolveSafeNextPath(searchParams.get('next'));

  useEffect(() => {
    if (!ownerCreated || !isWebAuthnSupported()) return;
    let active = true;
    void api
      .getPasskeyLoginOptions()
      .then((opts) => {
        if (active && opts.enabled) setPasskeyAvailable(true);
      })
      .catch(() => undefined);
    return () => {
      active = false;
    };
  }, [ownerCreated]);

  const submit = async (event: FormEvent) => {
    event.preventDefault();
    setError(null);
    setBusy(true);
    try {
      const result = await api.login(email.trim(), secret);
      setSession(result.session);
      await refresh();
      if (nextPath.startsWith('/oauth/authorize')) window.location.assign(nextPath);
      else navigate(nextPath, { replace: true });
    } catch (cause) {
      setError(errorMessage(cause));
    } finally {
      setBusy(false);
    }
  };

  const signInWithPasskey = async () => {
    setError(null);
    setPasskeyBusy(true);
    try {
      const opts = await api.getPasskeyLoginOptions();
      if (!opts.enabled || !opts.challengeId || !opts.challenge || !opts.allowCredentialIds?.length) {
        setPasskeyAvailable(false);
        setError(t('login.passkeyUnavailable'));
        return;
      }
      const assertion = await signBiometricApproval(opts.challenge, opts.allowCredentialIds);
      const result = await api.loginWithPasskey({
        challengeId: opts.challengeId,
        assertion,
      });
      setSession(result.session);
      await refresh();
      if (nextPath.startsWith('/oauth/authorize')) window.location.assign(nextPath);
      else navigate(nextPath, { replace: true });
    } catch (cause) {
      setError(errorMessage(cause));
    } finally {
      setPasskeyBusy(false);
    }
  };

  return (
    <div className="grain relative flex min-h-screen items-center justify-center px-4 py-12 sm:px-6">
      <div className="absolute right-4 top-4 flex items-center gap-2 sm:right-6 sm:top-6">
        <LanguageControl />
        <ThemeControl />
      </div>
      <div className="animate-rise w-full max-w-5xl overflow-hidden rounded-3xl border border-white/[0.08] bg-ink-900/60 shadow-[0_50px_160px_-50px_rgba(0,0,0,0.95)] backdrop-blur-sm lg:grid lg:grid-cols-[1.05fr_0.95fr]">
        <div className="relative hidden flex-col justify-between overflow-hidden border-r border-white/[0.06] p-9 lg:flex">
          <div className="absolute -left-24 -top-24 h-72 w-72 rounded-full bg-brass-300/[0.07] blur-3xl" />
          <div>
            <Wordmark />
            <h1 className="mt-14 max-w-sm font-display text-4xl leading-[1.1] text-mist-50">
              {t('login.heroTitle')}
            </h1>
            <p className="mt-4 max-w-sm text-sm leading-relaxed text-mist-400">
              {t('login.heroDesc')}
            </p>
          </div>

          <div className="relative mt-10 space-y-3">
            <div className="rounded-2xl border border-white/[0.08] bg-ink-950/50 p-4">
              <div className="flex items-center gap-2 text-xs text-mist-300">
                <KeyIcon className="h-4 w-4 text-brass-300" />
                {t('login.previewTitle')}
              </div>
              <div className="mt-3 rounded-lg border border-white/[0.07] bg-white/[0.03] px-3 py-2 font-mono text-[11px] text-mist-400">
                {session?.setup.domain
                  ? `github.k7m4q9@${session.setup.domain}`
                  : 'you@example.com'}
              </div>
              <div className="mt-2 flex items-center gap-1.5 text-[10px] text-mist-600">
                <ShieldIcon className="h-3 w-3 text-mint-400" />
                {t('login.previewBound')}
              </div>
            </div>
            <div className="flex items-center gap-2 text-[10px] uppercase tracking-[0.2em] text-mist-600">
              <LockIcon className="h-3 w-3" />
              {t('login.previewFooter')}
            </div>
          </div>
        </div>

        <div className="p-6 sm:p-9">
          <div className="mb-8 flex items-center justify-between lg:hidden">
            <Wordmark compact />
            <Badge tone="brass">{t('login.badgeMobile')}</Badge>
          </div>
          <div className="hidden lg:block">
            <Badge tone="brass">{t('login.badgeDesktop')}</Badge>
          </div>
          <h2 className="mt-4 font-display text-3xl text-mist-50">{t('login.heading')}</h2>
          <p className="mt-2 text-sm text-mist-400">
            {ownerCreated ? t('login.subReady') : t('login.subNotReady')}
          </p>

          {error ? (
            <div key={error} className="mt-5">
              <Callout tone="danger">{error}</Callout>
            </div>
          ) : null}

          {!ownerCreated ? (
            <div className="mt-6">
              <Callout tone="info" title={t('login.notInitTitle')}>
                <div className="mt-2">
                  <Link
                    to="/setup"
                    className="inline-flex items-center gap-1.5 font-medium underline decoration-current/40 underline-offset-4 hover:opacity-85"
                  >
                    {t('login.runWizard')}
                    <ArrowRightIcon className="h-3.5 w-3.5" />
                  </Link>
                </div>
              </Callout>
            </div>
          ) : (
            <>
              {passkeyAvailable ? (
                <div className="mt-6 space-y-4">
                  <Button
                    type="button"
                    size="lg"
                    variant="secondary"
                    className="w-full"
                    loading={passkeyBusy}
                    disabled={busy}
                    onClick={() => void signInWithPasskey()}
                  >
                    <FingerprintIcon className="h-4 w-4 text-brass-300" />
                    {t('login.passkeyBtn')}
                  </Button>
                  <div className="flex items-center gap-3 text-[11px] uppercase tracking-[0.18em] text-mist-600">
                    <span className="h-px flex-1 bg-white/[0.08]" />
                    <span>{t('login.orPassphrase')}</span>
                    <span className="h-px flex-1 bg-white/[0.08]" />
                  </div>
                </div>
              ) : null}

              <form className="mt-6 space-y-4" onSubmit={submit}>
                <Field label={t('login.emailLabel')} htmlFor="login-email">
                  <Input
                    id="login-email"
                    type="email"
                    autoComplete="username"
                    value={email}
                    onChange={(event) => setEmail(event.target.value)}
                    placeholder="you@example.com"
                    autoFocus
                    required
                  />
                </Field>
                <Field label={t('login.passphraseLabel')} htmlFor="login-secret">
                  <PasswordInput
                    id="login-secret"
                    autoComplete="current-password"
                    value={secret}
                    onChange={(event) => setSecret(event.target.value)}
                    placeholder={t('login.passphrasePlaceholder')}
                    required
                  />
                </Field>
                <Button type="submit" size="lg" className="w-full" loading={busy}>
                  {t('login.submit')}
                  <ArrowRightIcon className="h-4 w-4" />
                </Button>
              </form>

              <div className="mt-6 flex items-center justify-between gap-3 text-xs text-mist-500">
                <Link to="/setup" className="transition hover:text-mist-200">
                  {t('login.setupStatus')}
                </Link>
                <span className="inline-flex items-center gap-1.5">
                  <ShieldIcon className="h-3.5 w-3.5" />
                  {t('login.rateLimited')}
                </span>
              </div>

              <div className="mt-6 rounded-xl border border-white/[0.06] bg-white/[0.02] p-3 text-[11px] leading-relaxed text-mist-500">
                <span className="font-medium text-mist-300">{t('login.vaultNoteTitle')}</span>{' '}
                {t('login.vaultNoteBody')}
              </div>
            </>
          )}
        </div>
      </div>
      <div className="absolute bottom-4 left-1/2 flex -translate-x-1/2 items-center gap-2 text-[10px] uppercase tracking-[0.22em] text-mist-600">
        <LogoMark className="h-5 w-5 rounded-md" />
        Clavis
      </div>
    </div>
  );
}
