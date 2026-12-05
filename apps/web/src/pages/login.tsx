import { useEffect, useState, type FormEvent } from 'react';
import { errorMessage } from '@clavis/shared/format';
import { resolveSafeNextPath } from '@clavis/shared/host';
import { api } from '../lib/api';
import { useI18n } from '../lib/i18n';
import { Link, useRouter } from '../lib/router';
import { useSession } from '../lib/session';
import { isWebAuthnSupported, signBiometricApproval } from '../lib/webauthn';
import {
  ArrowRightIcon,
  FingerprintIcon,
  KeyIcon,
  LockIcon,
  ShieldIcon,
} from '../components/icons';
import { Wordmark } from '../components/clavis-widgets';
import {
  Badge,
  Button,
  Callout,
  Field,
  Input,
  PasswordInput,
  StandaloneLayout,
} from '../components/ui';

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
    <StandaloneLayout showFooterBrand>
      <div className="surface-card animate-rise w-full max-w-5xl overflow-hidden rounded-xl border lg:grid lg:grid-cols-[1.05fr_0.95fr]">
        <div className="relative hidden flex-col justify-between overflow-hidden border-r border-edge-subtle bg-surface-sunken/40 p-9 lg:flex">
          <div>
            <Wordmark />
            <h1 className="mt-14 max-w-sm font-display text-4xl leading-[1.1] tracking-[-0.022em] text-fg-primary text-balance">
              {t('login.heroTitle')}
            </h1>
            <p className="mt-4 max-w-sm text-sm leading-relaxed text-fg-muted text-pretty">
              {t('login.heroDesc')}
            </p>
          </div>

          <div className="relative mt-10 space-y-3">
            <div className="rounded-xl border border-edge bg-surface-sunken p-4">
              <div className="flex items-center gap-2 text-xs text-fg-secondary">
                <KeyIcon className="h-4 w-4 text-brass-300" />
                {t('login.previewTitle')}
              </div>
              <div className="mt-3 rounded-lg border border-edge bg-surface-subtle px-3 py-2 font-mono text-[11px] text-fg-muted">
                {session?.setup.domain
                  ? `github.k7m4q9@${session.setup.domain}`
                  : 'you@example.com'}
              </div>
              <div className="mt-2 flex items-center gap-1.5 text-[10px] text-fg-subtle">
                <ShieldIcon className="h-3 w-3 text-mint-400" />
                {t('login.previewBound')}
              </div>
            </div>
            <div className="flex items-center gap-2 font-mono text-[10px] uppercase tracking-[0.16em] text-fg-subtle">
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
          <h2 className="mt-4 font-display text-3xl text-fg-primary">{t('login.heading')}</h2>
          <p className="mt-2 text-sm text-fg-muted">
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
                  <div className="flex items-center gap-3 text-[11px] uppercase tracking-[0.18em] text-fg-subtle">
                    <span className="h-px flex-1 bg-surface-hover" />
                    <span>{t('login.orPassphrase')}</span>
                    <span className="h-px flex-1 bg-surface-hover" />
                  </div>
                </div>
              ) : null}

              <form className="mt-6 space-y-4" onSubmit={submit}>
                <Field label={t('login.emailLabel')} htmlFor="login-email">
                  <Input
                    id="login-email"
                    name="email"
                    type="email"
                    autoComplete="username"
                    spellCheck={false}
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

              <div className="mt-6 flex items-center justify-between gap-3 text-xs text-fg-subtle">
                <Link to="/setup" className="transition-colors hover:text-fg-secondary">
                  {t('login.setupStatus')}
                </Link>
                <span className="inline-flex items-center gap-1.5">
                  <ShieldIcon className="h-3.5 w-3.5" />
                  {t('login.rateLimited')}
                </span>
              </div>

              <div className="mt-6 rounded-xl border border-edge-subtle bg-surface-subtle p-3 text-[11px] leading-relaxed text-fg-subtle">
                <span className="font-medium text-fg-secondary">{t('login.vaultNoteTitle')}</span>{' '}
                {t('login.vaultNoteBody')}
              </div>
            </>
          )}
        </div>
      </div>
    </StandaloneLayout>
  );
}
