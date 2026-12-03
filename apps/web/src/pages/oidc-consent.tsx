import { useEffect, useState } from 'react';
import { errorMessage, type OidcAuthorizeContextDTO } from '@clavis/shared';
import { api } from '../lib/api';
import { useI18n } from '../lib/i18n';
import { Link, useRouter } from '../lib/router';
import { LogoMark, ThemeControl, Wordmark } from '../components/clavis-widgets';
import { LanguageControl } from '../components/language-control';
import { CheckIcon, ShieldIcon } from '../components/icons';
import { Badge, Button, Callout, Field, Select, Skeleton, buttonClass } from '../components/ui';

export function OidcConsentPage() {
  const { t } = useI18n();
  const { searchParams } = useRouter();
  const [context, setContext] = useState<OidcAuthorizeContextDTO | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [identityId, setIdentityId] = useState<string>('');
  const [submitting, setSubmitting] = useState<'approve' | 'deny' | null>(null);

  const searchKey = searchParams.toString();

  useEffect(() => {
    let active = true;
    setLoading(true);
    setError(null);
    void api
      .getOidcAuthorizeContext(new URLSearchParams(searchKey))
      .then((data) => {
        if (!active) return;
        setContext(data);
        setIdentityId(data.client.defaultIdentityId ?? '');
      })
      .catch((cause) => {
        if (!active) return;
        setError(errorMessage(cause));
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, [searchKey]);

  const decide = async (action: 'approve' | 'deny') => {
    if (!context) return;
    setSubmitting(action);
    setError(null);
    try {
      const result = await api.submitOidcDecision({
        action,
        clientId: context.client.clientId,
        redirectUri: context.redirectUri,
        responseType: 'code',
        scope: context.scopes.join(' '),
        state: context.state,
        nonce: context.nonce,
        codeChallenge: context.codeChallenge,
        codeChallengeMethod: context.codeChallengeMethod,
        identityId: identityId || null,
      });
      window.location.assign(result.redirectTo);
    } catch (cause) {
      setError(errorMessage(cause));
      setSubmitting(null);
    }
  };

  return (
    <div className="grain relative flex min-h-screen items-center justify-center px-4 py-12 sm:px-6">
      <div className="absolute right-4 top-4 flex items-center gap-2 sm:right-6 sm:top-6">
        <LanguageControl />
        <ThemeControl />
      </div>

      <div className="animate-rise w-full max-w-lg rounded-3xl border border-white/[0.08] bg-ink-900/75 p-7 shadow-2xl backdrop-blur">
        <div className="flex items-center justify-between gap-3">
          <Wordmark compact />
          <Badge tone="brass">
            <ShieldIcon className="h-3 w-3" />
            {t('oidc.consentBadge')}
          </Badge>
        </div>

        {loading ? (
          <div className="mt-6 space-y-3">
            <Skeleton className="h-8 w-3/4" />
            <Skeleton className="h-4 w-full" />
            <Skeleton className="h-24 w-full" />
          </div>
        ) : error && !context ? (
          <div className="mt-6 space-y-5">
            <Callout tone="danger" title={t('oidc.consentErrorTitle')}>
              {error}
            </Callout>
            <Link to="/" className={buttonClass('secondary', 'md')}>
              {t('oidc.consentBackHome')}
            </Link>
          </div>
        ) : context ? (
          <div className="mt-6 space-y-5">
            <div>
              <h1 className="font-display text-2xl text-mist-50">
                {t('oidc.consentTitle', { app: context.client.name })}
              </h1>
              <p className="mt-1.5 text-sm leading-relaxed text-mist-400">
                {t('oidc.consentDesc')}
              </p>
            </div>

            {error ? <Callout tone="danger">{error}</Callout> : null}

            <div className="space-y-3 rounded-2xl border border-white/[0.07] bg-ink-950/60 p-4 text-xs">
              <div className="flex items-center justify-between gap-3">
                <span className="text-mist-500">{t('oidc.consentRedirectLabel')}</span>
                <span className="truncate font-mono text-mist-200">{context.redirectHost}</span>
              </div>
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="text-mist-500">{t('oidc.consentScopesLabel')}</span>
                <div className="flex flex-wrap gap-1.5">
                  {context.scopes.map((scope) => (
                    <Badge key={scope} tone="neutral">
                      {scope}
                    </Badge>
                  ))}
                </div>
              </div>
            </div>

            <Field
              label={t('oidc.consentIdentityLabel')}
              hint={t('oidc.consentIdentityHint')}
              htmlFor="oidc-identity"
            >
              <Select
                id="oidc-identity"
                value={identityId}
                onChange={(e) => setIdentityId(e.target.value)}
                disabled={submitting !== null}
              >
                <option value="">
                  {t('oidc.ownerEmailOption', { email: context.ownerEmail })}
                </option>
                {context.identities.map((item) => (
                  <option key={item.id} value={item.id}>
                    {item.alias} ({item.label || item.site})
                  </option>
                ))}
              </Select>
            </Field>

            <div className="flex flex-col-reverse gap-2 pt-2 sm:flex-row sm:justify-end">
              <Button
                type="button"
                variant="secondary"
                loading={submitting === 'deny'}
                disabled={submitting !== null}
                onClick={() => void decide('deny')}
              >
                {t('oidc.consentDenyBtn')}
              </Button>
              <Button
                type="button"
                loading={submitting === 'approve'}
                disabled={submitting !== null}
                onClick={() => void decide('approve')}
              >
                <CheckIcon className="h-4 w-4" />
                {t('oidc.consentApproveBtn')}
              </Button>
            </div>
          </div>
        ) : null}
      </div>

      <div className="absolute bottom-4 left-1/2 flex -translate-x-1/2 items-center gap-2 text-[10px] uppercase tracking-[0.22em] text-mist-600">
        <LogoMark className="h-5 w-5 rounded-md" />
        Clavis
      </div>
    </div>
  );
}
