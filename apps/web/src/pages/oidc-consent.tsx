import { useEffect, useState } from 'react';
import { errorMessage } from '@clavis/shared/format';
import type { OidcAuthorizeContextDTO } from '@clavis/shared/types';
import { api } from '../lib/api';
import { useI18n } from '../lib/i18n';
import { Link, useRouter } from '../lib/router';
import { Wordmark } from '../components/clavis-widgets';
import { CheckIcon, ShieldIcon } from '../components/icons';
import {
  Badge,
  Button,
  Callout,
  Field,
  KeyValueRow,
  Select,
  Skeleton,
  StandaloneLayout,
  buttonClass,
} from '../components/ui';

export function OidcConsentPage({
  initialContext,
}: {
  initialContext?: OidcAuthorizeContextDTO;
}) {
  const { t } = useI18n();
  const { searchParams } = useRouter();
  const [context, setContext] = useState<OidcAuthorizeContextDTO | null>(initialContext ?? null);
  const [loading, setLoading] = useState(!initialContext);
  const [error, setError] = useState<string | null>(null);
  const [identityId, setIdentityId] = useState<string>(
    initialContext?.client.defaultIdentityId ?? '',
  );
  const [submitting, setSubmitting] = useState<'approve' | 'deny' | null>(null);

  const searchKey = searchParams.toString();

  useEffect(() => {
    if (initialContext) return;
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
  }, [initialContext, searchKey]);

  const decide = async (action: 'approve' | 'deny') => {
    if (!context || submitting !== null) return;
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
    <StandaloneLayout showFooterBrand>
      <div className="surface-card animate-rise w-full max-w-lg rounded-3xl border p-7">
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
              <h1 className="font-display text-2xl text-fg-primary">
                {t('oidc.consentTitle', { app: context.client.name })}
              </h1>
              <p className="mt-1.5 text-sm leading-relaxed text-fg-muted">
                {t('oidc.consentDesc')}
              </p>
            </div>

            {error ? <Callout tone="danger">{error}</Callout> : null}

            <div className="space-y-3 rounded-2xl border border-edge bg-surface-sunken p-4 text-xs">
              <KeyValueRow
                label={t('oidc.consentRedirectLabel')}
                value={context.redirectHost}
                mono
                className="gap-3"
              />
              <KeyValueRow
                label={t('oidc.consentScopesLabel')}
                wrap
                valueClassName="overflow-visible"
                value={
                  <div className="flex flex-wrap gap-1.5">
                    {context.scopes.map((scope) => (
                      <Badge key={scope} tone="neutral">
                        {scope}
                      </Badge>
                    ))}
                  </div>
                }
              />
              {context.federatedClaims?.memorySpaces &&
              context.federatedClaims.memorySpaces.length > 0 ? (
                <KeyValueRow
                  label="memory_spaces"
                  wrap
                  valueClassName="overflow-visible"
                  value={
                    <div className="flex flex-wrap gap-1.5">
                      {context.federatedClaims.memorySpaces.map((space) => (
                        <Badge key={space} tone="blue">
                          {space}
                        </Badge>
                      ))}
                    </div>
                  }
                />
              ) : null}
              {context.federatedClaims?.memoryPerms &&
              context.federatedClaims.memoryPerms.length > 0 ? (
                <KeyValueRow
                  label="memory_perms"
                  wrap
                  valueClassName="overflow-visible"
                  value={
                    <div className="flex flex-wrap gap-1.5">
                      {context.federatedClaims.memoryPerms.map((perm) => (
                        <Badge key={perm} tone="amber">
                          {perm}
                        </Badge>
                      ))}
                    </div>
                  }
                />
              ) : null}
              {context.federatedClaims?.cardoRoles &&
              context.federatedClaims.cardoRoles.length > 0 ? (
                <KeyValueRow
                  label="cardo_roles"
                  wrap
                  valueClassName="overflow-visible"
                  value={
                    <div className="flex flex-wrap gap-1.5">
                      {context.federatedClaims.cardoRoles.map((role) => (
                        <Badge key={role} tone="violet">
                          {role}
                        </Badge>
                      ))}
                    </div>
                  }
                />
              ) : null}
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
    </StandaloneLayout>
  );
}
