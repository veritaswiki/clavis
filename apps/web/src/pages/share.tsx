import { useEffect, useState } from 'react';
import { decryptSymmetricShare, errorMessage, type SecretSharePublicDTO } from '@clavis/shared';
import { gatewayApi } from '../lib/gateway-api';
import { ApiError } from '../lib/api';
import { formatDateTime } from '../lib/format';
import { useI18n } from '../lib/i18n';
import { CopyButton, ThemeControl, Wordmark } from '../components/clavis-widgets';
import { LanguageControl } from '../components/language-control';
import { Badge, Button, Callout, Card } from '../components/ui';
import { LockIcon, ShieldIcon, UnlockIcon } from '../components/icons';

function extractFragmentKey(): string | null {
  if (typeof window === 'undefined') return null;
  const hash = window.location.hash.replace(/^#/, '');
  if (!hash) return null;
  const params = new URLSearchParams(hash);
  return params.get('key') || hash;
}

export function ShareClaimPage({ shareId }: { shareId: string }) {
  const { locale, t } = useI18n();
  const [fragmentKey, setFragmentKey] = useState<string | null>(() => extractFragmentKey());
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [claimed, setClaimed] = useState<{
    meta: SecretSharePublicDTO;
    plaintext: string;
  } | null>(null);

  // Immediately scrub #key= from browser URL bar & history after reading into memory
  useEffect(() => {
    const captureAndScrub = () => {
      if (typeof window === 'undefined' || !window.location.hash) return;
      const nextKey = extractFragmentKey();
      if (nextKey) setFragmentKey(nextKey);
      window.history.replaceState(null, '', window.location.pathname + window.location.search);
    };
    captureAndScrub();
    window.addEventListener('hashchange', captureAndScrub);
    return () => window.removeEventListener('hashchange', captureAndScrub);
  }, []);

  const reveal = async () => {
    if (!fragmentKey) {
      setError(t('share.missingKeyError'));
      return;
    }
    setLoading(true);
    setError(null);
    try {
      const meta = await gatewayApi.claimShare(shareId);
      const plaintext = await decryptSymmetricShare(meta.envelope, fragmentKey, meta.label);
      setClaimed({ meta, plaintext });
    } catch (err) {
      if (err instanceof ApiError && err.status === 410) {
        setError(t('share.burnedOrExpired'));
      } else if (err instanceof ApiError && err.status === 404) {
        setError(t('share.notFound'));
      } else {
        setError(errorMessage(err, t('share.decryptError')));
      }
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="grain relative flex min-h-screen flex-col items-center justify-center px-4 py-12">
      <div className="absolute right-4 top-4 flex items-center gap-2 sm:right-6 sm:top-6">
        <LanguageControl />
        <ThemeControl />
      </div>
      <div className="w-full max-w-lg animate-rise">
        <div className="mb-6 flex justify-center">
          <Wordmark compact />
        </div>
        <Card className="p-6 sm:p-8">
          <div className="flex items-center justify-between gap-3">
            <Badge tone={claimed ? 'green' : 'brass'}>
              {claimed ? <UnlockIcon className="h-3 w-3" /> : <LockIcon className="h-3 w-3" />}
              {claimed ? t('share.badgeDecrypted') : t('share.badgeEncrypted')}
            </Badge>
            <span className="font-mono text-[11px] text-mist-500">AES-256-GCM</span>
          </div>

          {!claimed ? (
            <div className="mt-5 space-y-4">
              <div>
                <h1 className="font-display text-2xl text-mist-50">{t('share.receivedTitle')}</h1>
                <p className="mt-2 text-sm leading-relaxed text-mist-400">
                  {t('share.receivedDesc')}
                </p>
              </div>

              {error ? (
                <Callout tone="danger" title={t('share.cannotOpenTitle')}>
                  {error}
                </Callout>
              ) : null}

              {!fragmentKey ? (
                <Callout tone="warning" title={t('share.incompleteLinkTitle')}>
                  {t('share.incompleteLinkPrefix')}
                  <code className="font-mono">#key=…</code>
                  {t('share.incompleteLinkSuffix')}
                </Callout>
              ) : (
                <>
                  <Button onClick={reveal} loading={loading} size="lg" className="w-full">
                    <ShieldIcon className="h-4 w-4" />
                    {t('share.decryptBtn')}
                  </Button>

                  <p className="text-center text-xs text-mist-500">{t('share.burnHint')}</p>
                </>
              )}
            </div>
          ) : (
            <div className="mt-5 animate-panel-swap space-y-4">
              <div>
                <div className="text-xs uppercase tracking-[0.14em] text-mist-500">
                  {t('share.sharedSecretLabel')}
                </div>
                <h1 className="mt-1 font-display text-2xl text-mist-50">{claimed.meta.label}</h1>
              </div>

              <div className="rounded-xl border border-white/10 bg-ink-925/90 p-4">
                <div className="mb-2 flex items-center justify-between">
                  <span className="text-[11px] uppercase tracking-[0.14em] text-mist-500">
                    {t('share.plaintextLabel')}
                  </span>
                  <CopyButton
                    value={claimed.plaintext}
                    label={t('share.copySecret')}
                    sensitive
                  />
                </div>
                <pre className="overflow-x-auto whitespace-pre-wrap break-all font-mono text-sm text-mist-50">
                  {claimed.plaintext}
                </pre>
              </div>

              <Callout
                tone={
                  claimed.meta.burnAfterReading || claimed.meta.remainingViews === 0
                    ? 'warning'
                    : 'success'
                }
              >
                {claimed.meta.burnAfterReading || claimed.meta.remainingViews === 0
                  ? t('share.burnedNotice')
                  : claimed.meta.remainingViews === 1
                    ? t('share.viewsRemainingOne', {
                        expires: formatDateTime(claimed.meta.expiresAt, locale),
                      })
                    : t('share.viewsRemainingMany', {
                        count: claimed.meta.remainingViews,
                        expires: formatDateTime(claimed.meta.expiresAt, locale),
                      })}
              </Callout>
            </div>
          )}
        </Card>
      </div>
    </div>
  );
}
