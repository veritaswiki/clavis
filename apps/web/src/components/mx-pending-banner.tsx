import { useState } from 'react';
import { errorMessage } from '@clavis/shared';
import { api } from '../lib/api';
import { useI18n } from '../lib/i18n';
import { Link } from '../lib/router';
import { useSession } from '../lib/session';
import { useToast } from '../lib/toast';
import { CloseIcon, GlobeIcon } from './icons';
import { Button, buttonClass } from './ui';

/**
 * Gentle, non-blocking Dashboard reminder shown when an email alias domain is
 * configured but Cloudflare Email Routing MX records have not been verified yet.
 */
export function MxPendingBanner() {
  const { t } = useI18n();
  const { session, refresh } = useSession();
  const toast = useToast();
  const [dismissed, setDismissed] = useState(false);
  const [checking, setChecking] = useState(false);

  const domain = session?.setup.domain;
  if (!domain || session.setup.domainMxOk || dismissed) return null;

  const verifyNow = async () => {
    setChecking(true);
    try {
      const result = await api.configureDomain(domain);
      await refresh();
      toast.push(
        result.mx.cloudflare ? t('settings.toastMxDetected') : t('settings.toastMxNotReady'),
        result.mx.cloudflare ? 'success' : 'info',
      );
    } catch (error) {
      toast.push(errorMessage(error), 'error');
    } finally {
      setChecking(false);
    }
  };

  return (
    <div className="relative mb-5 flex flex-col gap-3 rounded-xl border border-amber-400/30 bg-amber-400/[0.08] px-4 py-3 text-xs text-amber-100 sm:flex-row sm:items-center sm:justify-between">
      <div className="flex min-w-0 flex-1 items-start gap-2.5 pr-9 sm:pr-0">
        <GlobeIcon className="mt-0.5 h-4 w-4 shrink-0 text-amber-200" />
        <div className="min-w-0">
          <div className="font-medium text-amber-100">{t('dash.mxPendingTitle', { domain })}</div>
          <p className="mt-0.5 leading-relaxed text-amber-200 text-pretty">{t('dash.mxPendingBody')}</p>
        </div>
      </div>
      <div className="flex flex-wrap items-center gap-2 sm:shrink-0">
        <Button size="sm" variant="secondary" loading={checking} onClick={() => void verifyNow()}>
          {t('dash.mxVerifyBtn')}
        </Button>
        <Link to="/settings" className={buttonClass('ghost', 'sm')}>
          {t('nav.settings')}
        </Link>
        <button
          type="button"
          onClick={() => setDismissed(true)}
          aria-label={t('common.close')}
          className="absolute right-2 top-2 flex h-8 w-8 cursor-pointer items-center justify-center rounded-lg text-amber-200 transition-colors hover:bg-surface-hover hover:text-amber-100 sm:static"
        >
          <CloseIcon className="h-3.5 w-3.5" />
        </button>
      </div>
    </div>
  );
}
