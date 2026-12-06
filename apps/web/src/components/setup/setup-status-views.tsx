import { useI18n } from '../../lib/i18n';
import { Link } from '../../lib/router';
import { ArrowRightIcon, LockIcon } from '../icons';
import { Button, Card, StandaloneLayout, buttonClass } from '../ui';

export function SetupAlreadyInitializedView() {
  const { t } = useI18n();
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

export function SetupCompletedView({ onOpenOverview }: { onOpenOverview: () => void }) {
  const { t } = useI18n();
  return (
    <div className="space-y-4">
      <p className="text-sm text-fg-secondary">{t('setup.readyDescUnlocked')}</p>
      <Button size="lg" className="w-full" onClick={onOpenOverview}>
        {t('setup.openOverviewBtn')}
        <ArrowRightIcon className="h-4 w-4" />
      </Button>
    </div>
  );
}
