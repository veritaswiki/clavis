import { useI18n } from '../lib/i18n';
import { Wordmark } from './clavis-widgets';

export function SetupHero() {
  const { t } = useI18n();
  return (
    <header className="space-y-4">
      <Wordmark />
      <div>
        <h1 className="font-display text-3xl leading-[1.1] tracking-[-0.022em] text-fg-primary text-balance sm:text-[2.25rem]">
          {t('setup.heroLine1')} {t('setup.heroLine2')} {t('setup.heroLine3')}
        </h1>
        <p className="mt-2.5 text-sm leading-relaxed text-fg-muted">
          {t('setup.heroDesc')}
        </p>
      </div>
      <ul className="grid grid-cols-1 divide-y divide-edge-subtle border-y border-edge-subtle font-mono text-[11px] text-fg-subtle sm:grid-cols-3 sm:divide-x sm:divide-y-0">
        <li className="py-2 sm:pr-3">{t('setup.pillar1Title')}</li>
        <li className="py-2 sm:px-3">{t('setup.pillar2Title')}</li>
        <li className="py-2 sm:pl-3">{t('setup.pillar3Title')}</li>
      </ul>
    </header>
  );
}
