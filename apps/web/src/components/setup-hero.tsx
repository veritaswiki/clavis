import { useI18n } from '../lib/i18n';
import { Wordmark } from './clavis-widgets';
import { KeyIcon, MailIcon, ShieldIcon } from './icons';

export function SetupHero() {
  const { t } = useI18n();
  return (
    <div className="pt-2 lg:sticky lg:top-10">
      <Wordmark />
      <h1 className="mt-10 max-w-lg font-display text-4xl leading-[1.08] text-fg-primary sm:text-5xl">
        {t('setup.heroLine1')}
        <br />
        {t('setup.heroLine2')}
        <br />
        <span className="text-brass-300">{t('setup.heroLine3')}</span>
      </h1>
      <p className="mt-5 max-w-md text-sm leading-relaxed text-fg-muted">
        {t('setup.heroDesc')}
      </p>
      <div className="mt-8 space-y-3">
        {[
          { icon: MailIcon, title: t('setup.pillar1Title'), text: t('setup.pillar1Text') },
          { icon: ShieldIcon, title: t('setup.pillar2Title'), text: t('setup.pillar2Text') },
          { icon: KeyIcon, title: t('setup.pillar3Title'), text: t('setup.pillar3Text') },
        ].map((item) => (
          <div key={item.title} className="flex gap-3">
            <div className="mt-0.5 flex h-8 w-8 shrink-0 items-center justify-center rounded-lg border border-edge bg-surface-subtle text-brass-300">
              <item.icon className="h-4 w-4" />
            </div>
            <div>
              <div className="text-sm text-fg-secondary">{item.title}</div>
              <div className="mt-0.5 text-xs leading-relaxed text-fg-subtle">{item.text}</div>
            </div>
          </div>
        ))}
      </div>
      <div className="mt-8 flex items-center gap-2 text-[11px] text-fg-subtle">
        <ShieldIcon className="h-3.5 w-3.5" />
        {t('setup.runsInCloudflare')}
      </div>
    </div>
  );
}
