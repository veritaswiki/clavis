import { useI18n } from '../lib/i18n';
import { Link } from '../lib/router';
import { EmptyState, buttonClass } from '../components/ui';
import { KeyIcon } from '../components/icons';

export function NotFoundPage() {
  const { t } = useI18n();
  return (
    <EmptyState
      icon={<KeyIcon className="h-5 w-5" />}
      title={t('notFound.title')}
      description={t('notFound.desc')}
      action={
        <Link to="/" className={buttonClass('primary', 'md')}>
          {t('notFound.returnBtn')}
        </Link>
      }
    />
  );
}
