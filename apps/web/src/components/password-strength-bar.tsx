import { passwordStrength } from '@clavis/shared/vault';
import { useI18n } from '../lib/i18n';
import { cn } from './ui/button';

export function PasswordStrengthBar({
  password,
  confirmPassword,
}: {
  password: string;
  confirmPassword?: string;
}) {
  const { t } = useI18n();
  if (!password) return null;
  const info = passwordStrength(password);
  const strengthLabels = [
    t('password.strength0'),
    t('password.strength1'),
    t('password.strength2'),
    t('password.strength3'),
    t('password.strength4'),
  ] as const;
  const fillClass =
    info.score <= 1
      ? 'bg-coral-400'
      : info.score === 2
        ? 'bg-amber-400'
        : info.score === 3
          ? 'bg-sky-400'
          : 'bg-mint-400';

  const hasConfirm = typeof confirmPassword === 'string' && confirmPassword.length > 0;
  const matches = hasConfirm && password === confirmPassword;

  return (
    <div className="mt-2 space-y-1.5">
      <div className="flex gap-1">
        {[0, 1, 2, 3].map((index) => (
          <div
            key={index}
            className="h-1 flex-1 overflow-hidden rounded-full bg-surface-hover"
          >
            <div
              className={cn(
                'h-full w-full origin-left rounded-full transition-transform duration-200 ease-[var(--ease-apple)]',
                fillClass,
              )}
              style={{ transform: index < info.score ? 'scaleX(1)' : 'scaleX(0)' }}
            />
          </div>
        ))}
      </div>
      <div className="flex items-center justify-between gap-2 text-[11px] tabular-nums">
        <span className="text-fg-subtle">
          {t('password.entropy', {
            label: strengthLabels[info.score] ?? info.label,
            bits: info.entropyBits,
          })}
        </span>
        {hasConfirm ? (
          <span className={matches ? 'text-mint-300' : 'text-coral-300'}>
            {matches ? t('password.match') : t('password.mismatch')}
          </span>
        ) : null}
      </div>
    </div>
  );
}
