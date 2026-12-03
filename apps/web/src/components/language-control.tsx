import { useEffect, useRef, useState } from 'react';
import {
  LOCALE_LABELS,
  LOCALE_SHORT_LABELS,
  SUPPORTED_LOCALES,
  type Locale,
} from '@clavis/shared';
import { useI18n } from '../lib/i18n';
import { CheckIcon, ChevronDownIcon, GlobeIcon } from './icons';
import { cn } from './ui/button';

/**
 * Unobtrusive language switcher matching ThemeControl.
 * Supports downward dropdown (headers & standalone auth pages) and upward
 * popover (sidebar & mobile drawer footer).
 */
export function LanguageControl({
  compact = false,
  placement = 'down',
  className,
}: {
  compact?: boolean;
  placement?: 'down' | 'up';
  className?: string;
}) {
  const { locale, setLocale, t } = useI18n();
  const [open, setOpen] = useState(false);
  const rootRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    if (!open) return;
    const onPointerDown = (event: MouseEvent) => {
      if (rootRef.current && !rootRef.current.contains(event.target as Node)) {
        setOpen(false);
      }
    };
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === 'Escape') setOpen(false);
    };
    document.addEventListener('mousedown', onPointerDown);
    document.addEventListener('keydown', onKeyDown);
    return () => {
      document.removeEventListener('mousedown', onPointerDown);
      document.removeEventListener('keydown', onKeyDown);
    };
  }, [open]);

  const currentLabel = LOCALE_LABELS[locale];
  const buttonText = compact ? LOCALE_SHORT_LABELS[locale] : currentLabel;

  const choose = (next: Locale) => {
    setLocale(next);
    setOpen(false);
  };

  return (
    <div ref={rootRef} className={cn('relative inline-block', className)}>
      <button
        type="button"
        onClick={() => setOpen((prev) => !prev)}
        className={cn(
          'interactive-lift inline-flex items-center gap-1.5 rounded-lg border border-white/10 bg-white/[0.03] text-xs font-medium text-mist-300 hover:border-white/20 hover:text-mist-50',
          compact ? 'h-8 px-2' : 'h-8 px-2.5 text-[11px]',
        )}
        aria-haspopup="menu"
        aria-expanded={open}
        aria-label={t('lang.ariaLabel', { current: currentLabel })}
        title={t('lang.ariaLabel', { current: currentLabel })}
      >
        <GlobeIcon className="h-3.5 w-3.5 shrink-0 text-brass-300" />
        <span className={compact ? 'text-[10px]' : ''}>{buttonText}</span>
        <ChevronDownIcon
          className={cn(
            'h-3 w-3 shrink-0 text-mist-500 transition-transform duration-150',
            open && 'rotate-180',
          )}
        />
      </button>

      {open ? (
        <div
          role="menu"
          aria-label={t('lang.menuAria')}
          className={cn(
            'animate-rise absolute right-0 z-50 min-w-[148px] overflow-hidden rounded-xl border border-white/12 bg-ink-900/95 p-1 shadow-[0_20px_50px_-15px_rgba(0,0,0,0.85)] backdrop-blur-xl',
            placement === 'up' ? 'bottom-full mb-1.5' : 'top-full mt-1.5',
          )}
        >
          {SUPPORTED_LOCALES.map((item) => {
            const active = item === locale;
            return (
              <button
                key={item}
                type="button"
                role="menuitemradio"
                aria-checked={active}
                onClick={() => choose(item)}
                className={cn(
                  'flex w-full items-center justify-between gap-2 rounded-lg px-2.5 py-1.5 text-left text-xs transition-colors duration-150',
                  active
                    ? 'bg-brass-300/15 font-medium text-brass-200'
                    : 'text-mist-300 hover:bg-white/[0.06] hover:text-mist-50',
                )}
              >
                <span>{LOCALE_LABELS[item]}</span>
                {active ? <CheckIcon className="h-3.5 w-3.5 shrink-0 text-brass-300" /> : null}
              </button>
            );
          })}
        </div>
      ) : null}
    </div>
  );
}
