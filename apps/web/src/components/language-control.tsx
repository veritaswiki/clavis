import { useEffect, useRef, useState } from 'react';
import {
  LOCALE_LABELS,
  LOCALE_SHORT_LABELS,
  SUPPORTED_LOCALES,
  type Locale,
} from '@clavis/shared/i18n';
import { useI18n } from '../lib/i18n';
import { useCoyoteTime } from '../lib/interaction-craft';
import { CheckIcon, ChevronDownIcon, GlobeIcon } from './icons';
import { cn } from './ui/button';

/**
 * Unobtrusive language switcher matching ThemeControl.
 * Supports downward dropdown (headers & standalone auth pages) and upward
 * popover (sidebar & mobile drawer footer), with coyote-time hover grace.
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
  const [pointerInside, setPointerInside] = useState(false);
  const coyoteHover = useCoyoteTime(pointerInside, 180);
  const rootRef = useRef<HTMLDivElement | null>(null);
  const buttonRef = useRef<HTMLButtonElement | null>(null);
  const menuVisible = open || coyoteHover;

  useEffect(() => {
    if (!open) return;
    const onPointerDown = (event: MouseEvent) => {
      if (rootRef.current && !rootRef.current.contains(event.target as Node)) {
        setOpen(false);
      }
    };
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === 'Escape') {
        setOpen(false);
        buttonRef.current?.focus();
      }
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
    setOpen(false);
    setPointerInside(false);
    void setLocale(next);
  };

  return (
    <div
      ref={rootRef}
      className={cn('relative inline-block', className)}
      onMouseEnter={() => {
        if (open) setPointerInside(true);
      }}
      onMouseLeave={() => setPointerInside(false)}
    >
      <button
        ref={buttonRef}
        type="button"
        onClick={() => setOpen((prev) => !prev)}
        className={cn(
          'interactive-lift inline-flex cursor-pointer items-center gap-1.5 rounded-lg border border-edge bg-surface-subtle text-xs font-medium text-fg-secondary hover:border-edge-strong hover:text-fg-primary',
          compact ? 'h-8 px-2' : 'h-8 px-2.5 text-[11px]',
        )}
        aria-haspopup="menu"
        aria-expanded={menuVisible}
        aria-label={t('lang.ariaLabel', { current: currentLabel })}
        title={t('lang.ariaLabel', { current: currentLabel })}
      >
        <GlobeIcon className="h-3.5 w-3.5 shrink-0 text-brass-300" />
        <span className={compact ? 'text-[10px]' : ''}>{buttonText}</span>
        <ChevronDownIcon
          className={cn(
            'h-3 w-3 shrink-0 text-fg-subtle transition-transform duration-150',
            menuVisible && 'rotate-180',
          )}
        />
      </button>

      {menuVisible ? (
        <div
          role="menu"
          aria-label={t('lang.menuAria')}
          className={cn(
            'surface-popover animate-rise absolute right-0 z-50 min-w-[148px] overflow-hidden rounded-xl border p-1 backdrop-blur-xl',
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
                  'flex w-full cursor-pointer items-center justify-between gap-2 rounded-lg px-2.5 py-1.5 text-left text-xs transition-colors duration-150',
                  active
                    ? 'bg-brass-300/15 font-medium text-brass-200'
                    : 'text-fg-secondary hover:bg-surface-hover hover:text-fg-primary',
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
