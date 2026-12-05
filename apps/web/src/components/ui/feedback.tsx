import type { ReactNode } from 'react';
import { formatCount } from '../../lib/format';
import { useI18n } from '../../lib/i18n';
import { useAnimatedNumber, useSlidingIndicator } from '../../lib/motion';
import { KeyIcon } from '../icons';
import { cn } from './button';

export type BadgeTone = 'neutral' | 'brass' | 'green' | 'red' | 'blue' | 'violet' | 'amber';

const badgeTones: Record<BadgeTone, string> = {
  neutral: 'border-edge bg-surface-subtle text-fg-secondary',
  brass: 'border-brass-300/30 bg-brass-300/10 text-brass-200',
  green: 'border-mint-400/28 bg-mint-400/10 text-mint-300',
  red: 'border-coral-400/30 bg-coral-400/10 text-coral-300',
  blue: 'border-sky-400/28 bg-sky-400/10 text-sky-300',
  violet: 'border-violet-400/28 bg-violet-400/10 text-violet-300',
  amber: 'border-amber-400/30 bg-amber-400/10 text-amber-200',
};

export function Badge({
  children,
  tone = 'neutral',
  className,
}: {
  children: ReactNode;
  tone?: BadgeTone;
  className?: string;
}) {
  return (
    <span
      className={cn(
        'inline-flex shrink-0 items-center gap-1 whitespace-nowrap rounded-full border px-2 py-0.5 text-[11px] font-medium leading-5 transition-[background-color,border-color,color] duration-150 ease-[var(--ease-apple)]',
        badgeTones[tone],
        className,
      )}
    >
      {children}
    </span>
  );
}

/**
 * Compact keyboard shortcut hint badge for information scent.
 */
export function Kbd({
  children,
  className,
}: {
  children: ReactNode;
  className?: string;
}) {
  return (
    <kbd
      className={cn(
        'inline-flex h-5 min-w-5 items-center justify-center rounded border border-edge bg-surface-sunken px-1.5 font-mono text-[10px] font-medium leading-none text-fg-subtle',
        className,
      )}
    >
      {children}
    </kbd>
  );
}

/**
 * Apple-style sliding segmented control with GPU-composited pill indicator.
 * Interruptible mid-flight and respects prefers-reduced-motion automatically.
 */
export interface SegmentedOption<T extends string> {
  value: T;
  label: string;
  count?: number;
}

export function SegmentedControl<T extends string>({
  options,
  value,
  onChange,
  ariaLabel,
  role = 'tablist',
  size = 'sm',
  fullWidth = false,
  className,
}: {
  options: ReadonlyArray<SegmentedOption<T>>;
  value: T;
  onChange: (value: T) => void;
  ariaLabel: string;
  role?: 'tablist' | 'radiogroup';
  size?: 'xs' | 'sm' | 'md';
  fullWidth?: boolean;
  className?: string;
}) {
  const layoutKey = options.map((opt) => `${opt.value}:${opt.label}:${opt.count ?? ''}`).join('|');
  const { containerRef, registerItem, rect } = useSlidingIndicator(value, layoutKey);
  const itemRole = role === 'tablist' ? 'tab' : 'radio';

  const padClass =
    size === 'xs'
      ? 'px-2.5 py-1 text-[11px]'
      : size === 'md'
        ? 'px-3 py-1.5 text-xs sm:px-3.5 sm:py-2 sm:text-sm'
        : 'px-2.5 py-1.5 text-xs';

  return (
    <div
      ref={containerRef}
      role={role}
      aria-label={ariaLabel}
      className={cn(
        'relative inline-flex w-fit max-w-full flex-wrap items-center gap-1 rounded-xl border border-edge bg-surface-sunken p-1',
        fullWidth && 'flex w-full',
        className,
      )}
    >
      {rect.ready ? (
        <span
          aria-hidden="true"
          className="clavis-seg-thumb pointer-events-none absolute left-0 top-0 rounded-lg"
          style={{
            width: `${rect.width}px`,
            height: `${rect.height}px`,
            transform: `translate3d(${rect.x}px, ${rect.y}px, 0)`,
            transition: rect.animate
              ? 'transform 200ms var(--ease-snappy), width 200ms var(--ease-snappy), height 200ms var(--ease-snappy)'
              : 'none',
          }}
        />
      ) : null}
      {options.map((opt, index) => {
        const active = opt.value === value;
        return (
          <button
            key={opt.value}
            ref={registerItem(opt.value)}
            type="button"
            role={itemRole}
            tabIndex={active ? 0 : -1}
            aria-selected={role === 'tablist' ? active : undefined}
            aria-checked={role === 'radiogroup' ? active : undefined}
            onClick={() => onChange(opt.value)}
            onKeyDown={(event) => {
              let nextIdx = -1;
              if (event.key === 'ArrowRight' || event.key === 'ArrowDown') {
                nextIdx = (index + 1) % options.length;
              } else if (event.key === 'ArrowLeft' || event.key === 'ArrowUp') {
                nextIdx = (index - 1 + options.length) % options.length;
              } else if (event.key === 'Home') {
                nextIdx = 0;
              } else if (event.key === 'End') {
                nextIdx = options.length - 1;
              }
              if (nextIdx >= 0) {
                event.preventDefault();
                const target = options[nextIdx];
                if (target) onChange(target.value);
                const buttons = containerRef.current?.querySelectorAll<HTMLButtonElement>('button[role]');
                buttons?.[nextIdx]?.focus();
              }
            }}
            className={cn(
              'relative z-10 inline-flex shrink-0 cursor-pointer items-center justify-center gap-1.5 whitespace-nowrap rounded-lg font-medium transition-colors duration-150 ease-[var(--ease-apple)] active:scale-[0.985]',
              fullWidth && 'flex-1 sm:flex-initial',
              padClass,
              active ? 'text-fg-primary' : 'text-fg-muted hover:text-fg-primary',
            )}
          >
            <span>{opt.label}</span>
            {typeof opt.count === 'number' ? (
              <span
                className={cn(
                  'rounded-full px-1.5 py-0.5 font-mono text-[10px] leading-none tabular-nums transition-colors duration-150',
                  active ? 'bg-brass-300/20 text-brass-200' : 'bg-surface-hover text-fg-subtle',
                )}
              >
                {opt.count}
              </span>
            ) : null}
          </button>
        );
      })}
    </div>
  );
}

/**
 * GPU-composited progress bar using scaleX (zero layout reflow on updates).
 */
export function ProgressBar({
  percent,
  tone = 'brass',
  className,
}: {
  percent: number;
  tone?: 'brass' | 'green' | 'amber' | 'red';
  className?: string;
}) {
  const clamped = Math.max(0, Math.min(100, percent));
  const fillClass = {
    brass: 'bg-brass-300',
    green: 'bg-mint-400',
    amber: 'bg-amber-400',
    red: 'bg-coral-400',
  }[tone];

  return (
    <div className={cn('h-1.5 w-full overflow-hidden rounded-full bg-surface-hover', className)}>
      <div
        className={cn(
          'h-full w-full origin-left rounded-full transition-transform duration-300 ease-[var(--ease-apple)]',
          fillClass,
        )}
        style={{ transform: `scaleX(${clamped / 100})` }}
      />
    </div>
  );
}

export function AnimatedNumber({
  value,
  format,
}: {
  value: number;
  format?: (n: number) => string;
}) {
  const { locale } = useI18n();
  const animated = useAnimatedNumber(value);
  return <span className="tabular-nums">{format ? format(animated) : formatCount(animated, locale)}</span>;
}

export function EmptyState({
  icon,
  title,
  description,
  action,
  className,
}: {
  icon?: ReactNode;
  title: string;
  description: string;
  action?: ReactNode;
  className?: string;
}) {
  return (
    <div
      className={cn(
        'animate-panel-swap flex flex-col items-center justify-center rounded-xl border border-dashed border-edge bg-surface-subtle px-6 py-12 text-center',
        className,
      )}
    >
      <div className="mb-4 flex h-11 w-11 items-center justify-center rounded-xl border border-edge bg-surface-panel text-brass-300">
        {icon ?? <KeyIcon className="h-5 w-5" />}
      </div>
      <h3 className="font-display text-xl tracking-tight text-fg-primary text-balance">{title}</h3>
      <p className="mt-2 max-w-sm text-sm leading-relaxed text-fg-muted text-pretty">{description}</p>
      {action ? <div className="mt-6">{action}</div> : null}
    </div>
  );
}

export function Callout({
  tone = 'info',
  title,
  children,
  className,
}: {
  tone?: 'info' | 'warning' | 'danger' | 'success';
  title?: string;
  children: ReactNode;
  className?: string;
}) {
  const styles = {
    info: 'border-sky-400/25 bg-sky-400/[0.07] text-sky-200',
    warning: 'border-amber-400/30 bg-amber-400/[0.08] text-amber-100',
    danger: 'border-coral-400/28 bg-coral-400/[0.07] text-coral-200 animate-nudge',
    success: 'border-mint-400/28 bg-mint-400/[0.07] text-mint-200',
  }[tone];
  return (
    <div className={cn('rounded-xl border px-4 py-3 text-sm leading-relaxed', styles, className)}>
      {title ? <div className="mb-1 font-medium">{title}</div> : null}
      {children}
    </div>
  );
}

export function Skeleton({ className }: { className?: string }) {
  return <div aria-hidden="true" className={cn('animate-shimmer rounded-lg', className)} />;
}

export function SkeletonRow({ className }: { className?: string }) {
  return (
    <div
      aria-hidden="true"
      className={cn(
        'surface-card flex items-center gap-3.5 rounded-xl border p-4',
        className,
      )}
    >
      <Skeleton className="h-10 w-10 shrink-0 rounded-xl" />
      <div className="min-w-0 flex-1 space-y-2">
        <Skeleton className="h-4 w-44 max-w-[60%]" />
        <Skeleton className="h-3 w-64 max-w-[85%]" />
      </div>
      <Skeleton className="hidden h-7 w-20 shrink-0 rounded-lg sm:block" />
    </div>
  );
}

export function SkeletonCard({
  lines = 2,
  className,
}: {
  lines?: number;
  className?: string;
}) {
  return (
    <div
      aria-hidden="true"
      className={cn('surface-card rounded-xl border p-5', className)}
    >
      <div className="flex items-center gap-3">
        <Skeleton className="h-10 w-10 shrink-0 rounded-xl" />
        <div className="min-w-0 flex-1 space-y-2">
          <Skeleton className="h-4 w-36 max-w-[65%]" />
          <Skeleton className="h-3 w-48 max-w-[85%]" />
        </div>
      </div>
      <div className="mt-4 space-y-2.5">
        {Array.from({ length: lines }, (_, index) => (
          <Skeleton
            key={index}
            className={index === 0 ? 'h-9 w-full rounded-lg' : 'h-4 w-3/4'}
          />
        ))}
      </div>
      <div className="mt-4 flex items-center gap-2 border-t border-edge-subtle pt-3">
        <Skeleton className="h-7 w-16 rounded-md" />
        <Skeleton className="h-7 w-16 rounded-md" />
        <Skeleton className="ml-auto h-7 w-14 rounded-md" />
      </div>
    </div>
  );
}
