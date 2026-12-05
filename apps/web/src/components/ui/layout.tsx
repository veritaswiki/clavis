import type { ReactNode } from 'react';
import { LogoMark, ThemeControl } from '../clavis-widgets';
import { ChevronDownIcon } from '../icons';
import { LanguageControl } from '../language-control';
import { cn } from './button';
import { AnimatedNumber } from './feedback';

export function Card({
  children,
  className,
  as: Tag = 'div',
}: {
  children: ReactNode;
  className?: string;
  as?: 'div' | 'section' | 'article';
}) {
  return <Tag className={cn('surface-card rounded-xl border', className)}>{children}</Tag>;
}

/**
 * Smooth height + opacity disclosure powered by CSS Grid rows (0fr -> 1fr).
 * Zero height-measurement jank and cleanly interruptible on rapid clicks.
 */
export function Disclosure({
  open,
  children,
  className,
}: {
  open: boolean;
  children: ReactNode;
  className?: string;
}) {
  return (
    <div
      className={cn('clavis-disclosure', className)}
      data-open={open ? 'true' : 'false'}
      aria-hidden={!open}
    >
      <div className="clavis-disclosure-inner" inert={!open}>
        {children}
      </div>
    </div>
  );
}

/**
 * Collapsible disclosure panel with standardized toggle header & rotating chevron.
 * Omits its body from the DOM whenever `open === false` so collapsed panels never
 * mount hidden inputs or submit buttons that interfere with form submission or E2E locators.
 */
export function DisclosureSection({
  open,
  onToggle,
  header,
  children,
  className,
  buttonClassName,
  bodyClassName,
  chevronClassName,
}: {
  open: boolean;
  onToggle: () => void;
  header: ReactNode;
  children: ReactNode;
  className?: string;
  buttonClassName?: string;
  bodyClassName?: string;
  chevronClassName?: string;
}) {
  return (
    <div className={className}>
      <button
        type="button"
        onClick={onToggle}
        aria-expanded={open}
        className={cn(
          'flex w-full cursor-pointer items-center justify-between gap-2 text-left transition-colors duration-150',
          buttonClassName,
        )}
      >
        {header}
        <ChevronDownIcon
          className={cn(
            'h-4 w-4 shrink-0 text-fg-muted transition-transform duration-200 ease-[var(--ease-apple)]',
            open && 'rotate-180',
            chevronClassName,
          )}
        />
      </button>
      {open ? <div className={bodyClassName}>{children}</div> : null}
    </div>
  );
}

export function KeyValueRow({
  label,
  value,
  mono = false,
  action,
  wrap = false,
  valueClassName,
  className,
}: {
  label: ReactNode;
  value: ReactNode;
  mono?: boolean;
  action?: ReactNode;
  wrap?: boolean;
  valueClassName?: string;
  className?: string;
}) {
  return (
    <div
      className={cn(
        'flex items-center justify-between gap-2',
        wrap && 'flex-wrap',
        className,
      )}
    >
      <span className="text-fg-subtle">{label}</span>
      {action ? (
        <div className="flex min-w-0 items-center gap-2">
          <span
            className={cn(
              'truncate',
              mono ? 'font-mono text-[11px] text-fg-secondary' : 'text-fg-secondary',
              valueClassName,
            )}
          >
            {value}
          </span>
          {action}
        </div>
      ) : (
        <span
          className={cn(
            mono ? 'truncate font-mono text-[11px] text-fg-secondary' : 'truncate text-fg-secondary',
            valueClassName,
          )}
        >
          {value}
        </span>
      )}
    </div>
  );
}

export function StandaloneLayout({
  children,
  centered = true,
  showFooterBrand = false,
  className,
}: {
  children: ReactNode;
  centered?: boolean;
  showFooterBrand?: boolean;
  className?: string;
}) {
  return (
    <div
      className={cn(
        'grain relative min-h-screen px-4 sm:px-6',
        centered ? 'flex flex-col items-center justify-center py-12' : 'py-8 sm:py-12',
        className,
      )}
    >
      {centered ? (
        <div className="absolute right-4 top-4 flex items-center gap-2 sm:right-6 sm:top-6">
          <LanguageControl />
          <ThemeControl />
        </div>
      ) : (
        <div className="mx-auto mb-6 flex w-full max-w-6xl justify-end gap-2">
          <LanguageControl />
          <ThemeControl />
        </div>
      )}
      {children}
      {showFooterBrand ? (
        <div className="absolute bottom-4 left-1/2 flex -translate-x-1/2 items-center gap-2 text-[10px] uppercase tracking-[0.22em] text-fg-subtle">
          <LogoMark className="h-5 w-5 rounded-md" />
          Clavis
        </div>
      ) : null}
    </div>
  );
}

export function PageHeader({
  eyebrow,
  title,
  description,
  actions,
}: {
  eyebrow?: string;
  title: string;
  description?: string;
  actions?: ReactNode;
}) {
  return (
    <div className="mb-7 flex flex-col gap-4 sm:flex-row sm:items-end sm:justify-between">
      <div>
        {eyebrow ? (
          <div className="mb-2 font-mono text-[11px] font-semibold uppercase tracking-[0.16em] text-brass-400">
            {eyebrow}
          </div>
        ) : null}
        <h1 className="font-display text-3xl leading-[1.12] tracking-[-0.022em] text-fg-primary text-balance sm:text-[2.15rem]">
          {title}
        </h1>
        {description ? (
          <p className="mt-2 max-w-2xl text-sm leading-relaxed text-fg-muted text-pretty">
            {description}
          </p>
        ) : null}
      </div>
      {actions ? <div className="flex flex-wrap items-center gap-2">{actions}</div> : null}
    </div>
  );
}

export function Stat({
  label,
  value,
  hint,
  icon,
}: {
  label: string;
  value: ReactNode;
  hint?: string;
  icon?: ReactNode;
}) {
  return (
    <Card className="p-4">
      <div className="flex items-start justify-between gap-3">
        <div className="min-w-0">
          <div className="text-[11px] font-medium uppercase tracking-[0.16em] text-fg-subtle">
            {label}
          </div>
          <div className="mt-2 font-display text-3xl tracking-tight text-fg-primary tabular-nums">
            {typeof value === 'number' ? <AnimatedNumber value={value} /> : value}
          </div>
          {hint ? <div className="mt-1 text-xs text-fg-subtle">{hint}</div> : null}
        </div>
        {icon ? (
          <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg border border-edge-subtle bg-surface-subtle text-brass-300">
            {icon}
          </div>
        ) : null}
      </div>
    </Card>
  );
}
