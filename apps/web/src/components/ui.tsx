import {
  useState,
  type ButtonHTMLAttributes,
  type InputHTMLAttributes,
  type ReactNode,
  type RefObject,
  type SelectHTMLAttributes,
  type TextareaHTMLAttributes,
} from 'react';
import { formatCount } from '../lib/format';
import { useI18n } from '../lib/i18n';
import { useAnimatedNumber, useSlidingIndicator } from '../lib/motion';
import {
  ChevronDownIcon,
  EyeIcon,
  EyeOffIcon,
  KeyIcon,
  SearchIcon,
  SpinnerIcon,
  XIcon,
} from './icons';

export function cn(...values: Array<string | false | null | undefined>): string {
  return values.filter(Boolean).join(' ');
}

type ButtonVariant = 'primary' | 'secondary' | 'ghost' | 'danger' | 'quiet';
type ButtonSize = 'sm' | 'md' | 'lg';

const buttonBase =
  'inline-flex items-center justify-center gap-2 rounded-lg font-medium transition-[background-color,border-color,color,transform,box-shadow,opacity] duration-150 ease-[var(--ease-snappy)] active:scale-[0.975] active:duration-[90ms] disabled:cursor-not-allowed disabled:opacity-45 disabled:active:scale-100 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-brass-300/60 focus-visible:ring-offset-2 focus-visible:ring-offset-ink-950';

const buttonVariants: Record<ButtonVariant, string> = {
  primary:
    'bg-brass-300 text-ink-950 shadow-[0_1px_0_rgba(255,255,255,0.35)_inset,0_8px_24px_-12px_rgba(221,175,94,0.7)] hover:bg-brass-200 active:bg-brass-400',
  secondary:
    'border border-white/12 bg-white/[0.04] text-mist-100 hover:border-white/20 hover:bg-white/[0.075]',
  ghost: 'text-mist-300 hover:bg-white/[0.06] hover:text-white',
  danger:
    'border border-coral-400/30 bg-coral-500/10 text-coral-300 hover:bg-coral-500/20 hover:text-coral-200',
  quiet: 'bg-ink-800 text-mist-200 hover:bg-ink-700',
};

const buttonSizes: Record<ButtonSize, string> = {
  sm: 'h-8 px-3 text-xs',
  md: 'h-10 px-4 text-sm',
  lg: 'h-11 px-5 text-sm',
};

export function buttonClass(
  variant: ButtonVariant = 'primary',
  size: ButtonSize = 'md',
  className?: string,
): string {
  return cn(buttonBase, buttonVariants[variant], buttonSizes[size], className);
}

interface ButtonProps extends ButtonHTMLAttributes<HTMLButtonElement> {
  variant?: ButtonVariant;
  size?: ButtonSize;
  loading?: boolean;
}

export function Button({
  variant = 'primary',
  size = 'md',
  loading = false,
  className,
  children,
  disabled,
  ...props
}: ButtonProps) {
  return (
    <button
      className={buttonClass(variant, size, className)}
      disabled={disabled || loading}
      aria-busy={loading || undefined}
      {...props}
    >
      {loading ? <Spinner className="h-3.5 w-3.5 shrink-0" /> : null}
      {children}
    </button>
  );
}

export function Spinner({ className }: { className?: string }) {
  return <SpinnerIcon className={cn('animate-spin', className)} />;
}

export function Field({
  label,
  hint,
  error,
  htmlFor,
  children,
  className,
}: {
  label: string;
  hint?: ReactNode;
  error?: string | null;
  htmlFor?: string;
  children: ReactNode;
  className?: string;
}) {
  return (
    <div className={cn('space-y-1.5', className)}>
      <label htmlFor={htmlFor} className="block text-xs font-medium tracking-wide text-mist-300">
        {label}
      </label>
      {children}
      {error ? (
        <p key={error} className="animate-nudge text-xs text-coral-300" role="alert">
          {error}
        </p>
      ) : hint ? (
        <p className="text-xs leading-relaxed text-mist-500">{hint}</p>
      ) : null}
    </div>
  );
}

export function Input({ className, ...props }: InputHTMLAttributes<HTMLInputElement>) {
  return (
    <input
      className={cn(
        'h-10 w-full rounded-lg border border-white/10 bg-ink-925/80 px-3 text-sm text-mist-50 placeholder:text-mist-500 transition-[border-color,background-color,box-shadow] duration-150 ease-[var(--ease-apple)] focus:border-brass-300/50 focus:bg-ink-900 focus:outline-none focus:ring-2 focus:ring-brass-300/15',
        className,
      )}
      {...props}
    />
  );
}

export function PasswordInput({
  className,
  ...props
}: Omit<InputHTMLAttributes<HTMLInputElement>, 'type'>) {
  const { t } = useI18n();
  const [visible, setVisible] = useState(false);
  return (
    <div className="relative">
      <Input
        type={visible ? 'text' : 'password'}
        className={cn('pr-10', className)}
        {...props}
      />
      <button
        type="button"
        onClick={() => setVisible((v) => !v)}
        className="absolute right-1.5 top-1/2 flex h-7 w-7 -translate-y-1/2 items-center justify-center rounded-md text-mist-500 transition-[color,background-color,transform] duration-150 ease-[var(--ease-snappy)] hover:bg-white/[0.06] hover:text-mist-100 active:scale-90"
        aria-label={visible ? t('common.hideSecret') : t('common.showSecret')}
        aria-pressed={visible}
        tabIndex={-1}
      >
        <span className="relative h-4 w-4">
          <EyeIcon
            className={cn(
              'absolute inset-0 h-4 w-4 transition-[opacity,transform] duration-150 ease-[var(--ease-apple)]',
              visible ? 'scale-75 opacity-0' : 'scale-100 opacity-100',
            )}
          />
          <EyeOffIcon
            className={cn(
              'absolute inset-0 h-4 w-4 transition-[opacity,transform] duration-150 ease-[var(--ease-apple)]',
              visible ? 'scale-100 opacity-100' : 'scale-75 opacity-0',
            )}
          />
        </span>
      </button>
    </div>
  );
}

export function SearchInput({
  value,
  onChange,
  onClear,
  inputRef,
  shortcut,
  className,
  ...props
}: Omit<InputHTMLAttributes<HTMLInputElement>, 'value' | 'onChange'> & {
  value: string;
  onChange: (value: string) => void;
  onClear?: () => void;
  inputRef?: RefObject<HTMLInputElement | null>;
  shortcut?: string;
}) {
  const { t } = useI18n();
  return (
    <div className="relative flex-1">
      <SearchIcon className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-mist-500" />
      <input
        ref={inputRef}
        value={value}
        onChange={(event) => onChange(event.target.value)}
        onKeyDown={(event) => {
          if (event.key === 'Escape' && value) {
            event.preventDefault();
            onChange('');
            onClear?.();
          }
        }}
        className={cn(
          'h-10 w-full rounded-lg border border-transparent bg-transparent pl-9 pr-9 text-sm text-mist-50 placeholder:text-mist-500 transition-[border-color,background-color,box-shadow] duration-150 ease-[var(--ease-apple)] focus:border-brass-300/40 focus:bg-ink-925/60 focus:outline-none focus:ring-2 focus:ring-brass-300/15',
          className,
        )}
        {...props}
      />
      {shortcut ? (
        <kbd
          aria-hidden="true"
          className={cn(
            'pointer-events-none absolute right-2.5 top-1/2 hidden -translate-y-1/2 items-center justify-center rounded border border-white/10 bg-white/[0.04] px-1.5 py-0.5 font-mono text-[10px] leading-none text-mist-500 transition-[opacity,transform] duration-150 ease-[var(--ease-apple)] sm:inline-flex',
            value ? 'scale-90 opacity-0' : 'scale-100 opacity-100',
          )}
        >
          {shortcut}
        </kbd>
      ) : null}
      <button
        type="button"
        onClick={() => {
          onChange('');
          onClear?.();
        }}
        tabIndex={value ? 0 : -1}
        aria-label={t('common.clearSearch')}
        aria-hidden={!value}
        className={cn(
          'absolute right-2 top-1/2 flex h-6 w-6 -translate-y-1/2 items-center justify-center rounded-md text-mist-400 transition-[opacity,transform,background-color,color] duration-150 ease-[var(--ease-apple)] hover:bg-white/[0.08] hover:text-mist-100 active:scale-90',
          value ? 'pointer-events-auto scale-100 opacity-100' : 'pointer-events-none scale-75 opacity-0',
        )}
      >
        <XIcon className="h-3.5 w-3.5" />
      </button>
    </div>
  );
}

export function Textarea({ className, ...props }: TextareaHTMLAttributes<HTMLTextAreaElement>) {
  return (
    <textarea
      className={cn(
        'min-h-24 w-full rounded-lg border border-white/10 bg-ink-925/80 px-3 py-2 text-sm text-mist-50 placeholder:text-mist-500 transition-[border-color,background-color,box-shadow] duration-150 ease-[var(--ease-apple)] focus:border-brass-300/50 focus:bg-ink-900 focus:outline-none focus:ring-2 focus:ring-brass-300/15',
        className,
      )}
      {...props}
    />
  );
}

export function Select({ className, ...props }: SelectHTMLAttributes<HTMLSelectElement>) {
  return (
    <div className="relative">
      <select
        className={cn(
          'h-10 w-full cursor-pointer appearance-none rounded-lg border border-white/10 bg-ink-925/80 pl-3 pr-9 text-sm text-mist-50 transition-[border-color,background-color,box-shadow] duration-150 ease-[var(--ease-apple)] focus:border-brass-300/50 focus:bg-ink-900 focus:outline-none focus:ring-2 focus:ring-brass-300/15 disabled:cursor-not-allowed disabled:opacity-55',
          className,
        )}
        {...props}
      />
      <ChevronDownIcon className="pointer-events-none absolute right-2.5 top-1/2 h-4 w-4 -translate-y-1/2 text-mist-400" />
    </div>
  );
}

export function Card({
  children,
  className,
  as: Tag = 'div',
}: {
  children: ReactNode;
  className?: string;
  as?: 'div' | 'section' | 'article';
}) {
  return (
    <Tag
      className={cn(
        'rounded-2xl border border-white/[0.08] bg-ink-900/85 shadow-[0_24px_70px_-40px_rgba(0,0,0,0.9)]',
        className,
      )}
    >
      {children}
    </Tag>
  );
}

export type BadgeTone = 'neutral' | 'brass' | 'green' | 'red' | 'blue' | 'violet' | 'amber';

const badgeTones: Record<BadgeTone, string> = {
  neutral: 'border-white/10 bg-white/[0.04] text-mist-300',
  brass: 'border-brass-300/25 bg-brass-300/10 text-brass-200',
  green: 'border-mint-400/25 bg-mint-400/10 text-mint-300',
  red: 'border-coral-400/30 bg-coral-400/10 text-coral-300',
  blue: 'border-sky-400/25 bg-sky-400/10 text-sky-300',
  violet: 'border-violet-400/25 bg-violet-400/10 text-violet-300',
  amber: 'border-amber-400/25 bg-amber-400/10 text-amber-200',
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
  const { containerRef, registerItem, rect } = useSlidingIndicator(value);
  const itemRole = role === 'tablist' ? 'tab' : 'radio';

  const padClass =
    size === 'xs'
      ? 'px-2.5 py-1 text-[11px]'
      : size === 'md'
        ? 'px-3.5 py-2 text-xs sm:px-4 sm:text-sm'
        : 'px-2.5 py-1.5 text-xs';

  return (
    <div
      ref={containerRef}
      role={role}
      aria-label={ariaLabel}
      className={cn(
        'relative inline-flex max-w-full items-center gap-0.5 overflow-x-auto rounded-xl border border-white/[0.08] bg-ink-950/45 p-1 scrollbar-thin',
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
      {options.map((opt) => {
        const active = opt.value === value;
        return (
          <button
            key={opt.value}
            ref={registerItem(opt.value)}
            type="button"
            role={itemRole}
            aria-selected={role === 'tablist' ? active : undefined}
            aria-checked={role === 'radiogroup' ? active : undefined}
            onClick={() => onChange(opt.value)}
            className={cn(
              'relative z-10 inline-flex shrink-0 items-center justify-center gap-1.5 whitespace-nowrap rounded-lg font-medium transition-colors duration-150 ease-[var(--ease-apple)] active:scale-[0.98]',
              fullWidth && 'flex-1 sm:flex-initial',
              padClass,
              active ? 'text-mist-50' : 'text-mist-400 hover:text-mist-100',
            )}
          >
            <span>{opt.label}</span>
            {typeof opt.count === 'number' ? (
              <span
                className={cn(
                  'rounded-full px-1.5 py-0.5 font-mono text-[10px] leading-none tabular-nums transition-colors duration-150',
                  active ? 'bg-brass-300/20 text-brass-200' : 'bg-white/[0.05] text-mist-500',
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
    brass: 'bg-gradient-to-r from-brass-500 to-brass-300',
    green: 'bg-mint-400',
    amber: 'bg-amber-400',
    red: 'bg-coral-400',
  }[tone];

  return (
    <div className={cn('h-1.5 w-full overflow-hidden rounded-full bg-white/[0.07]', className)}>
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
  format = formatCount,
}: {
  value: number;
  format?: (n: number) => string;
}) {
  const animated = useAnimatedNumber(value);
  return <span className="tabular-nums">{format(animated)}</span>;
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
        'animate-panel-swap flex flex-col items-center justify-center rounded-2xl border border-dashed border-white/10 bg-white/[0.015] px-6 py-14 text-center',
        className,
      )}
    >
      <div className="mb-4 flex h-12 w-12 items-center justify-center rounded-2xl border border-brass-300/20 bg-brass-300/[0.07] text-brass-300">
        {icon ?? <KeyIcon className="h-5 w-5" />}
      </div>
      <h3 className="font-display text-xl text-mist-100">{title}</h3>
      <p className="mt-2 max-w-sm text-sm leading-relaxed text-mist-400">{description}</p>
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
    info: 'border-sky-400/20 bg-sky-400/[0.06] text-sky-200',
    warning: 'border-amber-400/25 bg-amber-400/[0.07] text-amber-100',
    danger: 'border-coral-400/25 bg-coral-400/[0.07] text-coral-200 animate-nudge',
    success: 'border-mint-400/25 bg-mint-400/[0.06] text-mint-200',
  }[tone];
  return (
    <div className={cn('rounded-xl border px-4 py-3 text-sm leading-relaxed', styles, className)}>
      {title ? <div className="mb-1 font-medium">{title}</div> : null}
      {children}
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
          <div className="mb-2 text-[11px] font-semibold uppercase tracking-[0.2em] text-brass-400">
            {eyebrow}
          </div>
        ) : null}
        <h1 className="font-display text-3xl leading-tight text-mist-50 sm:text-[2.15rem]">
          {title}
        </h1>
        {description ? (
          <p className="mt-2 max-w-2xl text-sm leading-relaxed text-mist-400">{description}</p>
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
          <div className="text-[11px] font-medium uppercase tracking-[0.16em] text-mist-500">
            {label}
          </div>
          <div className="mt-2 font-display text-3xl text-mist-50 tabular-nums">
            {typeof value === 'number' ? <AnimatedNumber value={value} /> : value}
          </div>
          {hint ? <div className="mt-1 text-xs text-mist-500">{hint}</div> : null}
        </div>
        {icon ? (
          <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg border border-white/[0.07] bg-white/[0.03] text-brass-300">
            {icon}
          </div>
        ) : null}
      </div>
    </Card>
  );
}

export function Skeleton({ className }: { className?: string }) {
  return <div className={cn('animate-shimmer rounded-lg', className)} />;
}
