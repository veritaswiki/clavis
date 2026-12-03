import type { ButtonHTMLAttributes } from 'react';
import { SpinnerIcon } from '../icons';

export function cn(...values: Array<string | false | null | undefined>): string {
  return values.filter(Boolean).join(' ');
}

export type ButtonVariant = 'primary' | 'secondary' | 'ghost' | 'danger' | 'quiet';
export type ButtonSize = 'sm' | 'md' | 'lg';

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

export interface ButtonProps extends ButtonHTMLAttributes<HTMLButtonElement> {
  variant?: ButtonVariant;
  size?: ButtonSize;
  loading?: boolean;
}

function Spinner({ className }: { className?: string }) {
  return <SpinnerIcon className={cn('animate-spin', className)} />;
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
