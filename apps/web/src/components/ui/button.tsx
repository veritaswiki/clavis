import type { ButtonHTMLAttributes } from 'react';
import { useDelayedPending } from '../../lib/interaction-craft';
import { SpinnerIcon } from '../icons';

export function cn(...values: Array<string | false | null | undefined>): string {
  return values.filter(Boolean).join(' ');
}

export type ButtonVariant = 'primary' | 'secondary' | 'ghost' | 'danger' | 'quiet';
export type ButtonSize = 'sm' | 'md' | 'lg';

const buttonBase =
  'inline-flex shrink-0 cursor-pointer items-center justify-center gap-2 whitespace-nowrap rounded-lg font-medium transition-[background-color,border-color,color,transform,box-shadow,opacity] duration-150 ease-[var(--ease-snappy)] active:scale-[0.985] active:duration-[90ms] disabled:cursor-not-allowed disabled:opacity-55 disabled:active:scale-100 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-brass-300/60 focus-visible:ring-offset-2 focus-visible:ring-offset-surface-canvas';

const buttonVariants: Record<ButtonVariant, string> = {
  primary:
    'btn-primary-elevated bg-brass-300 text-on-accent hover:bg-brass-200 active:bg-brass-400 disabled:border disabled:border-edge disabled:bg-surface-subtle disabled:text-fg-muted disabled:opacity-100 disabled:shadow-none disabled:pointer-events-none',
  secondary:
    'border border-edge bg-surface-subtle text-fg-primary hover:border-edge-strong hover:bg-surface-hover',
  ghost: 'text-fg-secondary hover:bg-surface-hover hover:text-fg-primary',
  danger:
    'border border-coral-400/30 bg-coral-500/10 text-coral-300 hover:border-coral-400/45 hover:bg-coral-500/20 hover:text-coral-200',
  quiet: 'bg-surface-hover text-fg-secondary hover:bg-surface-active hover:text-fg-primary',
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
  const showSpinner = useDelayedPending(loading, 150);
  return (
    <button
      className={buttonClass(variant, size, className)}
      disabled={disabled || loading}
      aria-busy={loading || undefined}
      {...props}
    >
      {showSpinner ? <Spinner className="h-3.5 w-3.5 shrink-0" /> : null}
      {children}
    </button>
  );
}
