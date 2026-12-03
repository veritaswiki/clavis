import {
  useState,
  type InputHTMLAttributes,
  type ReactNode,
  type RefObject,
  type SelectHTMLAttributes,
  type TextareaHTMLAttributes,
} from 'react';
import { useI18n } from '../../lib/i18n';
import { ChevronDownIcon, EyeIcon, EyeOffIcon, SearchIcon, XIcon } from '../icons';
import { cn } from './button';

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

export function Checkbox({
  checked,
  onChange,
  label,
  hint,
  align = 'center',
  size = 'md',
  className,
  id,
  disabled,
  ...props
}: Omit<InputHTMLAttributes<HTMLInputElement>, 'type' | 'onChange' | 'size'> & {
  checked: boolean;
  onChange: (checked: boolean) => void;
  label: ReactNode;
  hint?: ReactNode;
  align?: 'center' | 'start';
  size?: 'sm' | 'md';
}) {
  return (
    <label
      htmlFor={id}
      className={cn(
        'flex cursor-pointer gap-2 text-xs text-mist-300',
        align === 'start' ? 'items-start' : 'items-center',
        disabled && 'cursor-not-allowed opacity-55',
        className,
      )}
    >
      <input
        id={id}
        type="checkbox"
        checked={checked}
        disabled={disabled}
        onChange={(event) => onChange(event.target.checked)}
        className={cn(
          'rounded border-white/20 bg-ink-950 accent-brass-300',
          size === 'sm' ? 'mt-0.5 h-3.5 w-3.5' : 'h-4 w-4',
        )}
        {...props}
      />
      <span>{label}</span>
      {hint ? <span className="text-[11px] text-mist-500">{hint}</span> : null}
    </label>
  );
}
