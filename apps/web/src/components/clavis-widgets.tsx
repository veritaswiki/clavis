import { useEffect, useRef, useState } from 'react';
import { passwordStrength, type MxCheck, type TrustLevel } from '@clavis/shared';
import {
  copyText,
  monogram,
  scheduleClipboardClear,
  statusLabel,
  trustLabel,
} from '../lib/format';
import { useI18n } from '../lib/i18n';
import { useTheme } from '../lib/theme';
import { useToast } from '../lib/toast';
import {
  CheckIcon,
  CopyIcon,
  KeyIcon,
  MonitorIcon,
  MoonIcon,
  ShieldAlertIcon,
  ShieldIcon,
  SparkIcon,
  SunIcon,
} from './icons';
import { Badge, Callout, buttonClass, cn, type BadgeTone } from './ui';

export function StatusPill({ status }: { status: string }) {
  const { locale } = useI18n();
  const tone: BadgeTone = status === 'active' ? 'green' : status === 'paused' ? 'amber' : 'red';
  return (
    <Badge tone={tone}>
      <span
        className={cn(
          'h-1.5 w-1.5 rounded-full transition-colors duration-200',
          status === 'active' ? 'bg-mint-400' : status === 'paused' ? 'bg-amber-300' : 'bg-coral-400',
        )}
      />
      {statusLabel(status, locale)}
    </Badge>
  );
}

export function TrustBadge({ trust }: { trust: TrustLevel }) {
  const { locale } = useI18n();
  const tone: BadgeTone =
    trust === 'verified'
      ? 'green'
      : trust === 'dkim_only'
        ? 'amber'
        : trust === 'unverified'
          ? 'red'
          : 'neutral';
  return (
    <Badge tone={tone}>
      {trust === 'verified' ? (
        <ShieldIcon className="h-3 w-3" />
      ) : trust === 'untrusted' ? (
        <ShieldAlertIcon className="h-3 w-3" />
      ) : null}
      {trustLabel(trust, locale)}
    </Badge>
  );
}

export function AuthBadge({ method, verdict }: { method: string; verdict: string }) {
  const pass = verdict === 'pass';
  const hardFail = verdict === 'fail' || verdict === 'softfail' || verdict === 'permerror';
  return (
    <span
      className={cn(
        'inline-flex items-center gap-1.5 rounded-md border px-1.5 py-0.5 font-mono text-[10px] uppercase tracking-wide',
        pass
          ? 'border-mint-400/25 bg-mint-400/10 text-mint-300'
          : hardFail
            ? 'border-coral-400/25 bg-coral-400/10 text-coral-300'
            : 'border-white/10 bg-white/[0.03] text-mist-400',
      )}
      title={`${method.toUpperCase()}: ${verdict}`}
    >
      {method}
      <span className="opacity-70">{verdict}</span>
    </span>
  );
}

export function CopyButton({
  value,
  label,
  copiedLabel,
  toastLabel,
  sensitive = false,
  variant = 'inline',
  className,
  onCopied,
}: {
  value: string;
  label?: string;
  copiedLabel?: string;
  toastLabel?: string;
  sensitive?: boolean;
  variant?: 'inline' | 'secondary' | 'ghost';
  className?: string;
  onCopied?: () => void;
}) {
  const { t } = useI18n();
  const resolvedLabel = label ?? t('common.copy');
  const resolvedCopiedLabel = copiedLabel ?? t('common.copied');
  const [copied, setCopied] = useState(false);
  const timerRef = useRef<number | null>(null);
  const toast = useToast();

  useEffect(() => {
    return () => {
      if (timerRef.current !== null) window.clearTimeout(timerRef.current);
    };
  }, []);

  const surfaceClass =
    variant === 'secondary'
      ? buttonClass('secondary', 'sm', className)
      : variant === 'ghost'
        ? buttonClass('ghost', 'sm', className)
        : cn(
            'inline-flex items-center gap-1.5 rounded-md px-2 py-1 text-xs text-mist-400 transition-[background-color,color,transform] duration-150 ease-[var(--ease-snappy)] hover:bg-white/[0.06] hover:text-white active:scale-[0.96]',
            className,
          );

  return (
    <button
      type="button"
      className={cn(surfaceClass, copied && 'text-mint-300')}
      onClick={async (event) => {
        event.stopPropagation();
        try {
          await copyText(value);
          if (sensitive) scheduleClipboardClear();
          setCopied(true);
          const cleanSubject = toastLabel
            ? t('common.subjectCopied', { subject: toastLabel })
            : label && label !== t('common.copy')
              ? t('common.subjectCopied', { subject: label.replace(/^Copy\s+/i, '') })
              : t('common.copiedToClipboard');
          toast.push(
            sensitive ? t('common.clearsIn30s', { message: cleanSubject }) : cleanSubject,
            'success',
          );
          onCopied?.();
          if (timerRef.current !== null) window.clearTimeout(timerRef.current);
          timerRef.current = window.setTimeout(() => {
            setCopied(false);
            timerRef.current = null;
          }, 1600);
        } catch {
          toast.push(t('common.clipboardError'), 'error');
        }
      }}
      aria-label={resolvedLabel}
    >
      <span className="relative h-3.5 w-3.5 shrink-0">
        <CopyIcon
          className={cn(
            'absolute inset-0 h-3.5 w-3.5 transition-[opacity,transform] duration-150 ease-[var(--ease-apple)]',
            copied ? 'scale-75 opacity-0' : 'scale-100 opacity-100',
          )}
        />
        <CheckIcon
          className={cn(
            'absolute inset-0 h-3.5 w-3.5 text-mint-400 transition-[opacity,transform] duration-180 ease-[var(--ease-spring)]',
            copied ? 'animate-check-draw scale-100 opacity-100' : 'scale-75 opacity-0',
          )}
        />
      </span>
      <span className="whitespace-nowrap">{copied ? resolvedCopiedLabel : resolvedLabel}</span>
    </button>
  );
}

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
            className="h-1 flex-1 overflow-hidden rounded-full bg-white/[0.08]"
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
      <div className="flex items-center justify-between gap-2 text-[11px]">
        <span className="text-mist-500">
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

/**
 * Unified 3-state appearance control (System / Light / Dark) used identically
 * across desktop sidebar, mobile header, mobile drawer, and standalone auth pages.
 */
export function ThemeControl({
  compact = false,
  className,
}: {
  compact?: boolean;
  className?: string;
}) {
  const { t } = useI18n();
  const { theme, preference, cycleTheme } = useTheme();
  const prefLabel =
    preference === 'system'
      ? t('theme.system')
      : preference === 'light'
        ? t('theme.light')
        : t('theme.dark');
  const nextLabel =
    preference === 'system'
      ? t('theme.light')
      : preference === 'light'
        ? t('theme.dark')
        : t('theme.system');
  const resolvedThemeLabel = theme === 'light' ? t('theme.light') : t('theme.dark');

  return (
    <button
      type="button"
      onClick={cycleTheme}
      className={cn(
        'interactive-lift inline-flex items-center gap-1.5 rounded-lg border border-white/10 bg-white/[0.03] text-xs font-medium text-mist-300 hover:border-white/20 hover:text-mist-50',
        compact ? 'h-8 px-2' : 'h-8 px-2.5 text-[11px]',
        className,
      )}
      aria-label={t('theme.ariaLabel', { current: prefLabel, next: nextLabel })}
      title={t('theme.title', { current: prefLabel, next: nextLabel })}
    >
      <span className="relative h-3.5 w-3.5 shrink-0">
        <MonitorIcon
          className={cn(
            'absolute inset-0 h-3.5 w-3.5 text-brass-300 transition-[opacity,transform] duration-200 ease-[var(--ease-spring)]',
            preference === 'system'
              ? 'rotate-0 scale-100 opacity-100'
              : '-rotate-45 scale-75 opacity-0',
          )}
        />
        <SunIcon
          className={cn(
            'absolute inset-0 h-3.5 w-3.5 text-brass-300 transition-[opacity,transform] duration-200 ease-[var(--ease-spring)]',
            preference === 'light'
              ? 'rotate-0 scale-100 opacity-100'
              : 'rotate-45 scale-75 opacity-0',
          )}
        />
        <MoonIcon
          className={cn(
            'absolute inset-0 h-3.5 w-3.5 text-brass-300 transition-[opacity,transform] duration-200 ease-[var(--ease-spring)]',
            preference === 'dark'
              ? 'rotate-0 scale-100 opacity-100'
              : '-rotate-45 scale-75 opacity-0',
          )}
        />
      </span>
      {!compact ? (
        <span>
          {preference === 'system'
            ? t('theme.autoResolved', { theme: resolvedThemeLabel })
            : prefLabel}
        </span>
      ) : (
        <span className="text-[10px]">
          {preference === 'system' ? t('theme.auto') : prefLabel}
        </span>
      )}
    </button>
  );
}

/** Shared Cloudflare Email Routing MX verification feedback used in Setup and Settings. */
export function MxCheckCallout({
  mx,
  showChecklist = false,
  className,
}: {
  mx: MxCheck;
  showChecklist?: boolean;
  className?: string;
}) {
  const { t } = useI18n();
  return (
    <div className={cn('animate-panel-swap space-y-3', className)}>
      <Callout
        tone={mx.cloudflare ? 'success' : 'warning'}
        title={
          mx.cloudflare
            ? t('mx.detectedTitle')
            : showChecklist
              ? t('mx.notReadyTitle')
              : t('mx.notVerifiedTitle')
        }
      >
        {mx.cloudflare ? t('mx.detectedBody') : mx.error ?? t('mx.defaultError')}
        {mx.records.length > 0 ? (
          <div className="mt-2 flex flex-wrap gap-1.5">
            {mx.records.map((record) => (
              <code
                key={record}
                className="rounded border border-white/10 bg-black/20 px-1.5 py-0.5 font-mono text-[10px]"
              >
                {record}
              </code>
            ))}
          </div>
        ) : null}
      </Callout>
      {mx.sendingDkim ? (
        <Callout
          tone={mx.sendingDkim.configured ? 'success' : 'info'}
          title={
            mx.sendingDkim.configured ? t('mx.dkimReadyTitle') : t('mx.dkimPendingTitle')
          }
        >
          {mx.sendingDkim.configured
            ? t('mx.dkimReadyBody', { recordName: mx.sendingDkim.recordName })
            : t('mx.dkimPendingBody', { recordName: mx.sendingDkim.recordName })}
          {mx.sendingDkim.records.length > 0 ? (
            <div className="mt-2 flex flex-wrap gap-1.5">
              {mx.sendingDkim.records.map((record) => (
                <code
                  key={record}
                  className="max-w-full truncate rounded border border-white/10 bg-black/20 px-1.5 py-0.5 font-mono text-[10px]"
                >
                  {record}
                </code>
              ))}
            </div>
          ) : null}
        </Callout>
      ) : null}
      {showChecklist && !mx.cloudflare ? (
        <div className="rounded-xl border border-white/[0.07] bg-white/[0.02] p-4 text-xs leading-relaxed text-mist-400">
          <div className="mb-2 flex items-center gap-2 font-medium text-mist-200">
            <SparkIcon className="h-3.5 w-3.5 text-brass-300" />
            {t('mx.checklistTitle')}
          </div>
          <ol className="list-decimal space-y-1 pl-4">
            <li>{t('mx.step1')}</li>
            <li>{t('mx.step2')}</li>
            <li>{t('mx.step3')}</li>
            <li>{t('mx.step4')}</li>
          </ol>
        </div>
      ) : null}
    </div>
  );
}

export function Avatar({ name, className }: { name: string; className?: string }) {
  return (
    <div
      className={cn(
        'flex h-10 w-10 shrink-0 items-center justify-center rounded-xl border border-brass-300/20 bg-gradient-to-br from-brass-300/20 to-brass-500/[0.04] font-mono text-xs font-semibold text-brass-200',
        className,
      )}
      aria-hidden="true"
    >
      {monogram(name)}
    </div>
  );
}

export function LogoMark({ className }: { className?: string }) {
  return (
    <div
      className={cn(
        'flex h-9 w-9 items-center justify-center rounded-xl border border-brass-300/30 bg-gradient-to-br from-brass-200/25 via-brass-300/10 to-transparent text-brass-200 shadow-[0_0_30px_-12px_rgba(221,175,94,0.6)]',
        className,
      )}
    >
      <KeyIcon className="h-[18px] w-[18px]" strokeWidth={1.9} />
    </div>
  );
}

export function Wordmark({ compact = false }: { compact?: boolean }) {
  const { t } = useI18n();
  return (
    <div className="flex items-center gap-2.5">
      <LogoMark />
      <div>
        <div className="font-display text-[22px] leading-none tracking-[0.04em] text-mist-50">
          Clavis
        </div>
        {!compact ? (
          <div className="mt-1 text-[9px] font-medium uppercase tracking-[0.28em] text-mist-500">
            {t('brand.tagline')}
          </div>
        ) : null}
      </div>
    </div>
  );
}
