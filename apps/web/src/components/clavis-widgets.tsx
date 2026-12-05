import type { MxCheck, TrustLevel } from '@clavis/shared/types';
import { monogram, statusLabel, trustLabel } from '../lib/format';
import { useI18n } from '../lib/i18n';
import { useImpactFrame } from '../lib/interaction-craft';
import { useTheme, type ThemePreference } from '../lib/theme';
import { useCopyFeedback } from '../lib/use-copy-feedback';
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
import { buttonClass, cn } from './ui/button';
import { Badge, Callout, SegmentedControl, type BadgeTone } from './ui/feedback';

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
            : 'border-edge bg-surface-subtle text-fg-muted',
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
  const { copied, copy } = useCopyFeedback(1600);
  const impact = useImpactFrame(110);

  const surfaceClass =
    variant === 'secondary'
      ? buttonClass('secondary', 'sm', className)
      : variant === 'ghost'
        ? buttonClass('ghost', 'sm', className)
        : cn(
            'inline-flex cursor-pointer items-center gap-1.5 rounded-md px-2 py-1 text-xs text-fg-muted transition-[background-color,color,transform] duration-150 ease-[var(--ease-snappy)] hover:bg-surface-hover hover:text-fg-primary active:scale-[0.96]',
            className,
          );

  return (
    <button
      type="button"
      {...impact.dataAttr}
      className={cn(surfaceClass, copied && 'text-mint-300', impact.className)}
      onClick={(event) => {
        event.stopPropagation();
        const cleanSubject = toastLabel
          ? t('common.subjectCopied', { subject: toastLabel })
          : label && label !== t('common.copy')
            ? t('common.subjectCopied', { subject: label.replace(/^Copy\s+/i, '') })
            : t('common.copiedToClipboard');
        void copy(value, {
          sensitive,
          toastMessage: sensitive
            ? t('common.clearsIn30s', { message: cleanSubject })
            : cleanSubject,
          onCopied: () => {
            impact.trigger();
            onCopied?.();
          },
        });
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

/**
 * Unified 4-state appearance control (System / Light / Dark / Gemini Neon) used
 * identically across desktop sidebar, mobile header, mobile drawer, and standalone pages.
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
        : preference === 'gemini-neon'
          ? t('theme.geminiNeon')
          : t('theme.dark');
  const nextLabel =
    preference === 'system'
      ? t('theme.light')
      : preference === 'light'
        ? t('theme.dark')
        : preference === 'dark'
          ? t('theme.geminiNeon')
          : t('theme.system');
  const resolvedThemeLabel =
    theme === 'light'
      ? t('theme.light')
      : theme === 'gemini-neon'
        ? t('theme.geminiNeon')
        : t('theme.dark');

  return (
    <button
      type="button"
      onClick={cycleTheme}
      className={cn(
        'interactive-lift inline-flex cursor-pointer items-center gap-1.5 rounded-lg border border-edge bg-surface-subtle text-xs font-medium text-fg-secondary hover:border-edge-strong hover:text-fg-primary',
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
        <SparkIcon
          className={cn(
            'absolute inset-0 h-3.5 w-3.5 text-brass-300 transition-[opacity,transform] duration-200 ease-[var(--ease-spring)]',
            preference === 'gemini-neon'
              ? 'rotate-0 scale-100 opacity-100'
              : 'rotate-45 scale-75 opacity-0',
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

/** Direct 4-option segmented theme picker for Settings (System / Light / Dark / Gemini Neon). */
export function ThemeSelector({ className }: { className?: string }) {
  const { t } = useI18n();
  const { preference, setPreference } = useTheme();
  const options: Array<{ value: ThemePreference; label: string }> = [
    { value: 'system', label: t('theme.auto') },
    { value: 'light', label: t('theme.light') },
    { value: 'dark', label: t('theme.dark') },
    { value: 'gemini-neon', label: t('theme.geminiNeon') },
  ];
  return (
    <SegmentedControl
      options={options}
      value={preference}
      onChange={setPreference}
      ariaLabel={t('theme.selectorAria')}
      role="radiogroup"
      size="xs"
      fullWidth
      className={className}
    />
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
                className="rounded border border-edge bg-surface-sunken px-1.5 py-0.5 font-mono text-[10px]"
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
                  className="max-w-full truncate rounded border border-edge bg-surface-sunken px-1.5 py-0.5 font-mono text-[10px]"
                >
                  {record}
                </code>
              ))}
            </div>
          ) : null}
        </Callout>
      ) : null}
      {showChecklist && !mx.cloudflare ? (
        <div className="rounded-xl border border-edge-subtle bg-surface-subtle p-4 text-xs leading-relaxed text-fg-muted">
          <div className="mb-2 flex items-center gap-2 font-medium text-fg-primary">
            <ShieldIcon className="h-3.5 w-3.5 text-brass-300" />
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
        'flex h-10 w-10 shrink-0 items-center justify-center rounded-xl border border-edge-accent bg-surface-subtle font-mono text-xs font-semibold text-brass-200',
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
        'flex h-9 w-9 items-center justify-center rounded-xl border border-edge-accent bg-surface-subtle text-brass-300',
        className,
      )}
    >
      <KeyIcon className="h-[18px] w-[18px]" strokeWidth={1.85} />
    </div>
  );
}

export function Wordmark({ compact = false }: { compact?: boolean }) {
  const { t } = useI18n();
  return (
    <div className="flex items-center gap-2.5">
      <LogoMark />
      <div>
        <div className="font-display text-[22px] leading-none tracking-[0.04em] text-fg-primary">
          Clavis
        </div>
        {!compact ? (
          <div className="mt-1 text-[9px] font-medium uppercase tracking-[0.28em] text-fg-subtle">
            {t('brand.tagline')}
          </div>
        ) : null}
      </div>
    </div>
  );
}
