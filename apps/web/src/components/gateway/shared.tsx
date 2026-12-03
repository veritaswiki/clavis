import type {
  ApiPermissionTier,
  GatewayToolName,
  MailPermissionTier,
  TranslationParams,
} from '@clavis/shared';
import type { WebTranslationKey } from '../../i18n';
import { useI18n } from '../../lib/i18n';
import { cn } from '../ui';

type TranslateFn = (key: WebTranslationKey, params?: TranslationParams) => string;

export function getApiTiers(t: TranslateFn): { value: ApiPermissionTier; label: string }[] {
  return [
    { value: 'off', label: t('gw.tier.off') },
    { value: 'read', label: t('gw.tier.read') },
    { value: 'confirm', label: t('gw.tier.confirm') },
    { value: 'full', label: t('gw.tier.full') },
  ];
}

export function getMailTiers(t: TranslateFn): { value: MailPermissionTier; label: string }[] {
  return [
    { value: 'off', label: t('gw.mailTier.off') },
    { value: 'read', label: t('gw.mailTier.read') },
    { value: 'draft', label: t('gw.mailTier.draft') },
    { value: 'manage', label: t('gw.mailTier.manage') },
    { value: 'read_write', label: t('gw.mailTier.read_write') },
  ];
}

export function getApiTierLabel(tier: string, t: TranslateFn): string {
  switch (tier) {
    case 'off':
      return t('gw.tier.off');
    case 'read':
      return t('gw.tier.read');
    case 'confirm':
      return t('gw.tier.confirm');
    case 'full':
      return t('gw.tier.full');
    default:
      return tier;
  }
}

const TOOL_LABEL_KEYS: Record<GatewayToolName, WebTranslationKey> = {
  'http.get': 'gw.tool.http.get',
  'http.post': 'gw.tool.http.post',
  'http.write': 'gw.tool.http.write',
  'credential.probe': 'gw.tool.credential.probe',
  'jit.lease': 'gw.tool.jit.lease',
  'mail.read': 'gw.tool.mail.read',
  'mail.draft': 'gw.tool.mail.draft',
  'mail.manage': 'gw.tool.mail.manage',
};

export function getGatewayToolLabel(tool: GatewayToolName, t: TranslateFn): string {
  return t(TOOL_LABEL_KEYS[tool]);
}

const GATEWAY_STATUS_KEYS: Record<string, WebTranslationKey> = {
  connected: 'gw.status.connected',
  not_connected: 'gw.status.not_connected',
  expired: 'gw.status.expired',
  killed: 'gw.status.killed',
  worked: 'gw.status.worked',
  refused: 'gw.status.refused',
  pending_approval: 'gw.status.pending_approval',
};

export function ruleCompositeKey(r: {
  agentId: string;
  targetKind: string;
  targetPattern: string;
  connectorFamily: string;
}): string {
  return `${r.agentId}|${r.targetKind}|${r.targetPattern}|${r.connectorFamily}`;
}

export function formatStatusLabel(raw: string, t?: TranslateFn): string {
  const key = GATEWAY_STATUS_KEYS[raw];
  if (key && t) return t(key);
  const spaced = raw.replace(/_/g, ' ');
  return spaced.charAt(0).toUpperCase() + spaced.slice(1);
}

export function PermissionRow<T extends string>({
  title,
  subtitle,
  tiers,
  currentTier,
  effectiveTier,
  allowJitLease,
  disabled,
  onSelectTier,
  onToggleJit,
  onReset,
}: {
  title: string;
  subtitle: string;
  tiers: { value: T; label: string }[];
  currentTier: string | null;
  effectiveTier?: string | null;
  allowJitLease?: boolean;
  disabled?: boolean;
  onSelectTier: (tier: T) => void;
  onToggleJit?: (allow: boolean) => void;
  onReset?: () => void;
}) {
  const { t } = useI18n();
  const activeOrEffective = currentTier ?? effectiveTier ?? null;
  const isInherited = currentTier === null && effectiveTier != null;
  // Only show JIT lease toggle when the effective tier actually allows JIT (confirm or full)
  const showJit =
    Boolean(onToggleJit) &&
    !disabled &&
    (activeOrEffective === 'confirm' || activeOrEffective === 'full');

  return (
    <div
      className={cn(
        'flex flex-col gap-2.5 rounded-xl border border-edge bg-surface-subtle p-3.5 2xl:flex-row 2xl:items-center 2xl:justify-between',
        disabled && 'opacity-50',
      )}
    >
      <div className="min-w-0 flex-1">
        <div className="truncate text-sm font-medium text-fg-primary">{title}</div>
        <div className="text-xs leading-relaxed text-fg-subtle">{subtitle}</div>
      </div>
      <div className="flex shrink-0 flex-wrap items-center gap-1.5">
        <div className="inline-flex flex-wrap rounded-lg border border-edge bg-surface-sunken p-0.5">
          {tiers.map((tierOpt) => {
            const explicitActive = currentTier === tierOpt.value;
            const inheritedActive = isInherited && effectiveTier === tierOpt.value;
            return (
              <button
                key={tierOpt.value}
                type="button"
                disabled={disabled}
                onClick={() => onSelectTier(tierOpt.value)}
                className={cn(
                  'whitespace-nowrap rounded-md px-2.5 py-1 text-[11px] font-medium transition-[background-color,color,border-color,transform] duration-150 ease-[var(--ease-snappy)] active:scale-[0.96]',
                  explicitActive
                    ? tierOpt.value === 'off'
                      ? 'bg-coral-500/20 text-coral-200'
                      : tierOpt.value === 'confirm'
                        ? 'bg-brass-300/25 text-brass-200'
                        : 'bg-mint-400/20 text-mint-300'
                    : inheritedActive
                      ? tierOpt.value === 'off'
                        ? 'border border-dashed border-coral-400/35 bg-coral-500/8 text-coral-300/90'
                        : tierOpt.value === 'confirm'
                          ? 'border border-dashed border-brass-300/40 bg-brass-300/10 text-brass-200/90'
                          : 'border border-dashed border-mint-400/35 bg-mint-400/10 text-mint-300/90'
                      : 'text-fg-muted hover:text-fg-primary',
                )}
                title={
                  inheritedActive
                    ? t('gw.perm.inheritedTitle', { tier: tierOpt.label })
                    : undefined
                }
              >
                {tierOpt.label}
              </button>
            );
          })}
        </div>
        {showJit && onToggleJit ? (
          <button
            type="button"
            onClick={() => onToggleJit(!allowJitLease)}
            title={t('gw.perm.jitTitle')}
            className={cn(
              'animate-pop whitespace-nowrap rounded-lg border px-2 py-1 text-[11px] font-medium transition-[background-color,border-color,color,transform] duration-150 active:scale-95',
              allowJitLease
                ? 'border-violet-400/40 bg-violet-400/15 text-violet-300'
                : 'border-edge bg-surface-subtle text-fg-muted hover:text-fg-primary',
            )}
          >
            {allowJitLease ? t('gw.perm.jitOn') : t('gw.perm.jitOff')}
          </button>
        ) : null}
        {onReset ? (
          <button
            type="button"
            disabled={disabled}
            onClick={onReset}
            title={t('gw.perm.resetTitle')}
            className="whitespace-nowrap rounded-lg border border-edge bg-surface-subtle px-2 py-1 text-[11px] font-medium text-fg-muted transition-[border-color,color,transform] duration-150 hover:border-edge-strong hover:text-fg-primary active:scale-95"
          >
            {t('gw.perm.reset')}
          </button>
        ) : null}
      </div>
    </div>
  );
}
