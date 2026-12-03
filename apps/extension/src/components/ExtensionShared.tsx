import type { FormEvent, ReactNode } from 'react';
import {
  LOCALE_LABELS,
  SUPPORTED_LOCALES,
  type Locale,
  type LocalePreference,
  type TranslationParams,
} from '@clavis/shared/i18n';
import { DEFAULT_VAULT_AUTO_LOCK_MINUTES } from '@clavis/shared/types';
import { resolveExtensionLocale, type ExtensionTranslationKey } from '../i18n/index';
import type { ExtensionStatus } from '../lib/messages';
import { ChromeIcon, GlobeIcon, KeyIcon, LockIcon, UnlockIcon, VaultIcon } from './Icons';

export type ExtT = (key: ExtensionTranslationKey, params?: TranslationParams) => string;

export function BrandHeader({
  iconSize = 17,
  tagline,
  right,
}: {
  iconSize?: number;
  tagline: string;
  right: ReactNode;
}) {
  return (
    <div className="row-between">
      <div className="brand">
        <div className="mark">
          <KeyIcon width={iconSize} height={iconSize} />
        </div>
        <div>
          <div className="wordmark">Clavis</div>
          <div className="tagline">{tagline}</div>
        </div>
      </div>
      <div className="row">{right}</div>
    </div>
  );
}

export function LanguageSelect({
  value,
  disabled,
  compact = false,
  t,
  onChange,
}: {
  value: LocalePreference;
  disabled?: boolean;
  compact?: boolean;
  t: ExtT;
  onChange: (next: LocalePreference) => void;
}) {
  const autoLocale: Locale = resolveExtensionLocale('auto');
  const autoLabel = t('common.languageAuto', { detected: LOCALE_LABELS[autoLocale] });

  if (compact) {
    return (
      <label className="row" style={{ gap: 4 }}>
        <GlobeIcon width={12} height={12} style={{ color: 'var(--mist-400)' }} />
        <select
          className="input"
          aria-label={t('common.language')}
          value={value}
          disabled={disabled}
          onChange={(event) => onChange(event.target.value as LocalePreference)}
          style={{
            height: 26,
            width: 'auto',
            padding: '0 6px',
            fontSize: 11,
            borderRadius: 7,
          }}
        >
          <option value="auto">{autoLabel}</option>
          {SUPPORTED_LOCALES.map((loc) => (
            <option key={loc} value={loc}>
              {LOCALE_LABELS[loc]}
            </option>
          ))}
        </select>
      </label>
    );
  }

  return (
    <div className="card">
      <div className="row-between" style={{ gap: 12 }}>
        <div className="row">
          <GlobeIcon width={15} height={15} style={{ color: 'var(--brass-300)' }} />
          <div>
            <div className="small" style={{ color: 'var(--mist-100)' }}>
              {t('common.language')}
            </div>
            <div className="tiny faint">{t('options.languageDesc')}</div>
          </div>
        </div>
        <select
          className="input"
          aria-label={t('common.language')}
          value={value}
          disabled={disabled}
          onChange={(event) => onChange(event.target.value as LocalePreference)}
          style={{ width: 170, height: 32, fontSize: 12 }}
        >
          <option value="auto">{autoLabel}</option>
          {SUPPORTED_LOCALES.map((loc) => (
            <option key={loc} value={loc}>
              {LOCALE_LABELS[loc]}
            </option>
          ))}
        </select>
      </div>
    </div>
  );
}

export function PairForm({
  apiBaseUrl,
  code,
  label,
  busy,
  submitLabel,
  fullWidthButton = false,
  showUrlHint = false,
  subtitle,
  t,
  onSmartPairInput,
  onLabelChange,
  onSubmit,
}: {
  apiBaseUrl: string;
  code: string;
  label: string;
  busy: boolean;
  submitLabel: string;
  fullWidthButton?: boolean;
  showUrlHint?: boolean;
  subtitle: string;
  t: ExtT;
  onSmartPairInput: (value: string, field: 'url' | 'code') => void;
  onLabelChange: (value: string) => void;
  onSubmit: (event: FormEvent) => void;
}) {
  return (
    <div className="card">
      <div className="card-title">{t('pair.title')}</div>
      <div className="card-sub">{subtitle}</div>
      <form className="stack" style={{ marginTop: 12 }} onSubmit={onSubmit}>
        <label className="field">
          <span className="label">{t('pair.workerUrl')}</span>
          <input
            className="input"
            value={apiBaseUrl}
            onChange={(event) => onSmartPairInput(event.target.value, 'url')}
            placeholder="https://clavis.example.workers.dev"
            autoComplete="off"
            required
          />
          {showUrlHint ? <span className="hint">{t('pair.workerUrlHint')}</span> : null}
        </label>
        <label className="field">
          <span className="label">{t('pair.code')}</span>
          <input
            className="input mono"
            value={code}
            onChange={(event) => onSmartPairInput(event.target.value, 'code')}
            placeholder="ABCD-EFGH"
            autoComplete="one-time-code"
            required
          />
        </label>
        <label className="field">
          <span className="label">{t('pair.deviceLabel')}</span>
          <input
            className="input"
            value={label}
            onChange={(event) => onLabelChange(event.target.value)}
            placeholder={t('pair.devicePlaceholder')}
          />
        </label>
        <button
          className={`btn btn-primary${fullWidthButton ? ' btn-block' : ''}`}
          type="submit"
          disabled={busy}
        >
          {busy ? <span className="spinner" /> : <ChromeIcon width={14} height={14} />}
          {submitLabel}
        </button>
      </form>
    </div>
  );
}

/**
 * Unified Vault + Co-pilot mode card shared identically by Popup and Options.
 */
export function VaultSection({
  status,
  passphrase,
  busy,
  variant,
  t,
  onPassphraseChange,
  onUnlock,
  onLock,
  onToggleCopilot,
}: {
  status: ExtensionStatus;
  passphrase: string;
  busy: boolean;
  variant: 'popup' | 'options';
  t: ExtT;
  onPassphraseChange: (value: string) => void;
  onUnlock: (event: FormEvent) => void;
  onLock: () => void;
  onToggleCopilot: () => void;
}) {
  const isOptions = variant === 'options';

  return (
    <div className="card">
      <div className="row-between">
        <div className="row">
          <VaultIcon width={16} height={16} style={{ color: 'var(--brass-300)' }} />
          <div>
            <div className="small" style={{ color: 'var(--mist-100)' }}>
              {status.copilotMode
                ? t('vault.titleCopilot')
                : isOptions
                  ? t('vault.titleOptions')
                  : t('vault.titlePopup')}
            </div>
            <div className="tiny faint">
              {status.copilotMode
                ? t('vault.subCopilot')
                : status.vaultUnlocked
                  ? isOptions
                    ? t('vault.subUnlockedOptions', { minutes: DEFAULT_VAULT_AUTO_LOCK_MINUTES })
                    : t('vault.subUnlockedPopup')
                  : isOptions
                    ? t('vault.subLockedOptions')
                    : t('vault.subLockedPopup')}
            </div>
          </div>
        </div>
        {status.copilotMode ? (
          <span className="badge badge-brass">{t('vault.badgeCopilot')}</span>
        ) : status.vaultUnlocked ? (
          <button className="btn btn-ghost btn-sm" onClick={onLock} disabled={busy}>
            <LockIcon width={13} height={13} />
            {isOptions ? t('vault.lockNow') : t('vault.lock')}
          </button>
        ) : !isOptions ? (
          <span className="badge">{t('vault.badgeLocked')}</span>
        ) : null}
      </div>

      {!status.copilotMode ? (
        !status.vaultUnlocked ? (
          <form
            className={isOptions ? 'row' : 'stack'}
            style={{ marginTop: isOptions ? 12 : 10 }}
            onSubmit={onUnlock}
          >
            <input
              className="input"
              type="password"
              value={passphrase}
              onChange={(event) => onPassphraseChange(event.target.value)}
              placeholder={t('vault.passphrasePlaceholder')}
              autoComplete="current-password"
              required
            />
            <button
              className={`btn btn-secondary${isOptions ? '' : ' btn-sm'}`}
              type="submit"
              disabled={busy}
            >
              <UnlockIcon width={isOptions ? 14 : 13} height={isOptions ? 14 : 13} />
              {isOptions ? t('vault.unlockOptions') : t('vault.unlockPopup')}
            </button>
          </form>
        ) : isOptions ? (
          <div className="alert alert-success" style={{ marginTop: 12 }}>
            {t('vault.sessionKeyNoticeOptions')}
          </div>
        ) : (
          <div className="tiny faint" style={{ marginTop: 8 }}>
            {t('vault.sessionKeyNoticePopup')}
          </div>
        )
      ) : null}

      <div className="divider" style={{ margin: isOptions ? '14px 0 12px' : '10px 0 8px' }} />
      <div className="row-between">
        <div>
          <div
            className={isOptions ? 'small' : 'tiny'}
            style={{ color: isOptions ? 'var(--mist-100)' : 'var(--mist-200)' }}
          >
            {t('vault.copilotLabel')}
          </div>
          <div className="tiny faint">
            {isOptions ? t('vault.copilotDescOptions') : t('vault.copilotDescPopup')}
          </div>
        </div>
        <button
          type="button"
          role="switch"
          aria-checked={status.copilotMode}
          aria-label={t('vault.copilotAria')}
          className="switch"
          disabled={busy}
          onClick={onToggleCopilot}
        >
          <span className="switch-thumb" />
        </button>
      </div>
    </div>
  );
}

export function ConfirmUnpairBar({
  prompt,
  confirmLabel,
  busy,
  marginTop,
  t,
  onCancel,
  onConfirm,
}: {
  prompt: string;
  confirmLabel: string;
  busy: boolean;
  marginTop?: number;
  t: ExtT;
  onCancel: () => void;
  onConfirm: () => void;
}) {
  return (
    <div
      className="confirm-bar"
      style={marginTop ? { marginTop } : undefined}
      role="alertdialog"
      aria-label={t('common.confirmUnpairAria')}
    >
      <span className="tiny" style={{ color: 'var(--coral-300)' }}>
        {prompt}
      </span>
      <div className="row" style={{ gap: 6 }}>
        <button type="button" className="btn btn-ghost btn-sm" onClick={onCancel} disabled={busy}>
          {t('common.cancel')}
        </button>
        <button type="button" className="btn btn-danger btn-sm" onClick={onConfirm} disabled={busy}>
          {confirmLabel}
        </button>
      </div>
    </div>
  );
}
