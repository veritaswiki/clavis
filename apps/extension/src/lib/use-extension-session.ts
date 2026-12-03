import { useCallback, useEffect, useMemo, useState, type FormEvent } from 'react';
import {
  normalizeServiceOrigin,
  type Locale,
  type LocalePreference,
  type TranslationParams,
} from '@clavis/shared';
import {
  resolveExtensionLocale,
  translateExt,
  type ExtensionTranslationKey,
} from '../i18n/index';
import type { ExtensionStatus } from './messages';
import { errorMessage, send } from './messages-client';

export function detectDeviceLabel(userAgent?: string): string {
  const ua = userAgent ?? (typeof navigator !== 'undefined' ? navigator.userAgent : '');
  const browser = /Firefox\//i.test(ua)
    ? 'Firefox'
    : /Edg\//i.test(ua)
      ? 'Edge'
      : 'Chrome';
  if (/Macintosh|Mac OS X/i.test(ua)) return `${browser} on macOS`;
  if (/Windows/i.test(ua)) return `${browser} on Windows`;
  if (/Linux/i.test(ua)) return `${browser} on Linux`;
  return browser;
}

export interface UseExtensionSessionOptions {
  onRefreshExtra?: (nextStatus: ExtensionStatus) => Promise<void>;
  notices?: boolean;
}

/**
 * Shared state + SW RPC actions for Popup and Options pages.
 * Eliminates duplicate pairing, vault unlock/lock, co-pilot toggle, locale, and unpair logic.
 */
export function useExtensionSession(options: UseExtensionSessionOptions = {}) {
  const { onRefreshExtra, notices = false } = options;
  const [status, setStatus] = useState<ExtensionStatus | null>(null);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [apiBaseUrl, setApiBaseUrl] = useState('');
  const [code, setCode] = useState('');
  const [label, setLabel] = useState(() => detectDeviceLabel());
  const [passphrase, setPassphrase] = useState('');
  const [confirmUnpair, setConfirmUnpair] = useState(false);

  const localePreference: LocalePreference = status?.localePreference ?? 'auto';
  const locale: Locale = useMemo(
    () => resolveExtensionLocale(localePreference),
    [localePreference],
  );
  const t = useCallback(
    (key: ExtensionTranslationKey, params?: TranslationParams) => translateExt(locale, key, params),
    [locale],
  );

  useEffect(() => {
    if (typeof document !== 'undefined') {
      document.documentElement.lang = locale;
    }
  }, [locale]);

  const refresh = useCallback(async () => {
    try {
      const next = await send<ExtensionStatus>({ type: 'GET_STATUS' });
      setStatus(next);
      if (onRefreshExtra) await onRefreshExtra(next);
      setError(null);
    } catch (cause) {
      setError(errorMessage(cause));
    } finally {
      setLoading(false);
    }
  }, [onRefreshExtra]);

  useEffect(() => {
    void refresh();
  }, [refresh]);

  const handleSmartPairInput = (value: string, field: 'url' | 'code') => {
    const parts = value.trim().split(/\s+/);
    if (parts.length === 2 && /^https?:\/\//i.test(parts[0]!)) {
      setApiBaseUrl(parts[0]!);
      setCode(parts[1]!.toUpperCase());
      return;
    }
    if (field === 'url') setApiBaseUrl(value);
    else setCode(value.toUpperCase());
  };

  const pair = async (event: FormEvent) => {
    event.preventDefault();
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const workerOrigin = normalizeServiceOrigin(apiBaseUrl);
      const granted = await chrome.permissions.request({ origins: [`${workerOrigin}/*`] });
      if (!granted) {
        throw new Error(t('pair.hostPermissionDenied'));
      }
      const next = await send<ExtensionStatus>({
        type: 'PAIR',
        apiBaseUrl: workerOrigin,
        code: code.trim(),
        label: label.trim() || detectDeviceLabel(),
      });
      setStatus(next);
      setCode('');
      if (notices) setNotice(t('pair.pairedNotice'));
      await refresh();
    } catch (cause) {
      setError(errorMessage(cause));
    } finally {
      setBusy(false);
    }
  };

  const unlock = async (event: FormEvent) => {
    event.preventDefault();
    setBusy(true);
    setError(null);
    try {
      await send({ type: 'UNLOCK', passphrase });
      setPassphrase('');
      if (notices) setNotice(t('vault.unlockedNotice'));
      await refresh();
    } catch (cause) {
      setError(errorMessage(cause));
    } finally {
      setBusy(false);
    }
  };

  const lock = async () => {
    setBusy(true);
    try {
      await send({ type: 'LOCK' });
      if (notices) setNotice(t('vault.lockedNotice'));
      await refresh();
    } catch (cause) {
      setError(errorMessage(cause));
    } finally {
      setBusy(false);
    }
  };

  const toggleCopilot = async () => {
    if (!status) return;
    setBusy(true);
    setError(null);
    try {
      const next = await send<ExtensionStatus>({
        type: 'SET_COPILOT_MODE',
        enabled: !status.copilotMode,
      });
      setStatus(next);
      if (notices) {
        setNotice(
          next.copilotMode ? t('vault.copilotEnabledNotice') : t('vault.copilotDisabledNotice'),
        );
      }
    } catch (cause) {
      setError(errorMessage(cause));
    } finally {
      setBusy(false);
    }
  };

  const setLocale = async (nextLocale: LocalePreference) => {
    setBusy(true);
    setError(null);
    try {
      const next = await send<ExtensionStatus>({
        type: 'SET_LOCALE',
        locale: nextLocale,
      });
      setStatus(next);
      if (notices) {
        const resolved = resolveExtensionLocale(next.localePreference);
        setNotice(translateExt(resolved, 'options.languageSaved'));
      }
    } catch (cause) {
      setError(errorMessage(cause));
    } finally {
      setBusy(false);
    }
  };

  const unpair = async () => {
    setBusy(true);
    try {
      await send({ type: 'UNPAIR' });
      setConfirmUnpair(false);
      if (notices) setNotice(t('pair.unpairedNotice'));
      await refresh();
    } catch (cause) {
      setError(errorMessage(cause));
    } finally {
      setBusy(false);
    }
  };

  const openConsole = (path = '/') => {
    void send({ type: 'OPEN_CONSOLE', path });
  };

  return {
    status,
    loading,
    busy,
    setBusy,
    error,
    setError,
    notice,
    setNotice,
    apiBaseUrl,
    setApiBaseUrl,
    code,
    label,
    setLabel,
    passphrase,
    setPassphrase,
    confirmUnpair,
    setConfirmUnpair,
    locale,
    localePreference,
    t,
    setLocale,
    refresh,
    handleSmartPairInput,
    pair,
    unlock,
    lock,
    toggleCopilot,
    unpair,
    openConsole,
  };
}
