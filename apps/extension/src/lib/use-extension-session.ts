import { useCallback, useEffect, useMemo, useRef, useState, type FormEvent } from 'react';
import { normalizeServiceOrigin } from '@clavis/shared/host';
import {
  parseLocalePreference,
  type Locale,
  type LocalePreference,
  type TranslationParams,
} from '@clavis/shared/i18n';
import {
  resolveExtensionLocale,
  translateExt,
  type ExtensionTranslationKey,
} from '../i18n/index';
import type { ExtensionStatus, StatusPush } from './messages';
import { errorMessage, send } from './messages-client';

const STORAGE_CONFIG_KEY = 'clavis:config';
const STORAGE_COPILOT_KEY = 'clavis:copilot-mode';
const STORAGE_LOCALE_KEY = 'clavis:locale';
const STORAGE_VAULT_KEY = 'clavis:vault-key';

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

export function isSameExtensionStatus(
  a: ExtensionStatus | null,
  b: ExtensionStatus,
): boolean {
  if (!a) return false;
  return (
    a.paired === b.paired &&
    a.ownerEmail === b.ownerEmail &&
    a.apiBaseUrl === b.apiBaseUrl &&
    a.label === b.label &&
    a.vaultUnlocked === b.vaultUnlocked &&
    a.copilotMode === b.copilotMode &&
    a.localePreference === b.localePreference &&
    a.realtimeConnected === b.realtimeConnected &&
    a.lastError === b.lastError
  );
}

export function applyStorageChangesToStatus(
  current: ExtensionStatus,
  changes: Record<string, chrome.storage.StorageChange>,
  areaName: string,
): ExtensionStatus | null {
  let next: ExtensionStatus = current;

  if (areaName === 'local') {
    if (STORAGE_CONFIG_KEY in changes) {
      const raw = changes[STORAGE_CONFIG_KEY]?.newValue as
        | { apiBaseUrl?: unknown; token?: unknown; ownerEmail?: unknown; label?: unknown }
        | undefined;
      const paired = Boolean(
        raw &&
          typeof raw.token === 'string' &&
          raw.token.length > 0 &&
          typeof raw.apiBaseUrl === 'string' &&
          raw.apiBaseUrl.length > 0,
      );
      next = paired
        ? {
            ...next,
            paired: true,
            apiBaseUrl: raw!.apiBaseUrl as string,
            ownerEmail: typeof raw!.ownerEmail === 'string' ? raw!.ownerEmail : null,
            label: typeof raw!.label === 'string' ? raw!.label : null,
          }
        : {
            ...next,
            paired: false,
            apiBaseUrl: null,
            ownerEmail: null,
            label: null,
            vaultUnlocked: false,
            realtimeConnected: false,
          };
    }
    if (STORAGE_COPILOT_KEY in changes) {
      next = {
        ...next,
        copilotMode: changes[STORAGE_COPILOT_KEY]?.newValue === true,
      };
    }
    if (STORAGE_LOCALE_KEY in changes) {
      next = {
        ...next,
        localePreference: parseLocalePreference(changes[STORAGE_LOCALE_KEY]?.newValue),
      };
    }
  } else if (areaName === 'session') {
    if (STORAGE_VAULT_KEY in changes) {
      const rawKey = changes[STORAGE_VAULT_KEY]?.newValue;
      next = {
        ...next,
        vaultUnlocked: typeof rawKey === 'string' && rawKey.length > 0,
      };
    }
  } else {
    return null;
  }

  return isSameExtensionStatus(current, next) ? null : next;
}

export interface UseExtensionSessionOptions {
  onRefreshExtra?: (nextStatus: ExtensionStatus) => Promise<void>;
  notices?: boolean;
}

/**
 * Shared state + SW RPC actions for Popup and Options pages.
 * Eliminates duplicate pairing, vault unlock/lock, co-pilot toggle, locale, and unpair logic,
 * and stays live-synced via `CLAVIS_STATUS` pushes and `chrome.storage.onChanged`.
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

  const statusRef = useRef<ExtensionStatus | null>(null);
  const onRefreshExtraRef = useRef(onRefreshExtra);
  onRefreshExtraRef.current = onRefreshExtra;
  const mountedRef = useRef(true);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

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

  const applyStatus = useCallback(
    async (next: ExtensionStatus, opts?: { forceExtra?: boolean }) => {
      const prev = statusRef.current;
      const shouldRunExtra =
        Boolean(opts?.forceExtra) ||
        prev === null ||
        prev.paired !== next.paired ||
        prev.apiBaseUrl !== next.apiBaseUrl;
      if (!isSameExtensionStatus(prev, next)) {
        statusRef.current = next;
        setStatus(next);
      }
      if (shouldRunExtra && onRefreshExtraRef.current) {
        await onRefreshExtraRef.current(next);
      }
    },
    [],
  );

  const refresh = useCallback(async () => {
    try {
      const next = await send({ type: 'GET_STATUS' });
      if (!mountedRef.current) return;
      await applyStatus(next, { forceExtra: true });
      if (mountedRef.current) setError(null);
    } catch (cause) {
      if (mountedRef.current) setError(errorMessage(cause));
    } finally {
      if (mountedRef.current) setLoading(false);
    }
  }, [applyStatus]);

  useEffect(() => {
    void refresh();
  }, [refresh]);

  useEffect(() => {
    if (typeof chrome === 'undefined') return;

    const onRuntimeMessage = (message: unknown) => {
      if (!message || typeof message !== 'object') return;
      const typed = message as Partial<StatusPush>;
      if (typed.type !== 'CLAVIS_STATUS' || !typed.status) return;
      void applyStatus(typed.status).catch((cause) => {
        if (mountedRef.current) setError(errorMessage(cause));
      });
    };

    const onStorageChanged = (
      changes: Record<string, chrome.storage.StorageChange>,
      areaName: string,
    ) => {
      const current = statusRef.current;
      if (!current) return;
      const patched = applyStorageChangesToStatus(current, changes, areaName);
      if (!patched) return;
      void applyStatus(patched).catch((cause) => {
        if (mountedRef.current) setError(errorMessage(cause));
      });
    };

    const runtimeOnMessage = chrome.runtime?.onMessage;
    const storageOnChanged = chrome.storage?.onChanged;
    if (typeof runtimeOnMessage?.addListener === 'function') {
      runtimeOnMessage.addListener(onRuntimeMessage);
    }
    if (typeof storageOnChanged?.addListener === 'function') {
      storageOnChanged.addListener(onStorageChanged);
    }

    return () => {
      if (typeof runtimeOnMessage?.removeListener === 'function') {
        runtimeOnMessage.removeListener(onRuntimeMessage);
      }
      if (typeof storageOnChanged?.removeListener === 'function') {
        storageOnChanged.removeListener(onStorageChanged);
      }
    };
  }, [applyStatus]);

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
      const next = await send({
        type: 'PAIR',
        apiBaseUrl: workerOrigin,
        code: code.trim(),
        label: label.trim() || detectDeviceLabel(),
      });
      setCode('');
      if (notices) setNotice(t('pair.pairedNotice'));
      await applyStatus(next);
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
      const next = await send({ type: 'UNLOCK', passphrase });
      setPassphrase('');
      if (notices) setNotice(t('vault.unlockedNotice'));
      await applyStatus(next);
    } catch (cause) {
      setError(errorMessage(cause));
    } finally {
      setBusy(false);
    }
  };

  const lock = async () => {
    setBusy(true);
    setError(null);
    try {
      const next = await send({ type: 'LOCK' });
      if (notices) setNotice(t('vault.lockedNotice'));
      await applyStatus(next);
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
      const next = await send({
        type: 'SET_COPILOT_MODE',
        enabled: !status.copilotMode,
      });
      await applyStatus(next);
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
      const next = await send({
        type: 'SET_LOCALE',
        locale: nextLocale,
      });
      await applyStatus(next);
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
    setError(null);
    try {
      const next = await send({ type: 'UNPAIR' });
      setConfirmUnpair(false);
      if (notices) setNotice(t('pair.unpairedNotice'));
      await applyStatus(next);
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
