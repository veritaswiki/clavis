import type { Locale, TranslationParams } from '@clavis/shared/i18n';
import {
  resolveExtensionLocale,
  translateContent,
  type ContentStringsMap,
  type ContentTranslationKey,
} from '../i18n/content';
import type { ExtensionPushMessage, ExtensionStatus, StatusPush } from './messages';
import { sendSafe } from './messages-client';

const PUSH_TYPES = new Set<string>([
  'CLAVIS_STATUS',
  'CLAVIS_MAIL',
  'CLAVIS_APPROVAL',
  'CLAVIS_APPROVAL_RESOLVED',
]);

export interface ContentStatusUpdate {
  status: Partial<ExtensionStatus>;
  locale: Locale;
  localeChanged: boolean;
  source: 'bootstrap' | 'push';
}

export type ContentStatusListener = (update: ContentStatusUpdate) => void;
export type ContentPushListener = (message: ExtensionPushMessage) => void;

export interface ContentSession {
  getLocale: () => Locale;
  getStringsRevision: () => number;
  getStatus: () => Partial<ExtensionStatus> | null;
  t: (key: ContentTranslationKey, params?: TranslationParams) => string;
  loadStatus: () => Promise<ExtensionStatus | null>;
  subscribeStatus: (listener: ContentStatusListener) => () => void;
  subscribePush: (listener: ContentPushListener) => () => void;
  dispose: () => void;
}

function isPushMessage(message: unknown): message is ExtensionPushMessage {
  return (
    Boolean(message) &&
    typeof message === 'object' &&
    typeof (message as { type?: unknown }).type === 'string' &&
    PUSH_TYPES.has((message as { type: string }).type)
  );
}

/**
 * Shared content-script status, locale, and runtime-push session for `ClavisOverlay`
 * and `ClavisKeyCapture`. Keeps one `chrome.runtime.onMessage` listener and deduplicates
 * `GET_STATUS` roundtrips without importing privileged background/storage modules or
 * bundling non-English locale catalogs into every webpage.
 */
export function createContentSession(): ContentSession {
  let locale: Locale = resolveExtensionLocale('auto');
  let contentStrings: ContentStringsMap | null = null;
  let stringsRevision = 0;
  let status: Partial<ExtensionStatus> | null = null;
  let bootstrapped = false;
  let inFlight: Promise<ExtensionStatus | null> | null = null;
  let pushVersion = 0;
  let attached = false;

  const statusListeners = new Set<ContentStatusListener>();
  const pushListeners = new Set<ContentPushListener>();

  const applyStatus = (
    incoming: Partial<ExtensionStatus>,
    source: 'bootstrap' | 'push',
  ): void => {
    const mergedStatus: Partial<ExtensionStatus> = status
      ? { ...status, ...incoming }
      : { ...incoming };
    if (incoming.localePreference !== undefined && incoming.contentStrings === undefined) {
      mergedStatus.contentStrings = undefined;
    }
    status = mergedStatus;

    let localeChanged = false;
    if (incoming.localePreference) {
      const nextLocale = resolveExtensionLocale(incoming.localePreference);
      if (nextLocale !== locale) {
        locale = nextLocale;
        localeChanged = true;
      }
    }

    let nextStrings = contentStrings;
    if (incoming.contentStrings !== undefined) {
      nextStrings = incoming.contentStrings;
    } else if (incoming.localePreference !== undefined && locale === 'en') {
      nextStrings = null;
    }
    if (nextStrings !== contentStrings) {
      contentStrings = nextStrings;
      stringsRevision += 1;
      localeChanged = true;
    }

    const update: ContentStatusUpdate = { status: incoming, locale, localeChanged, source };
    for (const listener of statusListeners) listener(update);
  };

  const onRuntimeMessage = (message: unknown): void => {
    if (!isPushMessage(message)) return;
    if (message.type === 'CLAVIS_STATUS') {
      const incoming = (message as Partial<StatusPush>).status as
        | Partial<ExtensionStatus>
        | undefined;
      if (incoming && typeof incoming === 'object') {
        pushVersion += 1;
        applyStatus(incoming, 'push');
      }
    }
    for (const listener of pushListeners) listener(message);
  };

  const syncRuntimeListener = (): void => {
    const runtime = typeof chrome !== 'undefined' ? chrome.runtime?.onMessage : undefined;
    const needed = statusListeners.size > 0 || pushListeners.size > 0;
    if (needed && !attached && typeof runtime?.addListener === 'function') {
      runtime.addListener(onRuntimeMessage);
      attached = true;
    } else if (!needed && attached) {
      runtime?.removeListener?.(onRuntimeMessage);
      attached = false;
    }
  };

  const register = <T>(set: Set<T>, listener: T): (() => void) => {
    set.add(listener);
    syncRuntimeListener();
    return () => {
      set.delete(listener);
      syncRuntimeListener();
    };
  };

  const loadStatus = (): Promise<ExtensionStatus | null> => {
    if (bootstrapped && status) return Promise.resolve(status as ExtensionStatus);
    if (inFlight) return inFlight;
    const startVersion = pushVersion;
    const request = sendSafe({ type: 'GET_STATUS' })
      .then((res) => {
        if (!res.ok) return null;
        const merged: ExtensionStatus =
          pushVersion !== startVersion && status ? { ...res.data, ...status } : res.data;
        bootstrapped = true;
        applyStatus(merged, 'bootstrap');
        return merged;
      })
      .finally(() => {
        if (inFlight === request) inFlight = null;
      });
    inFlight = request;
    return request;
  };

  return {
    getLocale: () => locale,
    getStringsRevision: () => stringsRevision,
    getStatus: () => status,
    t: (key, params) => translateContent(key, params, contentStrings),
    loadStatus,
    subscribeStatus: (listener) => register(statusListeners, listener),
    subscribePush: (listener) => register(pushListeners, listener),
    dispose() {
      statusListeners.clear();
      pushListeners.clear();
      syncRuntimeListener();
    },
  };
}
