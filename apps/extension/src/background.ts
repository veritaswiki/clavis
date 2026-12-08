import { resolveSafeNextPath } from '@clavis/shared/host';
import { decideAutofill } from '@clavis/shared/origin';
import {
  REALTIME_ALARM,
  REALTIME_KEEPALIVE_MINUTES,
  createBackgroundRealtime,
  onApprovalRequested,
  onApprovalResolved,
  onMailReceived,
} from './background-realtime';
import { buildContentStrings, resolveExtensionLocale } from './i18n/index';
import {
  ExtensionApiError,
  extensionApi,
  normalizeApiBase,
  pairExtension,
} from './lib/api';
import type {
  ExtensionRequest,
  ExtensionRequestHandlerMap,
  ExtensionRequestMap,
  ExtensionResponse,
  ExtensionStatus,
  StatusPush,
} from './lib/messages';
import {
  assertSameExtensionSender,
  extractHttpTabSender,
  isHttpUrl,
  isTrustedExtensionUiSender,
  requireExtensionUiSender,
  requireKeyCaptureOrigin,
  requireTopFrameOriginMatch,
  shouldDeliverMailToTabUrl,
} from './lib/sender-trust';
import {
  clearConfig,
  clearPendingApprovalIds,
  clearSessionMailState,
  deleteObservedTabUrl,
  getConfig,
  getCopilotMode,
  getLatestMail,
  getLocalePreference,
  rememberIdentityTarget,
  resetVolatileSessionFallbackForTest,
  setConfig,
  setCopilotMode,
  setLocalePreference,
  setObservedTabUrl,
} from './lib/storage';
import {
  AUTO_LOCK_ALARM,
  VaultBridgeRequiredError,
  VaultLockedError,
  findCredential,
  generateAndSavePassword,
  isVaultUnlocked,
  lockVault,
  syncAllCachedVaults,
  unlockVault,
} from './lib/vault';

export {
  isTrustedExtensionUiSender,
  onApprovalRequested,
  onApprovalResolved,
  onMailReceived,
  shouldDeliverMailToTabUrl,
};

const UNPAIR_LOGOUT_TIMEOUT_MS = 3000;

const realtime = createBackgroundRealtime({
  onConnectionStateChange: () => {
    void broadcastStatus();
  },
});

async function observeTabSender(sender: chrome.runtime.MessageSender): Promise<void> {
  const observed = extractHttpTabSender(sender);
  if (!observed) return;
  await setObservedTabUrl(observed.tabId, observed.url);
}

export function resetBackgroundStateForTest(): void {
  realtime.resetForTest();
  resetVolatileSessionFallbackForTest();
}

const messageHandlers: ExtensionRequestHandlerMap = {
  PAIR: async (message, sender) => {
    requireExtensionUiSender(sender);
    const base = normalizeApiBase(message.apiBaseUrl);
    const result = await pairExtension(base, message.code, message.label);
    await setConfig({
      apiBaseUrl: result.apiBaseUrl,
      token: result.token,
      ownerEmail: result.ownerEmail,
      label: message.label,
      pairedAt: new Date().toISOString(),
    });
    await realtime.ensureConnected();
    return broadcastStatus();
  },

  GET_STATUS: async (_message, sender) => {
    if (!sender.tab) {
      await chrome.action.setBadgeText({ text: '' });
    }
    return status();
  },

  LOOKUP: async (message) => {
    const config = await requireConfig();
    const result = await extensionApi.lookup(config, message.origin);
    if (result.identity) {
      await rememberIdentityTarget(result.identity);
    }
    return result;
  },

  CONTINUE: async (message) => {
    const config = await requireConfig();
    const lookup = await extensionApi.lookup(config, message.origin);
    if (lookup.identity && lookup.match !== 'none') {
      await rememberIdentityTarget(lookup.identity);
      const decision = decideAutofill({
        match: lookup.match,
        identity: { origin: lookup.identity.origin, status: lookup.identity.status },
        pageOrigin: message.origin,
      });
      return {
        match: lookup.match,
        identity: lookup.identity,
        created: false,
        decision,
      };
    }
    const identity = await extensionApi.createIdentity(config, message.origin, message.label);
    await rememberIdentityTarget(identity);
    const decision = decideAutofill({
      match: 'exact',
      identity: { origin: identity.origin, status: identity.status },
      pageOrigin: message.origin,
    });
    return {
      match: 'exact',
      identity,
      created: true,
      decision,
    };
  },

  FILL_CREDENTIAL: async (message, sender) => {
    const verifiedOrigin = requireTopFrameOriginMatch(sender, message.origin);
    if (await getCopilotMode()) {
      throw new ExtensionApiError(
        403,
        'copilot_mode',
        'Password autofill is paused in Co-pilot mode',
      );
    }
    const config = await requireConfig();
    return findCredential(config, message.identityId, verifiedOrigin);
  },

  GENERATE_PASSWORD: async (message, sender) => {
    const verifiedOrigin = requireTopFrameOriginMatch(sender, message.origin);
    if (await getCopilotMode()) {
      throw new ExtensionApiError(
        403,
        'copilot_mode',
        'Password generation is paused in Co-pilot mode',
      );
    }
    const config = await requireConfig();
    const password = await generateAndSavePassword(config, message.identityId, verifiedOrigin);
    return { password };
  },

  WATCH_IDENTITY: async (message) => {
    const config = await requireConfig();
    await realtime.ensureConnected();
    const latest = await latestFor(config, message.identityId);
    return { latest };
  },

  GET_LATEST_OTP: async (message) => {
    const config = await requireConfig();
    const latest = await latestFor(config, message.identityId);
    return { latest };
  },

  OPEN_URL: async (message) => {
    const url = new URL(message.url);
    if (url.protocol !== 'https:' && url.protocol !== 'http:') {
      throw new Error('Only http(s) links can be opened');
    }
    await chrome.tabs.create({ url: url.toString() });
    return { opened: true };
  },

  OPEN_CONSOLE: async (message) => {
    const config = await requireConfig();
    const path = resolveSafeNextPath(message.path);
    await chrome.tabs.create({ url: `${config.apiBaseUrl}${path}` });
    return { opened: true };
  },

  UNLOCK: async (message, sender) => {
    requireExtensionUiSender(sender);
    const config = await requireConfig();
    await unlockVault(config, message.passphrase);
    return broadcastStatus();
  },

  LOCK: async (_message, sender) => {
    requireExtensionUiSender(sender);
    await lockVault();
    return broadcastStatus();
  },

  SET_COPILOT_MODE: async (message, sender) => {
    requireExtensionUiSender(sender);
    await setCopilotMode(Boolean(message.enabled));
    return broadcastStatus();
  },

  SET_LOCALE: async (message, sender) => {
    requireExtensionUiSender(sender);
    await setLocalePreference(message.locale);
    return broadcastStatus();
  },

  GATEWAY_LIST_AGENTS: async (_message, sender) => {
    requireKeyCaptureOrigin(sender, { allowNonTab: true });
    const config = await requireConfig();
    return extensionApi.listGatewayAgents(config);
  },

  GATEWAY_CAPTURE_KEY: async (message, sender) => {
    requireKeyCaptureOrigin(sender, { allowNonTab: false });
    const config = await requireConfig();
    return extensionApi.captureGatewayCredential(config, message.payload);
  },

  GATEWAY_LIST_APPROVALS: async (_message, sender) => {
    requireExtensionUiSender(sender);
    const config = await requireConfig();
    return extensionApi.listGatewayApprovals(config);
  },

  UNPAIR: async (_message, sender) => {
    requireExtensionUiSender(sender);
    const config = await getConfig();
    try {
      if (config) {
        const controller = new AbortController();
        const timer = setTimeout(() => controller.abort(), UNPAIR_LOGOUT_TIMEOUT_MS);
        try {
          await extensionApi.logout(config, controller.signal).catch(() => undefined);
        } finally {
          clearTimeout(timer);
        }
      }
    } finally {
      await lockVault();
      await clearSessionMailState();
      await clearPendingApprovalIds();
      await clearConfig();
      realtime.close();
    }
    return broadcastStatus();
  },
};

export async function handleMessage<TReq extends ExtensionRequest>(
  message: TReq,
  sender: chrome.runtime.MessageSender,
): Promise<ExtensionRequestMap[TReq['type']]['response']> {
  assertSameExtensionSender(sender);
  await observeTabSender(sender);
  if (
    !message ||
    typeof message !== 'object' ||
    typeof message.type !== 'string' ||
    !Object.prototype.hasOwnProperty.call(messageHandlers, message.type)
  ) {
    throw new Error('Unknown extension request');
  }
  const handler = messageHandlers[message.type] as (
    req: TReq,
    sender: chrome.runtime.MessageSender,
  ) => Promise<ExtensionRequestMap[TReq['type']]['response']>;
  return handler(message, sender);
}

if (typeof chrome !== 'undefined' && chrome.runtime?.onMessage) {
  chrome.runtime.onMessage.addListener(
    (
      message: ExtensionRequest,
      sender,
      sendResponse: (response: ExtensionResponse<unknown>) => void,
    ) => {
      if (
        !message ||
        typeof message !== 'object' ||
        typeof message.type !== 'string' ||
        message.type.startsWith('CLAVIS_')
      ) {
        return false;
      }
      handleMessage(message, sender)
        .then((data) => sendResponse({ ok: true, data }))
        .catch((error: unknown) => sendResponse({ ok: false, error: toError(error) }));
      return true;
    },
  );
}

async function requireConfig() {
  const config = await getConfig();
  if (!config) throw new ExtensionApiError(401, 'not_paired', 'Pair the Clavis extension first');
  return config;
}

async function latestFor(config: Awaited<ReturnType<typeof requireConfig>>, identityId: string) {
  const cached = await getLatestMail(identityId);
  if (cached && Date.now() - Date.parse(cached.receivedAt) < 15 * 60 * 1000) return cached;
  try {
    const result = await extensionApi.latestOtp(config, identityId);
    return result.message;
  } catch {
    return null;
  }
}

async function status(): Promise<ExtensionStatus> {
  const config = await getConfig();
  const localePreference = await getLocalePreference();
  const resolvedLocale = resolveExtensionLocale(localePreference);
  return {
    paired: Boolean(config),
    ownerEmail: config?.ownerEmail ?? null,
    apiBaseUrl: config?.apiBaseUrl ?? null,
    label: config?.label ?? null,
    vaultUnlocked: await isVaultUnlocked(),
    copilotMode: await getCopilotMode(),
    localePreference,
    contentStrings: buildContentStrings(resolvedLocale),
    realtimeConnected: realtime.isConnected(),
    lastError: realtime.getLastError(),
  };
}

function toError(error: unknown): { code: string; message: string } {
  if (error instanceof VaultLockedError) return { code: 'vault_locked', message: error.message };
  if (error instanceof VaultBridgeRequiredError) {
    return { code: 'bridge_reconciliation_required', message: error.message };
  }
  if (error instanceof ExtensionApiError) return { code: error.code, message: error.message };
  if (error instanceof Error) return { code: 'extension_error', message: error.message };
  return { code: 'extension_error', message: 'Something went wrong' };
}

export async function broadcastStatus(): Promise<ExtensionStatus> {
  const current = await status();
  const payload: StatusPush = { type: 'CLAVIS_STATUS', status: current };
  const deliveries: Promise<unknown>[] = [];

  if (typeof chrome.runtime?.sendMessage === 'function') {
    deliveries.push(
      Promise.resolve()
        .then(() => chrome.runtime.sendMessage(payload))
        .catch(() => undefined),
    );
  }
  if (typeof chrome.tabs?.query === 'function') {
    const tabs = await chrome.tabs.query({});
    for (const tab of tabs) {
      if (typeof tab.id === 'number') {
        const tabId = tab.id;
        deliveries.push(Promise.resolve().then(() => chrome.tabs.sendMessage(tabId, payload)));
      }
    }
  }
  await Promise.allSettled(deliveries);
  return current;
}

if (typeof chrome !== 'undefined' && chrome.alarms?.onAlarm) {
  chrome.alarms.onAlarm.addListener((alarm) => {
    if (alarm.name === REALTIME_ALARM) void realtime.ensureConnected();
    if (alarm.name === AUTO_LOCK_ALARM) {
      void lockVault().then(() => broadcastStatus());
    }
  });
}

if (typeof chrome !== 'undefined' && chrome.runtime?.onInstalled) {
  chrome.runtime.onInstalled.addListener(() => {
    void chrome.alarms.create(REALTIME_ALARM, { periodInMinutes: REALTIME_KEEPALIVE_MINUTES });
    void realtime.ensureConnected();
  });
}

if (typeof chrome !== 'undefined' && chrome.runtime?.onStartup) {
  chrome.runtime.onStartup.addListener(() => {
    void chrome.alarms.create(REALTIME_ALARM, { periodInMinutes: REALTIME_KEEPALIVE_MINUTES });
    void realtime.ensureConnected();
  });
}

export function handleTabUpdated(
  tabId: number,
  changeInfo: { status?: string; url?: string },
): Promise<void> {
  if (typeof changeInfo.url === 'string') {
    if (isHttpUrl(changeInfo.url)) {
      return setObservedTabUrl(tabId, changeInfo.url);
    }
    return deleteObservedTabUrl(tabId);
  }
  if (changeInfo.status === 'loading') {
    return deleteObservedTabUrl(tabId);
  }
  return Promise.resolve();
}

export function handleTabRemoved(tabId: number): Promise<void> {
  return deleteObservedTabUrl(tabId);
}

if (typeof chrome !== 'undefined' && chrome.tabs?.onUpdated) {
  chrome.tabs.onUpdated.addListener((tabId, changeInfo) => {
    void handleTabUpdated(tabId, changeInfo);
  });
}

if (typeof chrome !== 'undefined' && chrome.tabs?.onRemoved) {
  chrome.tabs.onRemoved.addListener((tabId) => {
    void handleTabRemoved(tabId);
  });
}

if (typeof self !== 'undefined' && typeof self.addEventListener === 'function') {
  self.addEventListener('online', () => {
    void getConfig().then((cfg) => {
      if (!cfg) return;
      void syncAllCachedVaults(cfg);
      void realtime.ensureConnected();
    });
  });
}

if (typeof chrome !== 'undefined' && chrome.storage?.local) {
  void realtime.ensureConnected();
}
