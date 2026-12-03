import {
  API_PATHS,
  CLAVIS_VERSION,
  compareOrigins,
  isAllowedKeyCaptureOrigin,
  parseSiteOrigin,
  type MailSummaryDTO,
  type RealtimeEvent,
} from '@clavis/shared';
import {
  ExtensionApiError,
  extensionApi,
  normalizeApiBase,
  pairExtension,
} from './lib/api';
import {
  clearConfig,
  clearSessionMailState,
  getConfig,
  getCopilotMode,
  getIdentityTarget,
  getLatestMail,
  getLocalePreference,
  rememberIdentityTarget,
  rememberLatestMail,
  setConfig,
  setCopilotMode,
  setLocalePreference,
  type IdentityMailTarget,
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
import type {
  ContinueResult,
  CredentialResult,
  ExtensionRequest,
  ExtensionResponse,
  ExtensionStatus,
} from './lib/messages';

const REALTIME_ALARM = 'clavis-realtime';
const KEEPALIVE_MINUTES = 1;
const UNPAIR_LOGOUT_TIMEOUT_MS = 3000;
const IDENTITY_LOOKUP_TIMEOUT_MS = 3000;

let socket: WebSocket | null = null;
let connecting = false;
let retryTimer: ReturnType<typeof setTimeout> | null = null;
let backoffMs = 2000;
let realtimeConnected = false;
let lastError: string | null = null;
const pendingApprovalIds = new Set<string>();
const tabUrls = new Map<number, string>();

function parseExtensionOriginKey(rawUrl: string): { key: string; pathname: string } | null {
  try {
    const parsed = new URL(rawUrl);
    if (parsed.protocol !== 'chrome-extension:' && parsed.protocol !== 'moz-extension:') {
      return null;
    }
    const host = parsed.host.toLowerCase();
    if (!host) return null;
    return { key: `${parsed.protocol}//${host}`, pathname: parsed.pathname };
  } catch {
    return null;
  }
}

export function isTrustedExtensionUiSender(sender: chrome.runtime.MessageSender): boolean {
  if (sender.id && chrome.runtime?.id && sender.id !== chrome.runtime.id) {
    return false;
  }
  const extRoot = typeof chrome.runtime?.getURL === 'function' ? chrome.runtime.getURL('') : '';
  const ext = extRoot ? parseExtensionOriginKey(extRoot) : null;
  if (!sender.tab) {
    if (!sender.url || !ext) return true;
    const parsedSender = parseExtensionOriginKey(sender.url);
    return parsedSender !== null && parsedSender.key === ext.key;
  }
  // Chrome `options_page` and Firefox `options_ui.open_in_tab` host options.html inside a tab,
  // so `sender.tab` is populated while `sender.url` points to this extension's own UI document.
  if (!sender.url || !ext) {
    return false;
  }
  const parsedSender = parseExtensionOriginKey(sender.url);
  return (
    parsedSender !== null &&
    parsedSender.key === ext.key &&
    (parsedSender.pathname === '/options.html' || parsedSender.pathname === '/popup.html')
  );
}

function requireExtensionUiSender(sender: chrome.runtime.MessageSender): void {
  if (!isTrustedExtensionUiSender(sender)) {
    throw new ExtensionApiError(
      403,
      'forbidden_sender',
      'This action is only available from the Clavis popup or options page',
    );
  }
}

function observeTabSender(sender: chrome.runtime.MessageSender): void {
  const tabId = sender.tab?.id;
  if (typeof tabId !== 'number') return;
  const senderUrl = sender.url ?? sender.tab?.url;
  if (typeof senderUrl === 'string' && /^https?:\/\//i.test(senderUrl)) {
    tabUrls.set(tabId, senderUrl);
  }
}

export function shouldDeliverMailToTabUrl(
  tabUrl: string | undefined,
  target: IdentityMailTarget | null,
): boolean {
  if (!tabUrl || !target) return false;
  let parsedTab: URL;
  try {
    parsedTab = new URL(tabUrl);
  } catch {
    return false;
  }
  if (parsedTab.protocol !== 'https:' && parsedTab.protocol !== 'http:') {
    return false;
  }
  if (target.origin) {
    const match = compareOrigins(parsedTab.origin, target.origin);
    return match === 'exact' || match === 'registrable';
  }
  const siteDomain = (target.registrableDomain || target.site || '').trim().toLowerCase();
  if (!siteDomain) return false;
  const parsedSite = parseSiteOrigin(parsedTab.origin);
  if (!parsedSite.ok) return false;
  return parsedSite.value.registrableDomain === siteDomain;
}

export function resetBackgroundStateForTest(): void {
  closeSocket();
  connecting = false;
  backoffMs = 2000;
  lastError = null;
  pendingApprovalIds.clear();
  tabUrls.clear();
}

if (typeof chrome !== 'undefined' && chrome.runtime?.onMessage) {
  chrome.runtime.onMessage.addListener(
    (
      message: ExtensionRequest,
      sender,
      sendResponse: (response: ExtensionResponse<unknown>) => void,
    ) => {
      handleMessage(message, sender)
        .then((data) => sendResponse({ ok: true, data }))
        .catch((error: unknown) => sendResponse({ ok: false, error: toError(error) }));
      return true;
    },
  );
}

export async function handleMessage(
  message: ExtensionRequest,
  sender: chrome.runtime.MessageSender,
): Promise<unknown> {
  observeTabSender(sender);
  switch (message.type) {
    case 'PAIR': {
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
      await ensureRealtime();
      return await status();
    }
    case 'GET_STATUS':
      if (!sender.tab) {
        await chrome.action.setBadgeText({ text: '' });
      }
      return await status();
    case 'LOOKUP': {
      const config = await requireConfig();
      const result = await extensionApi.lookup(config, message.origin);
      if (result.identity) {
        await rememberIdentityTarget(result.identity);
      }
      return result;
    }
    case 'CONTINUE': {
      const config = await requireConfig();
      const lookup = await extensionApi.lookup(config, message.origin);
      if (lookup.identity && lookup.match !== 'none') {
        await rememberIdentityTarget(lookup.identity);
        return {
          match: lookup.match,
          identity: lookup.identity,
          created: false,
        } satisfies ContinueResult;
      }
      const identity = await extensionApi.createIdentity(config, message.origin, message.label);
      await rememberIdentityTarget(identity);
      return {
        match: 'exact',
        identity,
        created: true,
      } satisfies ContinueResult;
    }
    case 'FILL_CREDENTIAL': {
      if (await getCopilotMode()) {
        throw new ExtensionApiError(
          403,
          'copilot_mode',
          'Password autofill is paused in Co-pilot mode',
        );
      }
      const config = await requireConfig();
      const credential = await findCredential(config, message.identityId, message.origin);
      return credential satisfies CredentialResult | null;
    }
    case 'GENERATE_PASSWORD': {
      if (await getCopilotMode()) {
        throw new ExtensionApiError(
          403,
          'copilot_mode',
          'Password generation is paused in Co-pilot mode',
        );
      }
      const config = await requireConfig();
      const password = await generateAndSavePassword(config, message.identityId, message.origin);
      return { password };
    }
    case 'WATCH_IDENTITY': {
      const config = await requireConfig();
      await ensureRealtime();
      const latest = await latestFor(config, message.identityId);
      return { latest } satisfies { latest: MailSummaryDTO | null };
    }
    case 'GET_LATEST_OTP': {
      const config = await requireConfig();
      const latest = await latestFor(config, message.identityId);
      return { latest };
    }
    case 'OPEN_URL': {
      const url = new URL(message.url);
      if (url.protocol !== 'https:' && url.protocol !== 'http:') {
        throw new Error('Only http(s) links can be opened');
      }
      await chrome.tabs.create({ url: url.toString() });
      return { opened: true };
    }
    case 'OPEN_CONSOLE': {
      const config = await requireConfig();
      const path =
        message.path && message.path.startsWith('/') && !message.path.startsWith('//')
          ? message.path
          : '/';
      await chrome.tabs.create({ url: `${config.apiBaseUrl}${path}` });
      return { opened: true };
    }
    case 'UNLOCK': {
      requireExtensionUiSender(sender);
      const config = await requireConfig();
      await unlockVault(config, message.passphrase);
      await broadcastStatus();
      return { unlocked: true };
    }
    case 'LOCK': {
      requireExtensionUiSender(sender);
      await lockVault();
      await broadcastStatus();
      return { unlocked: false };
    }
    case 'SET_COPILOT_MODE': {
      requireExtensionUiSender(sender);
      await setCopilotMode(Boolean(message.enabled));
      await broadcastStatus();
      return await status();
    }
    case 'SET_LOCALE': {
      requireExtensionUiSender(sender);
      await setLocalePreference(message.locale);
      await broadcastStatus();
      return await status();
    }
    case 'GATEWAY_LIST_AGENTS': {
      // B3: Content script access to gateway agent metadata is restricted to trusted developer portals
      if (sender.tab && !isAllowedKeyCaptureOrigin(sender.tab.url)) {
        throw new ExtensionApiError(
          403,
          'origin_not_allowed',
          'API key capture is only available on trusted HTTPS developer portals',
        );
      }
      const config = await requireConfig();
      return extensionApi.listGatewayAgents(config);
    }
    case 'GATEWAY_CAPTURE_KEY': {
      // B3: Validate sender.tab.url against the developer-portal origin allowlist
      if (!sender.tab?.url || !isAllowedKeyCaptureOrigin(sender.tab.url)) {
        throw new ExtensionApiError(
          403,
          'origin_not_allowed',
          'API key capture is only allowed from trusted HTTPS developer portals',
        );
      }
      const config = await requireConfig();
      return extensionApi.captureGatewayCredential(config, message.payload);
    }
    case 'GATEWAY_LIST_APPROVALS': {
      requireExtensionUiSender(sender);
      const config = await requireConfig();
      return extensionApi.listGatewayApprovals(config);
    }
    case 'UNPAIR': {
      requireExtensionUiSender(sender);
      const config = await getConfig();
      try {
        if (config) {
          const controller = new AbortController();
          const timer = setTimeout(() => controller.abort(), UNPAIR_LOGOUT_TIMEOUT_MS);
          try {
            await extensionApi.logout(config, controller.signal);
          } catch {
            // Best-effort server token revocation; never block local unpair if offline.
          } finally {
            clearTimeout(timer);
          }
        }
      } finally {
        await lockVault();
        await clearSessionMailState();
        await clearConfig();
        closeSocket();
      }
      await broadcastStatus();
      return { ok: true };
    }
    case 'PING':
      return { version: CLAVIS_VERSION, realtimeConnected };
    default:
      throw new Error('Unknown extension request');
  }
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
  return {
    paired: Boolean(config),
    ownerEmail: config?.ownerEmail ?? null,
    apiBaseUrl: config?.apiBaseUrl ?? null,
    label: config?.label ?? null,
    vaultUnlocked: await isVaultUnlocked(),
    copilotMode: await getCopilotMode(),
    localePreference: await getLocalePreference(),
    realtimeConnected,
    lastError,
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

// ---------------------------------------------------------------- realtime

async function ensureRealtime(): Promise<void> {
  if (connecting || socket?.readyState === WebSocket.OPEN) return;
  const config = await getConfig();
  if (!config) return;
  connecting = true;
  try {
    const { ticket } = await extensionApi.realtimeTicket(config);
    const wsBase = config.apiBaseUrl.replace(/^http/, 'ws');
    const ws = new WebSocket(`${wsBase}${API_PATHS.realtimeWs}?ticket=${encodeURIComponent(ticket)}`);
    socket = ws;
    ws.onopen = () => {
      realtimeConnected = true;
      lastError = null;
      backoffMs = 2000;
      void chrome.alarms.create(REALTIME_ALARM, { periodInMinutes: KEEPALIVE_MINUTES });
    };
    ws.onmessage = (event) => {
      if (typeof event.data !== 'string') return;
      try {
        const parsed = JSON.parse(event.data) as RealtimeEvent;
        if (parsed.type === 'mail.received') {
          void onMailReceived(parsed);
        } else if (parsed.type === 'identity.updated') {
          void rememberIdentityTarget(parsed.identity);
        } else if (parsed.type === 'ready' || parsed.type === 'vault.changed') {
          void syncAllCachedVaults(config);
        } else if (parsed.type === 'gateway.approval_requested') {
          void onApprovalRequested(parsed);
        } else if (parsed.type === 'gateway.approval_resolved') {
          void onApprovalResolved(parsed);
        }
      } catch {
        // Ignore malformed frames.
      }
    };
    ws.onerror = () => {
      lastError = 'Realtime connection failed';
    };
    ws.onclose = () => {
      realtimeConnected = false;
      socket = null;
      scheduleReconnect();
    };
  } catch (error) {
    lastError = error instanceof Error ? error.message : 'Realtime connection failed';
    scheduleReconnect();
  } finally {
    connecting = false;
  }
}

function scheduleReconnect(): void {
  if (retryTimer) return;
  retryTimer = setTimeout(() => {
    retryTimer = null;
    void ensureRealtime();
  }, backoffMs);
  backoffMs = Math.min(30_000, Math.round(backoffMs * 1.7));
}

function closeSocket(): void {
  if (retryTimer) {
    clearTimeout(retryTimer);
    retryTimer = null;
  }
  socket?.close();
  socket = null;
  realtimeConnected = false;
}

async function resolveIdentityTarget(identityId: string): Promise<IdentityMailTarget | null> {
  const cached = await getIdentityTarget(identityId);
  if (cached) return cached;
  const config = await getConfig();
  if (!config) return null;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), IDENTITY_LOOKUP_TIMEOUT_MS);
  try {
    const identity = await extensionApi.getIdentity(config, identityId, controller.signal);
    const target: IdentityMailTarget = {
      origin: identity.origin,
      registrableDomain: identity.registrableDomain,
      site: identity.site,
    };
    await rememberIdentityTarget(identity);
    return target;
  } catch {
    return null;
  } finally {
    clearTimeout(timer);
  }
}

export async function onMailReceived(
  event: Extract<RealtimeEvent, { type: 'mail.received' }>,
): Promise<void> {
  await rememberLatestMail(event.identityId, event.message);
  await setAlertBadge('•');
  const target = await resolveIdentityTarget(event.identityId);
  if (!target) return;
  const tabs = await chrome.tabs.query({});
  await Promise.allSettled(
    tabs
      .filter((tab): tab is chrome.tabs.Tab & { id: number } => {
        if (typeof tab.id !== 'number') return false;
        const resolvedUrl = tab.url || tabUrls.get(tab.id);
        return shouldDeliverMailToTabUrl(resolvedUrl, target);
      })
      .map((tab) => chrome.tabs.sendMessage(tab.id, { type: 'CLAVIS_MAIL', event })),
  );
}

async function onApprovalRequested(
  event: Extract<RealtimeEvent, { type: 'gateway.approval_requested' }>,
): Promise<void> {
  pendingApprovalIds.add(event.approvalId);
  await setAlertBadge('!');
  const tabs = await chrome.tabs.query({ active: true });
  await Promise.allSettled(
    tabs
      .filter((tab) => typeof tab.id === 'number')
      .map((tab) => chrome.tabs.sendMessage(tab.id!, { type: 'CLAVIS_APPROVAL', event })),
  );
}

async function onApprovalResolved(
  event: Extract<RealtimeEvent, { type: 'gateway.approval_resolved' }>,
): Promise<void> {
  pendingApprovalIds.delete(event.approvalId);
  if (pendingApprovalIds.size === 0) {
    await chrome.action.setBadgeText({ text: '' });
  }
  const tabs = await chrome.tabs.query({});
  await Promise.allSettled(
    tabs
      .filter((tab) => typeof tab.id === 'number')
      .map((tab) =>
        chrome.tabs.sendMessage(tab.id!, { type: 'CLAVIS_APPROVAL_RESOLVED', event }),
      ),
  );
}

async function setAlertBadge(text: string): Promise<void> {
  await chrome.action.setBadgeBackgroundColor({ color: '#ddaf5e' });
  if (typeof chrome.action.setBadgeTextColor === 'function') {
    await chrome.action.setBadgeTextColor({ color: '#07080b' });
  }
  await chrome.action.setBadgeText({ text });
}

async function broadcastStatus(): Promise<void> {
  const current = await status();
  const tabs = await chrome.tabs.query({});
  await Promise.allSettled(
    tabs
      .filter((tab) => typeof tab.id === 'number')
      .map((tab) => chrome.tabs.sendMessage(tab.id!, { type: 'CLAVIS_STATUS', status: current })),
  );
}

if (typeof chrome !== 'undefined' && chrome.alarms?.onAlarm) {
  chrome.alarms.onAlarm.addListener((alarm) => {
    if (alarm.name === REALTIME_ALARM) void ensureRealtime();
    if (alarm.name === AUTO_LOCK_ALARM) {
      void lockVault().then(() => broadcastStatus());
    }
  });
}

if (typeof chrome !== 'undefined' && chrome.runtime?.onInstalled) {
  chrome.runtime.onInstalled.addListener(() => {
    void chrome.alarms.create(REALTIME_ALARM, { periodInMinutes: KEEPALIVE_MINUTES });
    void ensureRealtime();
  });
}

if (typeof chrome !== 'undefined' && chrome.runtime?.onStartup) {
  chrome.runtime.onStartup.addListener(() => {
    void chrome.alarms.create(REALTIME_ALARM, { periodInMinutes: KEEPALIVE_MINUTES });
    void ensureRealtime();
  });
}

export function handleTabUpdated(
  tabId: number,
  changeInfo: { status?: string; url?: string },
): void {
  if (typeof changeInfo.url === 'string') {
    if (/^https?:\/\//i.test(changeInfo.url)) {
      tabUrls.set(tabId, changeInfo.url);
    } else {
      tabUrls.delete(tabId);
    }
  } else if (changeInfo.status === 'loading') {
    tabUrls.delete(tabId);
  }
}

export function handleTabRemoved(tabId: number): void {
  tabUrls.delete(tabId);
}

if (typeof chrome !== 'undefined' && chrome.tabs?.onUpdated) {
  chrome.tabs.onUpdated.addListener((tabId, changeInfo) => {
    handleTabUpdated(tabId, changeInfo);
  });
}

if (typeof chrome !== 'undefined' && chrome.tabs?.onRemoved) {
  chrome.tabs.onRemoved.addListener((tabId) => {
    handleTabRemoved(tabId);
  });
}

if (typeof self !== 'undefined' && typeof self.addEventListener === 'function') {
  self.addEventListener('online', () => {
    void getConfig().then((cfg) => {
      if (!cfg) return;
      void syncAllCachedVaults(cfg);
      void ensureRealtime();
    });
  });
}

if (typeof chrome !== 'undefined' && chrome.storage?.local) {
  void ensureRealtime();
}
