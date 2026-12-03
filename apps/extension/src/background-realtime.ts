import { API_PATHS, type RealtimeEvent } from '@clavis/shared/types';
import { extensionApi } from './lib/api';
import { shouldDeliverMailToTabUrl } from './lib/sender-trust';
import {
  addPendingApprovalId,
  getConfig,
  getIdentityTarget,
  getObservedTabUrls,
  rememberIdentityTarget,
  rememberLatestMail,
  removePendingApprovalId,
  type IdentityMailTarget,
} from './lib/storage';
import { syncAllCachedVaults } from './lib/vault';

export const REALTIME_ALARM = 'clavis-realtime';
export const REALTIME_KEEPALIVE_MINUTES = 1;

const INITIAL_BACKOFF_MS = 2000;
const MAX_BACKOFF_MS = 30_000;
const IDENTITY_LOOKUP_TIMEOUT_MS = 3000;

export interface BackgroundRealtimeCallbacks {
  onConnectionStateChange?: () => void;
}

export interface BackgroundRealtimeController {
  ensureConnected: () => Promise<void>;
  close: () => void;
  resetForTest: () => void;
  isConnected: () => boolean;
  getLastError: () => string | null;
}

async function setAlertBadge(text: string): Promise<void> {
  await chrome.action.setBadgeBackgroundColor({ color: '#ddaf5e' });
  if (typeof chrome.action.setBadgeTextColor === 'function') {
    await chrome.action.setBadgeTextColor({ color: '#07080b' });
  }
  await chrome.action.setBadgeText({ text });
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
  const [tabs, observedTabUrls] = await Promise.all([
    chrome.tabs.query({}),
    getObservedTabUrls(),
  ]);
  await Promise.allSettled(
    tabs
      .filter((tab): tab is chrome.tabs.Tab & { id: number } => {
        if (typeof tab.id !== 'number') return false;
        const resolvedUrl = tab.url || observedTabUrls.get(tab.id);
        return shouldDeliverMailToTabUrl(resolvedUrl, target);
      })
      .map((tab) => chrome.tabs.sendMessage(tab.id, { type: 'CLAVIS_MAIL', event })),
  );
}

export async function onApprovalRequested(
  event: Extract<RealtimeEvent, { type: 'gateway.approval_requested' }>,
): Promise<void> {
  await addPendingApprovalId(event.approvalId);
  await setAlertBadge('!');
  const tabs = await chrome.tabs.query({ active: true });
  await Promise.allSettled(
    tabs
      .filter((tab) => typeof tab.id === 'number')
      .map((tab) => chrome.tabs.sendMessage(tab.id!, { type: 'CLAVIS_APPROVAL', event })),
  );
}

export async function onApprovalResolved(
  event: Extract<RealtimeEvent, { type: 'gateway.approval_resolved' }>,
): Promise<void> {
  const remaining = await removePendingApprovalId(event.approvalId);
  if (remaining === 0) {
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

export function createBackgroundRealtime(
  callbacks: BackgroundRealtimeCallbacks = {},
): BackgroundRealtimeController {
  let socket: WebSocket | null = null;
  let connecting = false;
  let retryTimer: ReturnType<typeof setTimeout> | null = null;
  let backoffMs = INITIAL_BACKOFF_MS;
  let realtimeConnected = false;
  let lastError: string | null = null;

  function scheduleReconnect(): void {
    if (retryTimer) return;
    retryTimer = setTimeout(() => {
      retryTimer = null;
      void ensureConnected();
    }, backoffMs);
    backoffMs = Math.min(MAX_BACKOFF_MS, Math.round(backoffMs * 1.7));
  }

  function close(): void {
    if (retryTimer) {
      clearTimeout(retryTimer);
      retryTimer = null;
    }
    if (socket) {
      socket.onopen = null;
      socket.onmessage = null;
      socket.onerror = null;
      socket.onclose = null;
      socket.close();
      socket = null;
    }
    realtimeConnected = false;
  }

  async function ensureConnected(): Promise<void> {
    if (connecting || socket?.readyState === WebSocket.OPEN) return;
    const config = await getConfig();
    if (!config) return;
    connecting = true;
    try {
      const { ticket } = await extensionApi.realtimeTicket(config);
      const wsBase = config.apiBaseUrl.replace(/^http/, 'ws');
      const ws = new WebSocket(
        `${wsBase}${API_PATHS.realtimeWs}?ticket=${encodeURIComponent(ticket)}`,
      );
      socket = ws;

      ws.onopen = () => {
        if (socket !== ws) return;
        const changed = !realtimeConnected || lastError !== null;
        realtimeConnected = true;
        lastError = null;
        backoffMs = INITIAL_BACKOFF_MS;
        void chrome.alarms.create(REALTIME_ALARM, {
          periodInMinutes: REALTIME_KEEPALIVE_MINUTES,
        });
        if (changed) callbacks.onConnectionStateChange?.();
      };

      ws.onmessage = (event) => {
        if (socket !== ws || typeof event.data !== 'string') return;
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
        if (socket !== ws) return;
        lastError = 'Realtime connection failed';
      };

      ws.onclose = () => {
        if (socket !== ws) return;
        const wasConnected = realtimeConnected;
        realtimeConnected = false;
        socket = null;
        if (wasConnected) callbacks.onConnectionStateChange?.();
        scheduleReconnect();
      };
    } catch (error) {
      lastError = error instanceof Error ? error.message : 'Realtime connection failed';
      scheduleReconnect();
    } finally {
      connecting = false;
    }
  }

  function resetForTest(): void {
    close();
    connecting = false;
    backoffMs = INITIAL_BACKOFF_MS;
    lastError = null;
  }

  return {
    ensureConnected,
    close,
    resetForTest,
    isConnected: () => realtimeConnected,
    getLastError: () => lastError,
  };
}
