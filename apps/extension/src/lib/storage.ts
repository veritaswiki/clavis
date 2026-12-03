import { parseLocalePreference, type LocalePreference } from '@clavis/shared/i18n';
import type { IdentityDTO, MailSummaryDTO, VaultItemDTO } from '@clavis/shared/types';

export interface IdentityMailTarget {
  origin: string;
  registrableDomain: string;
  site: string;
}

export interface CachedVaultSlice {
  revision: number;
  items: VaultItemDTO[];
  updatedAt: number;
}

export interface ClavisConfig {
  apiBaseUrl: string;
  token: string;
  ownerEmail: string;
  label: string;
  pairedAt: string;
}

const CONFIG_KEY = 'clavis:config';
const COPILOT_KEY = 'clavis:copilot-mode';
const LOCALE_KEY = 'clavis:locale';
const VAULT_KEY = 'clavis:vault-key';
const VAULT_ACCOUNT_ID = 'clavis:vault-account-id';
const VAULT_BRIDGE_KEY = 'clavis:vault-bridge-key';
const LATEST_PREFIX = 'clavis:latest:';
const IDENTITY_TARGET_PREFIX = 'clavis:identity-target:';
const VAULT_CACHE_PREFIX = 'clavis:vault-cache:';
const PENDING_APPROVALS_KEY = 'clavis:pending-approvals';
const TAB_URLS_KEY = 'clavis:tab-urls';

const fallbackPendingApprovalIds = new Set<string>();
const fallbackTabUrls = new Map<number, string>();
let pendingApprovalsQueue: Promise<unknown> = Promise.resolve();
let tabUrlsQueue: Promise<unknown> = Promise.resolve();

function getSessionStorageArea(): chrome.storage.StorageArea | null {
  if (typeof chrome === 'undefined') return null;
  const area = chrome.storage?.session;
  if (
    !area ||
    typeof area.get !== 'function' ||
    typeof area.set !== 'function' ||
    typeof area.remove !== 'function'
  ) {
    return null;
  }
  return area;
}

function enqueuePendingApprovals<T>(task: () => Promise<T>): Promise<T> {
  const next = pendingApprovalsQueue.catch(() => undefined).then(task);
  pendingApprovalsQueue = next;
  return next;
}

function enqueueTabUrls<T>(task: () => Promise<T>): Promise<T> {
  const next = tabUrlsQueue.catch(() => undefined).then(task);
  tabUrlsQueue = next;
  return next;
}

export async function getCopilotMode(): Promise<boolean> {
  const result = await chrome.storage.local.get(COPILOT_KEY);
  return result[COPILOT_KEY] === true;
}

export async function setCopilotMode(enabled: boolean): Promise<void> {
  await chrome.storage.local.set({ [COPILOT_KEY]: Boolean(enabled) });
}

export async function getLocalePreference(): Promise<LocalePreference> {
  const result = await chrome.storage.local.get(LOCALE_KEY);
  return parseLocalePreference(result[LOCALE_KEY]);
}

export async function setLocalePreference(preference: LocalePreference): Promise<void> {
  const normalized = parseLocalePreference(preference);
  if (normalized === 'auto') {
    await chrome.storage.local.remove(LOCALE_KEY);
  } else {
    await chrome.storage.local.set({ [LOCALE_KEY]: normalized });
  }
}

export async function getConfig(): Promise<ClavisConfig | null> {
  const result = await chrome.storage.local.get(CONFIG_KEY);
  const config = result[CONFIG_KEY] as ClavisConfig | undefined;
  if (!config?.token || !config.apiBaseUrl) return null;
  return config;
}

export async function setConfig(config: ClavisConfig): Promise<void> {
  await chrome.storage.local.set({ [CONFIG_KEY]: config });
}

export async function clearConfig(): Promise<void> {
  await chrome.storage.local.remove(CONFIG_KEY);
}

export async function getVaultRawKey(): Promise<string | null> {
  const result = await chrome.storage.session.get(VAULT_KEY);
  return (result[VAULT_KEY] as string | undefined) ?? null;
}

export async function setVaultRawKey(
  raw: string,
  meta: { accountId?: string | null; bridgeKeyRaw?: string | null } = {},
): Promise<void> {
  const payload: Record<string, unknown> = { [VAULT_KEY]: raw };
  if (meta.accountId) payload[VAULT_ACCOUNT_ID] = meta.accountId;
  if (meta.bridgeKeyRaw) payload[VAULT_BRIDGE_KEY] = meta.bridgeKeyRaw;
  await chrome.storage.session.set(payload);
}

export async function getVaultSessionMeta(): Promise<{
  accountId: string | null;
  bridgeKeyRaw: string | null;
}> {
  const result = await chrome.storage.session.get([VAULT_ACCOUNT_ID, VAULT_BRIDGE_KEY]);
  return {
    accountId: (result[VAULT_ACCOUNT_ID] as string | undefined) ?? null,
    bridgeKeyRaw: (result[VAULT_BRIDGE_KEY] as string | undefined) ?? null,
  };
}

export async function clearVaultRawKey(): Promise<void> {
  await chrome.storage.session.remove([VAULT_KEY, VAULT_ACCOUNT_ID, VAULT_BRIDGE_KEY]);
}

export async function rememberLatestMail(identityId: string, message: MailSummaryDTO): Promise<void> {
  const area = getSessionStorageArea();
  if (!area) return;
  await area.set({ [`${LATEST_PREFIX}${identityId}`]: message });
}

export async function getLatestMail(identityId: string): Promise<MailSummaryDTO | null> {
  const area = getSessionStorageArea();
  if (!area) return null;
  const key = `${LATEST_PREFIX}${identityId}`;
  const result = await area.get(key);
  return (result[key] as MailSummaryDTO | undefined) ?? null;
}

export async function rememberIdentityTarget(
  identity: Pick<IdentityDTO, 'id' | 'origin' | 'registrableDomain' | 'site'>,
): Promise<void> {
  const area = getSessionStorageArea();
  if (!area) return;
  const target: IdentityMailTarget = {
    origin: identity.origin,
    registrableDomain: identity.registrableDomain,
    site: identity.site,
  };
  await area.set({ [`${IDENTITY_TARGET_PREFIX}${identity.id}`]: target });
}

export async function getIdentityTarget(identityId: string): Promise<IdentityMailTarget | null> {
  const area = getSessionStorageArea();
  if (!area) return null;
  const key = `${IDENTITY_TARGET_PREFIX}${identityId}`;
  const result = await area.get(key);
  const target = result[key] as IdentityMailTarget | undefined;
  if (!target || typeof target.origin !== 'string') return null;
  return target;
}

export async function clearSessionMailState(): Promise<void> {
  const area = getSessionStorageArea();
  if (!area) return;
  const all = await area.get(null);
  const keys = Object.keys(all).filter(
    (key) => key.startsWith(LATEST_PREFIX) || key.startsWith(IDENTITY_TARGET_PREFIX),
  );
  if (keys.length > 0) await area.remove(keys);
}

export async function getVaultCache(identityId: string): Promise<CachedVaultSlice | null> {
  const key = `${VAULT_CACHE_PREFIX}${identityId}`;
  const result = await chrome.storage.session.get(key);
  const slice = result[key] as CachedVaultSlice | undefined;
  if (!slice || !Array.isArray(slice.items) || typeof slice.revision !== 'number') return null;
  return slice;
}

export async function setVaultCache(identityId: string, slice: CachedVaultSlice): Promise<void> {
  await chrome.storage.session.set({ [`${VAULT_CACHE_PREFIX}${identityId}`]: slice });
}

export async function listCachedVaultIdentityIds(): Promise<string[]> {
  const all = await chrome.storage.session.get(null);
  return Object.keys(all)
    .filter((key) => key.startsWith(VAULT_CACHE_PREFIX))
    .map((key) => key.slice(VAULT_CACHE_PREFIX.length));
}

export async function clearAllVaultCaches(): Promise<void> {
  const all = await chrome.storage.session.get(null);
  const keys = Object.keys(all).filter((key) => key.startsWith(VAULT_CACHE_PREFIX));
  if (keys.length > 0) await chrome.storage.session.remove(keys);
}

async function readPendingApprovalSet(): Promise<{ area: chrome.storage.StorageArea | null; ids: Set<string> }> {
  const area = getSessionStorageArea();
  if (!area) {
    return { area: null, ids: new Set(fallbackPendingApprovalIds) };
  }
  try {
    const result = await area.get(PENDING_APPROVALS_KEY);
    const raw = result[PENDING_APPROVALS_KEY];
    const ids = new Set<string>();
    if (Array.isArray(raw)) {
      for (const item of raw) {
        if (typeof item === 'string' && item.length > 0) ids.add(item);
      }
    }
    return { area, ids };
  } catch {
    return { area: null, ids: new Set(fallbackPendingApprovalIds) };
  }
}

async function writePendingApprovalSet(
  area: chrome.storage.StorageArea | null,
  ids: Set<string>,
): Promise<void> {
  if (area) {
    try {
      if (ids.size === 0) {
        await area.remove(PENDING_APPROVALS_KEY);
      } else {
        await area.set({ [PENDING_APPROVALS_KEY]: [...ids] });
      }
      return;
    } catch {
      // Fall through to in-memory fallback when storage.session fails at runtime.
    }
  }
  fallbackPendingApprovalIds.clear();
  for (const id of ids) fallbackPendingApprovalIds.add(id);
}

export function addPendingApprovalId(approvalId: string): Promise<number> {
  return enqueuePendingApprovals(async () => {
    const { area, ids } = await readPendingApprovalSet();
    ids.add(approvalId);
    await writePendingApprovalSet(area, ids);
    return ids.size;
  });
}

export function removePendingApprovalId(approvalId: string): Promise<number> {
  return enqueuePendingApprovals(async () => {
    const { area, ids } = await readPendingApprovalSet();
    ids.delete(approvalId);
    await writePendingApprovalSet(area, ids);
    return ids.size;
  });
}

export function listPendingApprovalIds(): Promise<string[]> {
  return enqueuePendingApprovals(async () => {
    const { ids } = await readPendingApprovalSet();
    return [...ids];
  });
}

export function clearPendingApprovalIds(): Promise<void> {
  return enqueuePendingApprovals(async () => {
    fallbackPendingApprovalIds.clear();
    const area = getSessionStorageArea();
    if (!area) return;
    try {
      await area.remove(PENDING_APPROVALS_KEY);
    } catch {
      // Ignore fallback storage errors.
    }
  });
}

async function readObservedTabUrlMap(): Promise<{
  area: chrome.storage.StorageArea | null;
  urls: Map<number, string>;
}> {
  const area = getSessionStorageArea();
  if (!area) {
    return { area: null, urls: new Map(fallbackTabUrls) };
  }
  try {
    const result = await area.get(TAB_URLS_KEY);
    const raw = result[TAB_URLS_KEY];
    const urls = new Map<number, string>();
    if (raw && typeof raw === 'object' && !Array.isArray(raw)) {
      for (const [key, value] of Object.entries(raw as Record<string, unknown>)) {
        const tabId = Number(key);
        if (Number.isInteger(tabId) && typeof value === 'string' && value.length > 0) {
          urls.set(tabId, value);
        }
      }
    }
    return { area, urls };
  } catch {
    return { area: null, urls: new Map(fallbackTabUrls) };
  }
}

async function writeObservedTabUrlMap(
  area: chrome.storage.StorageArea | null,
  urls: Map<number, string>,
): Promise<void> {
  if (area) {
    try {
      if (urls.size === 0) {
        await area.remove(TAB_URLS_KEY);
      } else {
        const serialized: Record<string, string> = {};
        for (const [tabId, url] of urls.entries()) {
          serialized[String(tabId)] = url;
        }
        await area.set({ [TAB_URLS_KEY]: serialized });
      }
      return;
    } catch {
      // Fall through to in-memory fallback when storage.session fails at runtime.
    }
  }
  fallbackTabUrls.clear();
  for (const [tabId, url] of urls.entries()) fallbackTabUrls.set(tabId, url);
}

export function setObservedTabUrl(tabId: number, url: string): Promise<void> {
  return enqueueTabUrls(async () => {
    const { area, urls } = await readObservedTabUrlMap();
    if (urls.get(tabId) === url) return;
    urls.set(tabId, url);
    await writeObservedTabUrlMap(area, urls);
  });
}

export function deleteObservedTabUrl(tabId: number): Promise<void> {
  return enqueueTabUrls(async () => {
    const { area, urls } = await readObservedTabUrlMap();
    if (!urls.has(tabId)) return;
    urls.delete(tabId);
    await writeObservedTabUrlMap(area, urls);
  });
}

export function getObservedTabUrls(): Promise<Map<number, string>> {
  return enqueueTabUrls(async () => {
    const { urls } = await readObservedTabUrlMap();
    return urls;
  });
}

export function clearObservedTabUrls(): Promise<void> {
  return enqueueTabUrls(async () => {
    fallbackTabUrls.clear();
    const area = getSessionStorageArea();
    if (!area) return;
    try {
      await area.remove(TAB_URLS_KEY);
    } catch {
      // Ignore fallback storage errors.
    }
  });
}

/**
 * Resets only in-memory fallback state (preserving `chrome.storage.session` so tests can
 * simulate MV3 Service Worker suspension/restart cleanly).
 */
export function resetVolatileSessionFallbackForTest(): void {
  fallbackPendingApprovalIds.clear();
  fallbackTabUrls.clear();
  pendingApprovalsQueue = Promise.resolve();
  tabUrlsQueue = Promise.resolve();
}
