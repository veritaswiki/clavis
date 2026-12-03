import {
  parseLocalePreference,
  type IdentityDTO,
  type LocalePreference,
  type MailSummaryDTO,
  type VaultItemDTO,
} from '@clavis/shared';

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
  await chrome.storage.session.set({ [`${LATEST_PREFIX}${identityId}`]: message });
}

export async function getLatestMail(identityId: string): Promise<MailSummaryDTO | null> {
  const key = `${LATEST_PREFIX}${identityId}`;
  const result = await chrome.storage.session.get(key);
  return (result[key] as MailSummaryDTO | undefined) ?? null;
}

export async function rememberIdentityTarget(
  identity: Pick<IdentityDTO, 'id' | 'origin' | 'registrableDomain' | 'site'>,
): Promise<void> {
  const target: IdentityMailTarget = {
    origin: identity.origin,
    registrableDomain: identity.registrableDomain,
    site: identity.site,
  };
  await chrome.storage.session.set({ [`${IDENTITY_TARGET_PREFIX}${identity.id}`]: target });
}

export async function getIdentityTarget(identityId: string): Promise<IdentityMailTarget | null> {
  const key = `${IDENTITY_TARGET_PREFIX}${identityId}`;
  const result = await chrome.storage.session.get(key);
  const target = result[key] as IdentityMailTarget | undefined;
  if (!target || typeof target.origin !== 'string') return null;
  return target;
}

export async function clearSessionMailState(): Promise<void> {
  const all = await chrome.storage.session.get(null);
  const keys = Object.keys(all).filter(
    (key) => key.startsWith(LATEST_PREFIX) || key.startsWith(IDENTITY_TARGET_PREFIX),
  );
  if (keys.length > 0) await chrome.storage.session.remove(keys);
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
