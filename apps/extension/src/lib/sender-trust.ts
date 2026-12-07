import { isAllowedKeyCaptureOrigin } from '@clavis/shared/gateway/providers';
import { compareOrigins, parseSiteOrigin } from '@clavis/shared/origin';
import { ExtensionApiError } from './api';
import type { IdentityMailTarget } from './storage';

const HTTP_URL_RE = /^https?:\/\//i;

export function isHttpUrl(rawUrl: string): boolean {
  return HTTP_URL_RE.test(rawUrl);
}

function parseHttpOrigin(rawUrl: string): string | null {
  try {
    const parsed = new URL(rawUrl);
    if ((parsed.protocol !== 'https:' && parsed.protocol !== 'http:') || parsed.origin === 'null') {
      return null;
    }
    return parsed.origin;
  } catch {
    return null;
  }
}

export function assertSameExtensionSender(sender: chrome.runtime.MessageSender): void {
  if (sender.id && chrome.runtime?.id && sender.id !== chrome.runtime.id) {
    throw new ExtensionApiError(
      403,
      'forbidden_sender',
      'Messages from foreign extensions are not allowed',
    );
  }
}

export function parseExtensionOriginKey(
  rawUrl: string,
): { key: string; pathname: string } | null {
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
    if (sender.url) {
      if (!ext) return false;
      const parsedSender = parseExtensionOriginKey(sender.url);
      return (
        parsedSender !== null &&
        parsedSender.key === ext.key &&
        (parsedSender.pathname === '/popup.html' || parsedSender.pathname === '/options.html')
      );
    }
    return Boolean(sender.id && chrome.runtime?.id && sender.id === chrome.runtime.id);
  }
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

export function requireExtensionUiSender(sender: chrome.runtime.MessageSender): void {
  if (!isTrustedExtensionUiSender(sender)) {
    throw new ExtensionApiError(
      403,
      'forbidden_sender',
      'This action is only available from the Clavis popup or options page',
    );
  }
}

export function requireTopFrameOriginMatch(
  sender: chrome.runtime.MessageSender,
  claimedOrigin: string,
): string {
  assertSameExtensionSender(sender);
  if (!sender.tab) {
    if (!isTrustedExtensionUiSender(sender)) {
      throw new ExtensionApiError(
        403,
        'forbidden_sender',
        'This action is only available from the Clavis popup or options page',
      );
    }
    const claimed = parseHttpOrigin(claimedOrigin);
    if (!claimed) {
      throw new ExtensionApiError(400, 'invalid_origin', 'Invalid credential origin');
    }
    return claimed;
  }
  if (typeof sender.frameId === 'number' && sender.frameId !== 0) {
    throw new ExtensionApiError(
      403,
      'subframe_not_allowed',
      'Credential autofill is only allowed in top-level frames',
    );
  }
  const senderUrl = sender.url ?? sender.tab.url;
  const senderOrigin = typeof senderUrl === 'string' ? parseHttpOrigin(senderUrl) : null;
  const claimed = parseHttpOrigin(claimedOrigin);
  if (!senderOrigin || !claimed || senderOrigin !== claimed) {
    throw new ExtensionApiError(
      403,
      'origin_mismatch',
      'Sender origin does not match requested credential origin',
    );
  }
  return senderOrigin;
}

export function requireKeyCaptureOrigin(
  sender: chrome.runtime.MessageSender,
  options: { allowNonTab: boolean },
): void {
  assertSameExtensionSender(sender);
  if (options.allowNonTab && !sender.tab) {
    requireExtensionUiSender(sender);
    return;
  }
  if (typeof sender.frameId === 'number' && sender.frameId !== 0) {
    throw new ExtensionApiError(
      403,
      'origin_not_allowed',
      'API key capture is only allowed from top-level trusted HTTPS developer portals',
    );
  }
  const senderUrl = sender.url ?? sender.tab?.url;
  if (
    !sender.tab ||
    !senderUrl ||
    !isAllowedKeyCaptureOrigin(senderUrl) ||
    (sender.tab.url !== undefined && !isAllowedKeyCaptureOrigin(sender.tab.url))
  ) {
    throw new ExtensionApiError(
      403,
      'origin_not_allowed',
      options.allowNonTab
        ? 'API key capture is only available on trusted HTTPS developer portals'
        : 'API key capture is only allowed from trusted HTTPS developer portals',
    );
  }
}

export function extractHttpTabSender(
  sender: chrome.runtime.MessageSender,
): { tabId: number; url: string } | null {
  const tabId = sender.tab?.id;
  if (typeof tabId !== 'number') return null;
  const senderUrl = sender.url ?? sender.tab?.url;
  if (typeof senderUrl !== 'string' || !isHttpUrl(senderUrl)) return null;
  return { tabId, url: senderUrl };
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
