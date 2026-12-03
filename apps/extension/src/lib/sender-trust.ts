import { compareOrigins, isAllowedKeyCaptureOrigin, parseSiteOrigin } from '@clavis/shared';
import { ExtensionApiError } from './api';
import type { IdentityMailTarget } from './storage';

const HTTP_URL_RE = /^https?:\/\//i;
const CONTROL_CHAR_RE = /[\u0000-\u001f\u007f]/;

export function isHttpUrl(rawUrl: string): boolean {
  return HTTP_URL_RE.test(rawUrl);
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

export function requireExtensionUiSender(sender: chrome.runtime.MessageSender): void {
  if (!isTrustedExtensionUiSender(sender)) {
    throw new ExtensionApiError(
      403,
      'forbidden_sender',
      'This action is only available from the Clavis popup or options page',
    );
  }
}

export function requireKeyCaptureOrigin(
  sender: chrome.runtime.MessageSender,
  options: { allowNonTab: boolean },
): void {
  if (options.allowNonTab) {
    if (sender.tab && !isAllowedKeyCaptureOrigin(sender.tab.url)) {
      throw new ExtensionApiError(
        403,
        'origin_not_allowed',
        'API key capture is only available on trusted HTTPS developer portals',
      );
    }
    return;
  }
  if (!sender.tab?.url || !isAllowedKeyCaptureOrigin(sender.tab.url)) {
    throw new ExtensionApiError(
      403,
      'origin_not_allowed',
      'API key capture is only allowed from trusted HTTPS developer portals',
    );
  }
}

export function resolveSafeConsolePath(rawPath?: string): string {
  if (!rawPath || !rawPath.startsWith('/')) return '/';
  if (rawPath.startsWith('//') || rawPath.startsWith('/\\')) return '/';
  if (CONTROL_CHAR_RE.test(rawPath)) return '/';
  try {
    const parsed = new URL(rawPath, 'https://clavis.invalid');
    if (parsed.origin !== 'https://clavis.invalid') return '/';
    return `${parsed.pathname}${parsed.search}${parsed.hash}`;
  } catch {
    return '/';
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
