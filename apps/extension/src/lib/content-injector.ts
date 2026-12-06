/**
 * Fail-closed on-demand content script injector backed by MV3 `activeTab` + `scripting`.
 * Replaces unconditional site-wide static `content_scripts` injection so `content.js`
 * only runs on the active HTTP(S) tab after an explicit user interaction.
 */
export function isInjectableHttpUrl(url: string | null | undefined): boolean {
  if (!url) return false;
  try {
    const parsed = new URL(url);
    return parsed.protocol === 'https:' || parsed.protocol === 'http:';
  } catch {
    return false;
  }
}

export async function ensureActiveTabContentScript(
  tab: { id?: number; url?: string } | null | undefined,
): Promise<boolean> {
  if (!tab || typeof tab.id !== 'number' || !Number.isInteger(tab.id) || tab.id < 0) {
    return false;
  }
  if (!isInjectableHttpUrl(tab.url)) {
    return false;
  }
  const executeScript =
    typeof chrome !== 'undefined' ? chrome.scripting?.executeScript : undefined;
  if (typeof executeScript !== 'function') {
    return false;
  }
  try {
    await executeScript({
      target: { tabId: tab.id, allFrames: false },
      files: ['content.js'],
    });
    return true;
  } catch {
    // Restricted pages (Chrome Web Store, PDF viewer, etc.) reject scripting cleanly.
    return false;
  }
}
