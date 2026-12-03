/**
 * Pure Chromium MV3 -> Firefox MV3 manifest transformer (Gecko >= 121).
 * Shared by `build-firefox.mjs` and the extension unit test suite.
 */
export const FIREFOX_GECKO_ID = 'clavis@clavis.wiki';
export const FIREFOX_MIN_VERSION = '121.0';

/**
 * @param {Record<string, unknown>} chromeManifest
 * @returns {Record<string, unknown>}
 */
export function transformManifestForFirefox(chromeManifest) {
  const manifest = structuredClone(chromeManifest);
  delete manifest.minimum_chrome_version;

  if (typeof manifest.options_page === 'string' && manifest.options_page.trim().length > 0) {
    manifest.options_ui = {
      page: manifest.options_page,
      open_in_tab: true,
    };
    delete manifest.options_page;
  }

  const bg = manifest.background;
  if (bg && typeof bg === 'object' && !Array.isArray(bg)) {
    const sw = typeof bg.service_worker === 'string' ? bg.service_worker : 'background.js';
    const nextBg = { scripts: [sw] };
    if (typeof bg.type === 'string') {
      nextBg.type = bg.type;
    }
    manifest.background = nextBg;
  }

  manifest.browser_specific_settings = {
    gecko: {
      id: FIREFOX_GECKO_ID,
      strict_min_version: FIREFOX_MIN_VERSION,
      data_collection_permissions: {
        required: ['none'],
      },
    },
  };

  return manifest;
}
