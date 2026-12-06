import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { CLAVIS_VERSION } from '@clavis/shared';
import chromeManifest from '../public/manifest.json';
import {
  FIREFOX_GECKO_ID,
  FIREFOX_MIN_VERSION,
  transformManifestForFirefox,
} from '../scripts/firefox-manifest.mjs';

const EXT_PUBLIC_DIR = join(dirname(fileURLToPath(import.meta.url)), '../public');

describe('Chrome & Firefox MV3 extension manifest compliance', () => {
  it('satisfies Chrome Web Store MV3 metadata, minimal permissions, and crisp PNG icon dimensions', () => {
    expect(chromeManifest.manifest_version).toBe(3);
    expect(chromeManifest.version).toBe(CLAVIS_VERSION);
    expect(chromeManifest.homepage_url).toBe('https://clavis.wiki');
    expect(chromeManifest.description.length).toBeGreaterThan(20);
    expect(chromeManifest.description.length).toBeLessThanOrEqual(132);
    expect(chromeManifest.permissions).toEqual(['storage', 'alarms', 'activeTab', 'scripting']);
    expect(chromeManifest.optional_host_permissions).toEqual([
      'https://*/*',
      'http://localhost/*',
      'http://127.0.0.1/*',
    ]);
    expect((chromeManifest as Record<string, unknown>).content_scripts).toBeUndefined();
    expect((chromeManifest as Record<string, unknown>).host_permissions).toBeUndefined();

    for (const size of [16, 32, 48, 128] as const) {
      const iconRel = chromeManifest.icons[String(size) as keyof typeof chromeManifest.icons];
      expect(iconRel).toBe(`icons/icon-${size}.png`);
      expect(
        chromeManifest.action.default_icon[
          String(size) as keyof typeof chromeManifest.action.default_icon
        ],
      ).toBe(iconRel);
      const buf = readFileSync(join(EXT_PUBLIC_DIR, iconRel));
      // PNG magic header + exact IHDR width/height
      expect(buf.subarray(0, 8)).toEqual(Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]));
      expect(buf.readUInt32BE(16)).toBe(size);
      expect(buf.readUInt32BE(20)).toBe(size);
      expect(buf.length).toBeGreaterThan(size === 16 ? 500 : 1200);
    }
  });

  it('converts Chromium service_worker manifest cleanly to Firefox MV3 gecko manifest', () => {
    const firefoxManifest = transformManifestForFirefox(
      chromeManifest as Record<string, unknown>,
    );

    expect(firefoxManifest.manifest_version).toBe(3);
    expect(firefoxManifest.version).toBe(CLAVIS_VERSION);
    expect(chromeManifest.homepage_url).toBe('https://clavis.wiki');
    expect(firefoxManifest.homepage_url).toBe('https://clavis.wiki');
    expect(firefoxManifest.minimum_chrome_version).toBeUndefined();
    expect(firefoxManifest.options_page).toBeUndefined();
    expect(firefoxManifest.options_ui).toEqual({
      page: 'options.html',
      open_in_tab: true,
    });

    const background = firefoxManifest.background as {
      scripts?: string[];
      type?: string;
      service_worker?: string;
    };
    expect(background.service_worker).toBeUndefined();
    expect(background.scripts).toEqual(['background.js']);
    expect(background.type).toBe('module');

    const gecko = (
      firefoxManifest.browser_specific_settings as {
        gecko: {
          id: string;
          strict_min_version: string;
          data_collection_permissions: { required: string[] };
        };
      }
    ).gecko;
    expect(gecko.id).toBe(FIREFOX_GECKO_ID);
    expect(gecko.id).toBe('clavis@clavis.wiki');
    expect(gecko.strict_min_version).toBe(FIREFOX_MIN_VERSION);
    expect(gecko.data_collection_permissions).toEqual({ required: ['none'] });

    expect(firefoxManifest.permissions).toEqual(chromeManifest.permissions);
    expect(firefoxManifest.optional_host_permissions).toEqual(
      chromeManifest.optional_host_permissions,
    );
    expect(firefoxManifest.content_scripts).toBeUndefined();
  });
});
