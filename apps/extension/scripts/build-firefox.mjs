#!/usr/bin/env node
import { cpSync, existsSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { transformManifestForFirefox } from './firefox-manifest.mjs';

const EXT_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const CHROME_DIST = join(EXT_ROOT, 'dist');
const FIREFOX_DIST = join(EXT_ROOT, 'dist-firefox');
const CHROME_MANIFEST = join(CHROME_DIST, 'manifest.json');

if (!existsSync(CHROME_MANIFEST)) {
  console.error('Missing apps/extension/dist/manifest.json. Run `pnpm build:extension` first.');
  process.exit(1);
}

rmSync(FIREFOX_DIST, { recursive: true, force: true });
cpSync(CHROME_DIST, FIREFOX_DIST, { recursive: true });

const chromeManifest = JSON.parse(readFileSync(CHROME_MANIFEST, 'utf8'));
const firefoxManifest = transformManifestForFirefox(chromeManifest);
writeFileSync(
  join(FIREFOX_DIST, 'manifest.json'),
  `${JSON.stringify(firefoxManifest, null, 2)}\n`,
  'utf8',
);

console.log(
  `✓ Built Firefox MV3 extension in apps/extension/dist-firefox (v${firefoxManifest.version}, gecko ${firefoxManifest.browser_specific_settings.gecko.id})`,
);
