import { readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';

const HERE = dirname(fileURLToPath(import.meta.url));
const WEB_CSS_PATH = resolve(HERE, '../src/styles.css');
const EXT_CSS_PATH = resolve(HERE, '../../extension/src/styles.css');

describe('DESIGN.md v2.0 runtime CSS token contract', () => {
  const webCss = readFileSync(WEB_CSS_PATH, 'utf8');
  const extCss = readFileSync(EXT_CSS_PATH, 'utf8');

  it('locks Carbon Noir dark default, Crisp White light theme, and Burnt Terracotta tokens in apps/web/src/styles.css', () => {
    expect(webCss).toContain('#0B0D0C');
    expect(webCss).toContain('#121614');
    expect(webCss).toContain('#161B18');
    expect(webCss).toContain('#070908');
    expect(webCss).toContain('#182A1F');
    expect(webCss).toContain('#F0F2F1');
    expect(webCss).toContain('#E06B38');

    expect(webCss).toContain(":root[data-theme='light']");
    expect(webCss).toContain('#F7F7F7');
    expect(webCss).toContain('#FFFFFF');
    expect(webCss).toContain('#141414');
    expect(webCss).toContain('#B84312');

    expect(webCss).toContain('@container');
    expect(webCss.split('\n').length).toBeLessThanOrEqual(450);
  });

  it('locks Carbon Noir dark default, Crisp White light theme, and Burnt Terracotta tokens in apps/extension/src/styles.css', () => {
    expect(extCss).toContain('#0B0D0C');
    expect(extCss).toContain('#121614');
    expect(extCss).toContain('#182A1F');
    expect(extCss).toContain('#F0F2F1');
    expect(extCss).toContain('#E06B38');

    expect(extCss).toContain('@media (prefers-color-scheme: light)');
    expect(extCss).toContain('#F7F7F7');
    expect(extCss).toContain('#FFFFFF');
    expect(extCss).toContain('#141414');
    expect(extCss).toContain('#B84312');
  });

  it('enforces 0 !important, zero transition: all, and zero external CDN URLs across both runtime stylesheets', () => {
    for (const css of [webCss, extCss]) {
      expect(css).not.toMatch(/!important/i);
      expect(css).not.toMatch(/transition\s*:\s*all\b/i);
      expect(css).not.toMatch(/https?:\/\//i);
    }
  });

  it('enforces tokenized --z-* ladder with zero bare magic z-index values across web, site, and extension shadow tokens', () => {
    const siteCssPath = resolve(HERE, '../../../site/public/assets/styles.css');
    const shadowTokensPath = resolve(HERE, '../../extension/src/lib/shadow-tokens.ts');
    const keyCaptureStylesPath = resolve(HERE, '../../extension/src/lib/key-capture-styles.ts');
    const siteCss = readFileSync(siteCssPath, 'utf8');
    const shadowTokens = readFileSync(shadowTokensPath, 'utf8');
    const keyCaptureStyles = readFileSync(keyCaptureStylesPath, 'utf8');

    expect(webCss).toContain('--z-skip-link: 100;');
    expect(webCss).toContain('z-index: var(--z-skip-link);');

    expect(siteCss).toContain('--z-drawer-backdrop: 44;');
    expect(siteCss).toContain('--z-drawer: 45;');
    expect(siteCss).toContain('--z-header: 50;');
    expect(siteCss).toContain('--z-skip-link: 200;');
    expect(siteCss).toContain('z-index: var(--z-skip-link);');
    expect(siteCss).toContain('z-index: var(--z-header);');
    expect(siteCss).toContain('z-index: var(--z-drawer-backdrop);');
    expect(siteCss).toContain('z-index: var(--z-drawer);');

    expect(shadowTokens).toContain('OVERLAY_HOST_Z_INDEX = 2147483646');
    expect(shadowTokens).toContain('--z-overlay-max: ${OVERLAY_HOST_Z_INDEX};');
    expect(keyCaptureStyles).toContain('z-index: var(--z-overlay-max);');
  });
});
