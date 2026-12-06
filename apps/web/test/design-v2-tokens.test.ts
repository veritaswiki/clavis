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
});
