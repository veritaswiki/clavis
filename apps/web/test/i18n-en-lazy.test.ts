import { afterEach, describe, expect, it } from 'vitest';
import {
  getLoadedWebCatalog,
  isWebEnglishNamespaceLoaded,
  isWebLocaleLoaded,
  loadWebEnglishNamespace,
  loadWebEnglishNamespaces,
  loadWebLocale,
  resetLoadedWebEnglishNamespacesForTest,
  setLoadedWebCatalog,
  subscribeWebCatalogUpdates,
  translateWeb,
} from '../src/i18n/index';

describe('web i18n lazy English namespaces', () => {
  afterEach(() => {
    resetLoadedWebEnglishNamespacesForTest();
  });

  it('starts with only English common namespace loaded after reset and falls back to key for unloaded namespaces', () => {
    resetLoadedWebEnglishNamespacesForTest();

    expect(isWebLocaleLoaded('en')).toBe(true);
    expect(isWebEnglishNamespaceLoaded('common')).toBe(true);
    expect(isWebEnglishNamespaceLoaded('workspace')).toBe(false);
    expect(isWebEnglishNamespaceLoaded('vault')).toBe(false);
    expect(isWebEnglishNamespaceLoaded('gateway')).toBe(false);

    expect(translateWeb('en', 'app.openingKeyring')).toBe('Opening your keyring');
    expect(translateWeb('en', 'login.submit')).toBe('Sign in');
    expect(translateWeb('en', 'dash.title')).toBe('dash.title');
    expect(translateWeb('en', 'vault.title')).toBe('vault.title');
    expect(translateWeb('en', 'gw.title')).toBe('gw.title');
  });

  it('loads English namespaces individually on demand and notifies subscribers', async () => {
    resetLoadedWebEnglishNamespacesForTest();

    let notifications = 0;
    const unsubscribe = subscribeWebCatalogUpdates(() => {
      notifications += 1;
    });

    const [first, second] = await Promise.all([
      loadWebEnglishNamespace('workspace'),
      loadWebEnglishNamespace('workspace'),
    ]);
    expect(first).toBe(second);
    expect(notifications).toBe(1);
    expect(isWebEnglishNamespaceLoaded('workspace')).toBe(true);
    expect(isWebEnglishNamespaceLoaded('vault')).toBe(false);
    expect(isWebEnglishNamespaceLoaded('gateway')).toBe(false);
    expect(translateWeb('en', 'dash.title')).toBe('Your aliases');
    expect(translateWeb('en', 'dash.statActiveHint', { count: 3 })).toBe('3 active');
    expect(translateWeb('en', 'vault.title')).toBe('vault.title');

    await loadWebEnglishNamespaces(['vault', 'gateway']);
    expect(notifications).toBe(3);
    expect(isWebEnglishNamespaceLoaded('vault')).toBe(true);
    expect(isWebEnglishNamespaceLoaded('gateway')).toBe(true);
    expect(translateWeb('en', 'vault.title')).toBe('Your credentials');
    expect(translateWeb('en', 'gw.title')).toBe('AI Custody Gateway');

    unsubscribe();
  });

  it('loads all English namespaces when loadWebLocale("en") is called', async () => {
    resetLoadedWebEnglishNamespacesForTest();

    const fullEn = await loadWebLocale('en');
    expect(isWebEnglishNamespaceLoaded('workspace')).toBe(true);
    expect(isWebEnglishNamespaceLoaded('vault')).toBe(true);
    expect(isWebEnglishNamespaceLoaded('gateway')).toBe(true);
    expect(fullEn['app.openingKeyring']).toBe('Opening your keyring');
    expect(fullEn['dash.title']).toBe('Your aliases');
    expect(fullEn['vault.title']).toBe('Your credentials');
    expect(fullEn['gw.title']).toBe('AI Custody Gateway');
    expect(getLoadedWebCatalog('en')?.['gw.title']).toBe('AI Custody Gateway');
  });

  it('preserves non-English lazy loading and deterministic fallback behavior', async () => {
    resetLoadedWebEnglishNamespacesForTest();

    expect(isWebLocaleLoaded('zh-CN')).toBe(false);
    expect(translateWeb('zh-CN', 'app.openingKeyring')).toBe('Opening your keyring');
    expect(translateWeb('zh-CN', 'vault.title')).toBe('vault.title');

    setLoadedWebCatalog('zh-CN', { 'login.submit': '登录' });
    expect(translateWeb('zh-CN', 'login.submit')).toBe('登录');
    expect(translateWeb('zh-CN', 'app.openingKeyring')).toBe('Opening your keyring');
    expect(translateWeb('zh-CN', 'vault.title')).toBe('vault.title');

    await loadWebEnglishNamespace('vault');
    expect(translateWeb('zh-CN', 'vault.title')).toBe('Your credentials');

    resetLoadedWebEnglishNamespacesForTest();
    await loadWebLocale('zh-CN');
    expect(isWebLocaleLoaded('zh-CN')).toBe(true);
    expect(translateWeb('zh-CN', 'app.openingKeyring')).not.toBe('Opening your keyring');
    expect(translateWeb('zh-CN', 'gw.title')).not.toBe('gw.title');
  });
});
