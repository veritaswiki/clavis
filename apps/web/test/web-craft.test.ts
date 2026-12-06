import { readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { afterEach, beforeAll, describe, expect, it, vi } from 'vitest';
import {
  AUDIT_CHAIN_GENESIS_HASH,
  canonicalAuditCheckpointMessage,
} from '@clavis/shared/audit-chain';
import {
  generateHybridAuditSigningKeypair,
  signHybridAuditPayload,
} from '@clavis/shared/pq';
import type { AuditCheckpointPayloadDTO, AuditVerificationDTO } from '@clavis/shared/types';
import { ThemeControl, ThemeSelector } from '../src/components/clavis-widgets';
import { DegradedBanner, ErrorBoundary, Kbd } from '../src/components/ui';
import { preloadAllWebLocales } from '../src/i18n';
import {
  classifyAuditSignatureSuite,
  verifyAuditCheckpointClientSide,
} from '../src/lib/audit-verifier';
import { I18nProvider, LOCALE_STORAGE_KEY } from '../src/lib/i18n';
import * as interactionCraft from '../src/lib/interaction-craft';
import { createCoyoteController } from '../src/lib/interaction-craft';
import {
  createLocalStore,
  createMemoryBackend,
  resolveConflict,
} from '../src/lib/local-store';
import {
  THEME_STORAGE_KEY,
  ThemeProvider,
  applyResolvedThemeToDom,
  resolveThemeMode,
} from '../src/lib/theme';
import {
  runOptimisticMutation,
  runOptimisticToggle,
  type OptimisticToggleConfig,
} from '../src/lib/use-optimistic-toggle';

const HERE = dirname(fileURLToPath(import.meta.url));

function stubBrowserEnv(opts: { locale?: 'en' | 'zh-CN'; theme?: string; reducedMotion?: boolean } = {}) {
  const locale = opts.locale ?? 'en';
  const store = new Map<string, string>([[LOCALE_STORAGE_KEY, locale]]);
  if (opts.theme) store.set(THEME_STORAGE_KEY, opts.theme);
  const storage = {
    getItem: (key: string) => store.get(key) ?? null,
    setItem: (key: string, value: string) => {
      store.set(key, value);
    },
    removeItem: (key: string) => {
      store.delete(key);
    },
  };
  const metaTheme = { content: '' };
  const docEl = {
    lang: locale,
    dataset: {} as Record<string, string>,
    style: { colorScheme: '' },
    classList: { add: vi.fn(), remove: vi.fn() },
  };
  vi.stubGlobal('window', {
    localStorage: storage,
    matchMedia: (query: string) => ({
      matches: query.includes('prefers-reduced-motion') ? Boolean(opts.reducedMotion) : false,
      addEventListener: () => undefined,
      removeEventListener: () => undefined,
    }),
    addEventListener: () => undefined,
    removeEventListener: () => undefined,
  });
  vi.stubGlobal('localStorage', storage);
  vi.stubGlobal('navigator', { languages: [locale], language: locale, onLine: true });
  vi.stubGlobal('document', {
    documentElement: docEl,
    querySelector: (selector: string) => (selector.includes('theme-color') ? metaTheme : null),
  });
  return { docEl, metaTheme };
}

beforeAll(async () => {
  await preloadAllWebLocales();
});

afterEach(() => {
  vi.unstubAllGlobals();
  vi.useRealTimers();
});

describe('Gemini Neon theme (#6)', () => {
  it('resolves and applies gemini-neon theme mode to DOM with dark color-scheme and neon meta color', () => {
    const { docEl, metaTheme } = stubBrowserEnv({ theme: 'gemini-neon' });
    expect(resolveThemeMode('gemini-neon', false)).toBe('gemini-neon');
    expect(resolveThemeMode('gemini-neon', true)).toBe('gemini-neon');

    applyResolvedThemeToDom('gemini-neon');
    expect(docEl.dataset.theme).toBe('gemini-neon');
    expect(docEl.style.colorScheme).toBe('dark');
    expect(metaTheme.content).toBe('#04060e');
  });

  it('keeps theme-init.js and styles.css in parity for gemini-neon and <= 450 LOC', () => {
    const themeInit = readFileSync(resolve(HERE, '../public/theme-init.js'), 'utf8');
    expect(themeInit).toContain(`'${THEME_STORAGE_KEY}'`);
    expect(themeInit).toContain("'gemini-neon'");
    expect(themeInit).toContain('#04060e');

    const css = readFileSync(resolve(HERE, '../src/styles.css'), 'utf8');
    expect(css).toContain(":root[data-theme='gemini-neon']");
    expect(css).toContain('.clavis-impact-frame');
    expect(css.split('\n').length).toBeLessThanOrEqual(450);
  });

  it('SSR-renders ThemeControl and ThemeSelector with Gemini Neon option', () => {
    stubBrowserEnv({ locale: 'en', theme: 'gemini-neon' });
    const html = renderToStaticMarkup(
      createElement(
        I18nProvider,
        null,
        createElement(
          ThemeProvider,
          null,
          createElement('div', null, createElement(ThemeControl), createElement(ThemeSelector)),
        ),
      ),
    );
    expect(html).toContain('Gemini Neon');
    expect(html).toContain('role="radiogroup"');
  });
});

describe('Local-first store (#3), SW offline safety, and Optimistic UI (#33)', () => {
  it('caches records with monotonic revision and replays queued mutations with conflict resolution', async () => {
    const store = createLocalStore({ backend: createMemoryBackend() });
    await store.cachePut('vault:id-1', { items: ['a'] }, 2);
    const cached = await store.cacheGet<{ items: string[] }>('vault:id-1');
    expect(cached?.revision).toBe(2);
    expect(cached?.value.items).toEqual(['a']);

    // Monotonic revision never regresses
    await store.cachePut('vault:id-1', { items: ['a', 'b'] }, 1);
    expect((await store.cacheGet('vault:id-1'))?.revision).toBe(2);

    const listener = vi.fn();
    const unsub = store.subscribe(listener);
    await store.enqueueMutation({
      entityType: 'vault',
      entityId: 'item-1',
      operation: 'update',
      payload: { label: 'GitHub' },
      baseRevision: 1,
    });
    await store.enqueueMutation({
      entityType: 'mail',
      entityId: 'msg-2',
      operation: 'update',
      payload: { archived: true },
      baseRevision: 3,
    });
    expect(await store.getQueueCount()).toBe(2);
    expect(listener).toHaveBeenCalledTimes(2);

    const summary = await store.replayQueue(async (mut) => {
      if (mut.entityId === 'item-1') return { status: 'ok' };
      return { status: 'conflict', remoteRevision: 5 };
    });
    expect(summary).toEqual({ replayed: 1, conflicts: 1, failed: 0, remaining: 0 });
    expect(await store.getQueueCount()).toBe(0);
    unsub();
  });

  it('resolves revision-first then LWW conflicts deterministically', () => {
    expect(
      resolveConflict(
        { revision: 4, updatedAt: '2026-12-01T00:00:00Z' },
        { revision: 3, updatedAt: '2026-12-04T00:00:00Z' },
      ).winner,
    ).toBe('local');
    expect(
      resolveConflict(
        { revision: 3, updatedAt: '2026-12-01T00:00:00Z' },
        { revision: 3, updatedAt: '2026-12-04T00:00:00Z' },
      ).winner,
    ).toBe('remote');
    expect(resolveConflict({ revision: 1 }, { revision: 9 }, 'local-wins').winner).toBe('local');
  });

  it('service worker caches static shell, uses network-first for navigation, and never caches /api/*', () => {
    const sw = readFileSync(resolve(HERE, '../public/sw.js'), 'utf8');
    expect(sw).toContain("self.addEventListener('fetch'");
    expect(sw).toContain("'/api/'");
    expect(sw).toContain("request.mode === 'navigate'");
    expect(sw).toContain('caches.match(request)');
  });

  it('queues optimistic toggles and general mutations when offline without rolling back', async () => {
    let items = [{ id: 'a1', status: 'active' as 'active' | 'paused' }];
    const queued: Array<{ id: string; next: string }> = [];
    const persist = vi.fn(async () => ({ id: 'a1', status: 'paused' as const }));
    const toasts: string[] = [];

    const config: OptimisticToggleConfig<(typeof items)[number], 'active' | 'paused'> = {
      getItems: () => items,
      setItems: (u) => {
        items = typeof u === 'function' ? u(items) : u;
      },
      getValue: (i) => i.status,
      patchOptimistic: (i, next) => ({ ...i, status: next }),
      persist,
      getSuccessToast: (_i, next) => ({ message: `saved:${next}` }),
      getOfflineToast: (_i, next) => ({ message: `queued:${next}`, tone: 'info' }),
      undoLabel: 'Undo',
      onErrorRefresh: async () => undefined,
      pushToast: (msg) => toasts.push(msg),
      setBusy: () => undefined,
      isOffline: () => true,
      enqueueOffline: (id, next) => {
        queued.push({ id, next });
      },
    };

    const ok = await runOptimisticToggle(config, 'a1', 'paused', true);
    expect(ok).toBe(true);
    expect(persist).not.toHaveBeenCalled();
    expect(items[0]!.status).toBe('paused');
    expect(queued).toEqual([{ id: 'a1', next: 'paused' }]);
    expect(toasts).toEqual(['queued:paused']);

    // General optimistic mutation: rollback on online error + queue when offline
    let archived = false;
    const failed = await runOptimisticMutation({
      applyOptimistic: () => {
        archived = true;
      },
      rollback: () => {
        archived = false;
      },
      persist: async () => {
        throw new Error('server 500');
      },
      isOffline: () => false,
    });
    expect(failed.ok).toBe(false);
    expect(archived).toBe(false);

    const offlineMut = await runOptimisticMutation({
      applyOptimistic: () => {
        archived = true;
      },
      rollback: () => {
        archived = false;
      },
      persist: async () => undefined,
      enqueueOffline: () => undefined,
      isOffline: () => true,
    });
    expect(offlineMut).toEqual({ ok: true, queuedOffline: true });
    expect(archived).toBe(true);
  });
});

describe('Tactile interaction craft (#29, #30, #31, #32)', () => {
  it('coyote time activates immediately and holds grace window before deactivating', () => {
    vi.useFakeTimers();
    const states: boolean[] = [];
    const ctrl = createCoyoteController(180, (next) => states.push(next));

    ctrl.setActive(true);
    expect(ctrl.isWithinGrace()).toBe(true);
    expect(states).toEqual([true]);

    ctrl.setActive(false);
    vi.advanceTimersByTime(100);
    expect(ctrl.isWithinGrace()).toBe(true);

    // Re-entering before grace expires cancels dismissal
    ctrl.setActive(true);
    vi.advanceTimersByTime(120);
    expect(ctrl.isWithinGrace()).toBe(true);

    ctrl.setActive(false);
    vi.advanceTimersByTime(180);
    expect(ctrl.isWithinGrace()).toBe(false);
    expect(states).toEqual([true, false]);
    ctrl.dispose();
  });

  it('does not expose blocking hitstop helpers in interaction-craft', () => {
    expect('runHitstop' in interactionCraft).toBe(false);
    expect('useHitstop' in interactionCraft).toBe(false);
  });
});

describe('Graceful degradation (#34) & Information scent (#36)', () => {
  it('ErrorBoundary renders children when healthy and provides bounded retry state', () => {
    const html = renderToStaticMarkup(
      createElement(ErrorBoundary, null, createElement('div', null, 'Healthy panel')),
    );
    expect(html).toContain('Healthy panel');
    expect(ErrorBoundary.getDerivedStateFromError(new Error('boom'))).toEqual({
      error: expect.any(Error),
    });
  });

  it('DegradedBanner hides when healthy and renders offline / polling / queued states clearly', () => {
    stubBrowserEnv({ locale: 'en' });
    const wrap = (node: ReturnType<typeof createElement>) =>
      renderToStaticMarkup(createElement(I18nProvider, null, node));

    expect(wrap(createElement(DegradedBanner, { forceOffline: false, forceRealtimeStatus: 'connected', forcePendingCount: 0 }))).toBe('');

    const offlineHtml = wrap(
      createElement(DegradedBanner, { forceOffline: true, forcePendingCount: 3 }),
    );
    expect(offlineHtml).toContain('Offline mode');
    expect(offlineHtml).toContain('3 queued');

    const pollingHtml = wrap(
      createElement(DegradedBanner, { forceOffline: false, forceRealtimeStatus: 'polling' }),
    );
    expect(pollingHtml).toContain('Live stream degraded to polling');
    expect(pollingHtml).toContain('Polling fallback');

    const kbdHtml = renderToStaticMarkup(createElement(Kbd, null, '1'));
    expect(kbdHtml).toContain('<kbd');
    expect(kbdHtml).toContain('>1<');
  });
});

describe('CNSA 2.0 audit verifier readiness & vacuous truth guard (#40)', () => {
  it('classifies v1 ML-DSA-65, CNSA 2.0 ML-DSA-87, and unsupported suites', () => {
    expect(classifyAuditSignatureSuite('ECDSA-P256+ML-DSA-65')).toBe('v1-ml-dsa-65');
    expect(classifyAuditSignatureSuite('ECDSA-P384+ML-DSA-87')).toBe('cnsa2-ml-dsa-87');
    expect(classifyAuditSignatureSuite('ML-DSA-87')).toBe('cnsa2-ml-dsa-87');
    expect(classifyAuditSignatureSuite('RSA-1024')).toBe('unsupported');
  });

  it('rejects empty audit chains (vacuous truth guard) even if signature is cryptographically valid', async () => {
    const keypair = await generateHybridAuditSigningKeypair();
    const emptyCheckpoint: AuditCheckpointPayloadDTO = {
      issuedAt: '2026-12-04T02:00:00.000Z',
      accountHeadSeq: 0,
      accountHeadHash: AUDIT_CHAIN_GENESIS_HASH,
      accountChainedEntries: 0,
      gatewayHeadSeq: 0,
      gatewayHeadHash: AUDIT_CHAIN_GENESIS_HASH,
      gatewayChainedEntries: 0,
    };
    const signature = await signHybridAuditPayload(
      canonicalAuditCheckpointMessage(emptyCheckpoint),
      keypair.privateKey,
    );
    const dto: AuditVerificationDTO = {
      verified: true,
      hashAlgorithm: 'SHA-512',
      signatureAlgorithm: 'ECDSA-P256+ML-DSA-65',
      accountLedger: {
        ledger: 'account',
        ok: true,
        totalEntries: 0,
        chainedEntries: 0,
        legacyUnchainedEntries: 0,
        headSeq: 0,
        headHash: AUDIT_CHAIN_GENESIS_HASH,
        brokenAtSeq: null,
        reason: null,
      },
      gatewayLedger: {
        ledger: 'gateway',
        ok: true,
        totalEntries: 0,
        chainedEntries: 0,
        legacyUnchainedEntries: 0,
        headSeq: 0,
        headHash: AUDIT_CHAIN_GENESIS_HASH,
        brokenAtSeq: null,
        reason: null,
      },
      checkpoint: emptyCheckpoint,
      signature,
      publicKey: keypair.publicKey,
    };

    const result = await verifyAuditCheckpointClientSide(dto);
    expect(result.suite).toBe('v1-ml-dsa-65');
    expect(result.signatureVerified).toBe(true);
    expect(result.nonEmptyChains).toBe(false);
    expect(result.overallVerified).toBe(false);
  });
});

describe('Proactive pluralization across all 5 locales (#21)', () => {
  it('renders CLDR pluralized counts in DegradedBanner across en, zh-CN, ja, ko, and es', () => {
    const expectedByLocale = {
      en: { one: '1 item', many: '3 items' },
      'zh-CN': { one: '1 个项目', many: '3 个项目' },
      ja: { one: '1 件の項目', many: '3 件の項目' },
      ko: { one: '1개 항목', many: '3개 항목' },
      es: { one: '1 elemento', many: '3 elementos' },
    } as const;

    for (const [locale, expected] of Object.entries(expectedByLocale)) {
      stubBrowserEnv({ locale: locale === 'zh-CN' ? 'zh-CN' : 'en' });
      const oneHtml = renderToStaticMarkup(
        createElement(I18nProvider, {
          initialLocale: locale as keyof typeof expectedByLocale,
          children: createElement(DegradedBanner, { forceOffline: true, forcePendingCount: 1 }),
        }),
      );
      expect(oneHtml).toContain(expected.one);

      const manyHtml = renderToStaticMarkup(
        createElement(I18nProvider, {
          initialLocale: locale as keyof typeof expectedByLocale,
          children: createElement(DegradedBanner, { forceOffline: true, forcePendingCount: 3 }),
        }),
      );
      expect(manyHtml).toContain(expected.many);
    }
  });

  it('renders CLDR pluralized sessions and audit entries in ActiveSessionsCard and SecurityPostureCard across all 5 locales', async () => {
    const [{ ActiveSessionsCard }, { SecurityPostureCard }, { ToastProvider }] = await Promise.all([
      import('../src/components/active-sessions-card'),
      import('../src/components/security-posture-card'),
      import('../src/lib/toast'),
    ]);

    const expected = {
      en: { sessionsOne: '1 active session', entriesMany: '60 audit entries' },
      'zh-CN': { sessionsOne: '1 个活跃会话', entriesMany: '60 条审计记录' },
      ja: { sessionsOne: '1 件のアクティブなセッション', entriesMany: '60 件の監査ログ' },
      ko: { sessionsOne: '1개 활성 세션', entriesMany: '60개 감사 기록' },
      es: { sessionsOne: '1 sesión activa', entriesMany: '60 registros de auditoría' },
    } as const;

    const oneSession = [
      {
        id: 'sess-1',
        current: true,
        createdAt: '2026-12-04T00:00:00.000Z',
        lastUsedAt: '2026-12-04T01:00:00.000Z',
        expiresAt: '2026-12-04T08:00:00.000Z',
        idleExpiresAt: '2026-12-04T03:00:00.000Z',
        ip: '203.0.113.10',
        userAgent: 'Mozilla/5.0 Chrome/131.0',
        reauthenticatedAt: '2026-12-04T00:00:00.000Z',
      },
    ];
    const posture = {
      generatedAt: '2026-12-04T02:00:00.000Z',
      tls: { protocol: 'TLSv1.3', cipher: 'AEAD-AES256-GCM-SHA384', pqEdgeSupported: true, https: true },
      crypto: {
        vaultKdf: 'Argon2id',
        symmetricCipher: 'AES-256-GCM' as const,
        kekMode: 'external' as const,
        kekVersion: 'v2-hkdf-sha512' as const,
        kekRotationReady: true,
        vapidEncrypted: true,
        pqKemAlgorithm: 'ECDH-P384+ML-KEM-1024' as const,
        pqSigAlgorithm: 'ECDSA-P384+ML-DSA-87' as const,
      },
      auth: {
        hostCookiePrefix: true,
        idleTimeoutSeconds: 7200,
        absoluteTimeoutSeconds: 28800,
        activeSessions: 1,
        passkeyCount: 1,
        backoffLockoutEnabled: true,
        singleUseProofEnabled: true,
      },
      audit: {
        hashAlgorithm: 'SHA-512' as const,
        accountChainedEntries: 42,
        gatewayChainedEntries: 18,
        hybridSigningReady: true,
        signatureKeyId: 'pqsig_AbCdEf1234567890',
      },
      checks: [],
    };

    for (const [locale, exp] of Object.entries(expected)) {
      stubBrowserEnv({ locale: locale === 'zh-CN' ? 'zh-CN' : 'en' });
      const sessionsHtml = renderToStaticMarkup(
        createElement(I18nProvider, {
          initialLocale: locale as keyof typeof expected,
          children: createElement(
            ToastProvider,
            null,
            createElement(ActiveSessionsCard, { initialSessions: oneSession }),
          ),
        }),
      );
      expect(sessionsHtml).toContain(exp.sessionsOne);

      const postureHtml = renderToStaticMarkup(
        createElement(I18nProvider, {
          initialLocale: locale as keyof typeof expected,
          children: createElement(
            ToastProvider,
            null,
            createElement(SecurityPostureCard, { initialPosture: posture }),
          ),
        }),
      );
      expect(postureHtml).toContain(exp.entriesMany);
    }
  });
});

describe('Setup & CustomDomainCard domain-binding regression', () => {
  it('SetupPage and CustomDomainCard render no Cloudflare API token input, zone select, or auto-bind controls', async () => {
    const { SetupPage } = await import('../src/pages/setup');
    const { CustomDomainCard } = await import('../src/components/custom-domain-card');
    const { SessionProvider } = await import('../src/lib/session');
    const { RouterProvider } = await import('../src/lib/router');
    const { VaultProvider } = await import('../src/lib/vault');
    const { ToastProvider } = await import('../src/lib/toast');

    stubBrowserEnv({ locale: 'en' });
    Object.assign(window, {
      location: {
        origin: 'https://clavis.demo.workers.dev',
        hostname: 'clavis.demo.workers.dev',
        pathname: '/setup',
        search: '',
      },
    });

    const setupHtml = renderToStaticMarkup(
      createElement(I18nProvider, {
        initialLocale: 'en',
        children: createElement(
          ThemeProvider,
          null,
          createElement(
            RouterProvider,
            null,
            createElement(
              SessionProvider,
              null,
              createElement(
                VaultProvider,
                null,
                createElement(ToastProvider, null, createElement(SetupPage)),
              ),
            ),
          ),
        ),
      }),
    );

    expect(setupHtml).toContain('id="setup-email"');
    expect(setupHtml).not.toContain('<select');
    expect(setupHtml).not.toContain('cf-token');
    expect(setupHtml).not.toContain('cf-zone');
    expect(setupHtml).not.toContain('cfConnect');
    expect(setupHtml).not.toContain('api-tokens');

    const customDomainHtml = renderToStaticMarkup(
      createElement(I18nProvider, {
        initialLocale: 'en',
        children: createElement(
          SessionProvider,
          null,
          createElement(
            ToastProvider,
            null,
            createElement(CustomDomainCard, { onAuditChange: () => undefined }),
          ),
        ),
      }),
    );
    expect(customDomainHtml).not.toContain('<select');
    expect(customDomainHtml).not.toContain('cf-token');
    expect(customDomainHtml).not.toContain('cf-zone');
    expect(customDomainHtml).not.toContain('api-tokens');

    const setupSrc = readFileSync(resolve(HERE, '../src/pages/setup.tsx'), 'utf8');
    const customDomainSrc = readFileSync(
      resolve(HERE, '../src/components/custom-domain-card.tsx'),
      'utf8',
    );
    for (const src of [setupSrc, customDomainSrc]) {
      expect(src).not.toContain('CloudflareConnectCard');
      expect(src).not.toContain('discoverCloudflare');
      expect(src).not.toContain('connectCloudflareDomain');
      expect(src).not.toContain('cfConnect.');
      expect(src).not.toContain('<Select');
    }
  });
});

describe('Modern CSS & accessibility contract (dvh, zero !important, skip-link, @container, aria-live)', () => {
  it('enforces 100dvh, zero !important, .skip-link, and @container rules in apps/web/src/styles.css', () => {
    const css = readFileSync(resolve(HERE, '../src/styles.css'), 'utf8');
    expect(css).not.toContain('!important');
    expect(css).not.toMatch(/\b100vh\b/);
    expect(css).toContain('min-height: 100dvh;');
    expect(css).toContain('.skip-link');
    expect(css).toContain('container-type: inline-size');
    expect(css).toContain('@container');
    expect(css).toContain('@layer state');
    expect(css.split(/\r?\n/).length).toBeLessThanOrEqual(450);
  });

  it('renders Shell with skip-link, focusable #main-content container, and polite aria-live status announcer', async () => {
    const { Shell } = await import('../src/components/shell');
    const { SessionProvider } = await import('../src/lib/session');
    const { RouterProvider } = await import('../src/lib/router');
    const { VaultProvider } = await import('../src/lib/vault');
    const { ToastProvider } = await import('../src/lib/toast');

    stubBrowserEnv({ locale: 'en' });
    Object.assign(window, {
      location: {
        origin: 'https://clavis.demo.workers.dev',
        hostname: 'clavis.demo.workers.dev',
        pathname: '/',
        search: '',
      },
    });

    const html = renderToStaticMarkup(
      createElement(I18nProvider, {
        initialLocale: 'en',
        children: createElement(
          ThemeProvider,
          null,
          createElement(
            RouterProvider,
            null,
            createElement(
              SessionProvider,
              null,
              createElement(
                VaultProvider,
                null,
                createElement(
                  ToastProvider,
                  null,
                  createElement(Shell, null, createElement('section', null, 'Dashboard body')),
                ),
              ),
            ),
          ),
        ),
      }),
    );

    expect(html).toContain('class="skip-link"');
    expect(html).toContain('href="#main-content"');
    expect(html).toContain('id="main-content"');
    expect(html).toContain('tabindex="-1"');
    expect(html).toContain('clavis-container');
    expect(html).toContain('aria-live="polite"');
    expect(html).toContain('role="status"');
  });
});
