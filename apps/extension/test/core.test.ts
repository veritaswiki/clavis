import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  ICON_VIEWBOX,
  SHARED_ICON_PATHS,
  renderSharedIconSvg,
  type IdentityDTO,
  type MailSummaryDTO,
} from '@clavis/shared';
import {
  CheckIcon,
  ChromeIcon,
  CopyIcon,
  ExternalIcon,
  GlobeIcon,
  KeyIcon,
  LockIcon,
  RefreshIcon,
  SettingsIcon,
  ShieldIcon,
  UnlockIcon,
  VaultIcon,
} from '../src/components/Icons';
import { buildContentStrings } from '../src/i18n/index';
import { normalizeApiBase } from '../src/lib/api';
import { renderApprovalToastMarkup } from '../src/lib/approval-toast';
import { createContentSession } from '../src/lib/content-session';
import { CAPTURE_CSS } from '../src/lib/key-capture-styles';
import type { ExtensionRequest, ExtensionStatus, OpenTabResult } from '../src/lib/messages';
import { errorCode, send, sendSafe } from '../src/lib/messages-client';
import { SHADOW_TOKENS_CSS } from '../src/lib/shadow-tokens';
import { detectDeviceLabel } from '../src/lib/use-extension-session';
import { verifyContentAutofillDecision } from '../src/overlay/field-actions';
import { computeOverlayPosition } from '../src/overlay/position';
import {
  INITIAL_OVERLAY_STATE,
  renderOverlayBody,
  renderOverlayHeaderMarkup,
  renderTrustBadge,
} from '../src/overlay/templates';

describe('extension core modules', () => {
  const originalChrome = (globalThis as { chrome?: unknown }).chrome;

  afterEach(() => {
    if (originalChrome === undefined) {
      delete (globalThis as { chrome?: unknown }).chrome;
    } else {
      (globalThis as { chrome?: unknown }).chrome = originalChrome;
    }
  });

  it('normalizes worker API base URLs via canonical normalizeServiceOrigin', () => {
    expect(normalizeApiBase('clavis.example.com/pair')).toBe('https://clavis.example.com');
    expect(normalizeApiBase('http://localhost:8787/api')).toBe('http://localhost:8787');
    expect(() => normalizeApiBase('http://remote.example.com')).toThrow(/insecure http/i);
    expect(() => normalizeApiBase('https://user:pass@clavis.example.com')).toThrow(/credentials/i);
  });

  it('detects Chrome, Firefox, and Edge device labels across operating systems', () => {
    expect(
      detectDeviceLabel(
        'Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:132.0) Gecko/20100101 Firefox/132.0',
      ),
    ).toBe('Firefox on macOS');
    expect(
      detectDeviceLabel(
        'Mozilla/5.0 (X11; Linux x86_64; rv:132.0) Gecko/20100101 Firefox/132.0',
      ),
    ).toBe('Firefox on Linux');
    expect(
      detectDeviceLabel(
        'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36 Edg/131.0.0.0',
      ),
    ).toBe('Edge on Windows');
    expect(
      detectDeviceLabel(
        'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36',
      ),
    ).toBe('Chrome on macOS');
    expect(detectDeviceLabel('')).toBe('Chrome');
  });

  it('routes typed SW RPC messages cleanly through send, sendSafe, and errorCode without dead PING', async () => {
    const sampleStatus: ExtensionStatus = {
      paired: true,
      ownerEmail: 'owner@example.com',
      apiBaseUrl: 'https://clavis.example',
      label: 'Chrome on Linux',
      vaultUnlocked: true,
      copilotMode: false,
      localePreference: 'auto',
      realtimeConnected: true,
      lastError: null,
    };

    (globalThis as { chrome?: unknown }).chrome = {
      runtime: {
        sendMessage: async (req: ExtensionRequest) => {
          if (req.type === 'GET_STATUS') return { ok: true, data: sampleStatus };
          if (req.type === 'OPEN_CONSOLE') return { ok: true, data: { opened: true } };
          if (req.type === 'LOCK') {
            return { ok: false, error: { code: 'vault_locked', message: 'Vault is locked' } };
          }
          return undefined;
        },
      },
    };

    // Compile-time inference check: no explicit generic needed on send/sendSafe.
    const statusRes: ExtensionStatus = await send({ type: 'GET_STATUS' });
    expect(statusRes.paired).toBe(true);
    expect(statusRes.ownerEmail).toBe('owner@example.com');

    const safeOpen = await sendSafe({ type: 'OPEN_CONSOLE', path: '/gateway' });
    expect(safeOpen.ok).toBe(true);
    if (safeOpen.ok) {
      const opened: OpenTabResult = safeOpen.data;
      expect(opened.opened).toBe(true);
    }

    // @ts-expect-error PING has been removed from ExtensionRequestMap.
    const deadPingCheck: ExtensionRequest = { type: 'PING' };
    expect(deadPingCheck).toBeDefined();

    await expect(send({ type: 'LOCK' })).rejects.toThrow('Vault is locked');
    try {
      await send({ type: 'LOCK' });
    } catch (err) {
      expect(errorCode(err)).toBe('vault_locked');
    }

    const safeFail = await sendSafe({ type: 'LOCK' });
    expect(safeFail).toEqual({
      ok: false,
      error: { code: 'vault_locked', message: 'Vault is locked' },
    });

    const safeNoReply = await sendSafe({ type: 'UNPAIR' });
    expect(safeNoReply.ok).toBe(false);
    if (!safeNoReply.ok) {
      expect(safeNoReply.error.code).toBe('runtime_error');
      expect(safeNoReply.error.message).toMatch(/did not respond/i);
    }
  });

  it('provides dark + light Shadow DOM tokens and reduced-motion rules with zero legacy --kc- vars', () => {
    expect(SHADOW_TOKENS_CSS).toContain('--clv-surface:');
    expect(SHADOW_TOKENS_CSS).toContain('@media (prefers-color-scheme: light)');
    expect(SHADOW_TOKENS_CSS).toContain('@media (prefers-reduced-motion: reduce)');
    expect(SHADOW_TOKENS_CSS).not.toContain('--kc-');
    expect(CAPTURE_CSS).toContain('--clv-surface');
    expect(CAPTURE_CSS).not.toContain('--kc-');
  });

  it('escapes approval toast markup cleanly in extracted approval-toast helper', () => {
    const html = renderApprovalToastMarkup(
      {
        type: 'gateway.approval_requested',
        approvalId: 'apr-1',
        agentName: '<script>evil</script>',
        service: 'openai',
        scopeSummary: 'POST /v1/chat <b>now</b>',
        expiresAt: '2026-12-04T00:00:00.000Z',
      },
      (key, params) => `${key}:${JSON.stringify(params ?? {})}`,
    );
    expect(html).toContain('&lt;script&gt;evil&lt;/script&gt;');
    expect(html).toContain('&lt;b&gt;now&lt;/b&gt;');
    expect(html).not.toContain('<script>');
    expect(html).toContain('data-action="open-approval"');
  });

  it('escapes untrusted HTML and surfaces sender-mismatch phishing warnings in overlay templates', () => {
    const identity: IdentityDTO = {
      id: 'id-1',
      label: 'Example',
      site: 'example.com',
      origin: 'https://example.com',
      registrableDomain: 'example.com',
      alias: 'ex.<script>@clavis.test',
      status: 'active',
      createdAt: '2026-01-01T00:00:00.000Z',
      updatedAt: '2026-01-01T00:00:00.000Z',
      messageCount: 1,
      lastReceivedAt: null,
      vaultItemCount: 0,
    };

    const fakeInput = {} as HTMLInputElement;
    const readyCopilot = renderOverlayBody({
      state: { ...INITIAL_OVERLAY_STATE, phase: 'ready', identity, match: 'exact', created: true },
      fields: { email: fakeInput, secret: fakeInput, otp: null },
      hostname: 'www.example.com',
      copilotMode: true,
      copiedAction: null,
    });
    expect(readyCopilot).toContain('&lt;script&gt;');
    expect(readyCopilot).not.toContain('<script>');
    expect(readyCopilot).toContain('Co-pilot');
    expect(readyCopilot).not.toContain('data-action="use-credential"');

    const readyFull = renderOverlayBody({
      state: { ...INITIAL_OVERLAY_STATE, phase: 'ready', identity, match: 'exact', created: false },
      fields: { email: fakeInput, secret: fakeInput, otp: null },
      hostname: 'example.com',
      copilotMode: false,
      copiedAction: null,
    });
    expect(readyFull).toContain('data-action="use-credential"');

    const mail: MailSummaryDTO = {
      id: 'm-1',
      identityId: 'id-1',
      receivedAt: '2026-01-01T00:00:00.000Z',
      from: { name: '<b>Spoofer</b>', address: 'alert@evil.test' },
      to: identity.alias,
      subject: 'Your code',
      snippet: 'Code 123456',
      trust: 'verified',
      senderAlignment: 'mismatch',
      auth: {
        present: true,
        trusted: true,
        authservId: 'mx.cloudflare.net',
        spf: 'pass',
        spfDomain: 'evil.test',
        dkim: 'pass',
        dkimDomain: 'evil.test',
        dmarc: 'pass',
        dmarcDomain: 'evil.test',
        untrustedHeaderCount: 0,
        raw: null,
      },
      otp: { code: '123456', confidence: 95 },
      linkCount: 1,
      links: [
        {
          url: 'https://evil.test/verify?x="><img src=x>',
          host: 'evil.test',
          anchorText: 'Verify <now>',
          confidence: 90,
          source: 'html',
          requiresUserAction: true,
        },
      ],
      readAt: null,
      archivedAt: null,
      hasHtml: true,
      attachmentCount: 0,
    };

    const otpHtml = renderOverlayBody({
      state: { ...INITIAL_OVERLAY_STATE, phase: 'otp', identity, message: mail },
      fields: { email: null, secret: null, otp: fakeInput },
      hostname: 'example.com',
      copilotMode: false,
      copiedAction: null,
    });
    expect(otpHtml).toContain('Sender domain does not align with this alias');
    expect(otpHtml).toContain('&lt;b&gt;Spoofer&lt;/b&gt;');
    expect(otpHtml).toContain('&lt;now&gt;');
    expect(otpHtml).not.toContain('<img src=x>');
  });

  it('places overlay beside desktop forms, auto-collapses on narrow viewports, and preserves user drag', () => {
    const formRect = { left: 460, top: 120, right: 820, bottom: 420, width: 360, height: 300 };
    const desktop = computeOverlayPosition({
      viewportWidth: 1280,
      viewportHeight: 800,
      anchorRect: { left: 480, top: 180, right: 800, bottom: 218, width: 320, height: 38 },
      formRect,
      containerRect: null,
      protectedRects: [formRect],
      cardWidth: 344,
      cardHeight: 180,
      collapsed: false,
      autoCollapsed: false,
      userExpanded: false,
      userPosition: null,
      isIdlePhase: true,
    });
    expect(desktop).toEqual({ action: 'place', left: 848, top: 180 });

    const narrow = computeOverlayPosition({
      viewportWidth: 390,
      viewportHeight: 844,
      anchorRect: { left: 24, top: 180, right: 366, bottom: 218, width: 342, height: 38 },
      formRect: { left: 16, top: 140, right: 374, bottom: 440, width: 358, height: 300 },
      containerRect: null,
      protectedRects: [{ left: 24, top: 180, right: 366, bottom: 420, width: 342, height: 240 }],
      cardWidth: 344,
      cardHeight: 180,
      collapsed: false,
      autoCollapsed: false,
      userExpanded: false,
      userPosition: null,
      isIdlePhase: true,
    });
    expect(narrow).toEqual({ action: 'collapse' });

    const widened = computeOverlayPosition({
      viewportWidth: 1280,
      viewportHeight: 800,
      anchorRect: null,
      formRect: null,
      containerRect: null,
      protectedRects: [],
      cardWidth: 148,
      cardHeight: 38,
      collapsed: true,
      autoCollapsed: true,
      userExpanded: false,
      userPosition: null,
      isIdlePhase: true,
    });
    expect(widened).toEqual({ action: 'expand' });

    const dragged = computeOverlayPosition({
      viewportWidth: 800,
      viewportHeight: 600,
      anchorRect: null,
      formRect: null,
      containerRect: null,
      protectedRects: [],
      cardWidth: 344,
      cardHeight: 180,
      collapsed: false,
      autoCollapsed: false,
      userExpanded: false,
      userPosition: { left: 9999, top: -50 },
      isIdlePhase: true,
    });
    expect(dragged).toEqual({
      action: 'place',
      left: 444,
      top: 12,
      clampedUserPosition: { left: 444, top: 12 },
    });
  });

  it('renders all 12 React icons and overlay template SVGs from canonical @clavis/shared geometry', () => {
    const iconPairs = [
      [KeyIcon, SHARED_ICON_PATHS.key],
      [LockIcon, SHARED_ICON_PATHS.lock],
      [UnlockIcon, SHARED_ICON_PATHS.unlock],
      [ShieldIcon, SHARED_ICON_PATHS.shield],
      [ChromeIcon, SHARED_ICON_PATHS.chrome],
      [CopyIcon, SHARED_ICON_PATHS.copy],
      [CheckIcon, SHARED_ICON_PATHS.check],
      [ExternalIcon, SHARED_ICON_PATHS.arrowUpRight],
      [RefreshIcon, SHARED_ICON_PATHS.refresh],
      [SettingsIcon, SHARED_ICON_PATHS.settings],
      [GlobeIcon, SHARED_ICON_PATHS.globe],
      [VaultIcon, SHARED_ICON_PATHS.vault],
    ] as const;

    for (const [Component, defs] of iconPairs) {
      const html = renderToStaticMarkup(createElement(Component, { width: 16, height: 16 }));
      expect(html).toContain(`viewBox="${ICON_VIEWBOX}"`);
      expect(html).toContain('aria-hidden="true"');
      for (const def of defs) {
        if (def.tag === 'path') {
          expect(html).toContain(`d="${def.d}"`);
        } else if (def.tag === 'circle') {
          expect(html).toContain(`cx="${def.cx}"`);
        } else {
          expect(html).toContain(`width="${def.width}"`);
        }
      }
    }

    const header = renderOverlayHeaderMarkup();
    expect(header).toContain(renderSharedIconSvg('key', { size: 13, strokeWidth: 1.8 }));

    const badge = renderTrustBadge('verified');
    expect(badge).toContain(
      renderSharedIconSvg('shieldOutline', { size: 9, strokeWidth: 2.4, roundCaps: false }),
    );
  });

  it('enforces local zero-tldts content autofill checks against exact origin, scheme, and SW decision', () => {
    const activeIdentity: IdentityDTO = {
      id: 'id-1',
      label: 'App',
      site: 'example.com',
      origin: 'https://app.example.com',
      registrableDomain: 'example.com',
      alias: 'app.abc@clavis.test',
      status: 'active',
      createdAt: '2026-01-01T00:00:00.000Z',
      updatedAt: '2026-01-01T00:00:00.000Z',
      messageCount: 0,
      lastReceivedAt: null,
      vaultItemCount: 0,
    };

    expect(
      verifyContentAutofillDecision(
        {
          match: 'exact',
          identity: activeIdentity,
          created: false,
          decision: { action: 'fill', reason: 'Exact origin match.' },
        },
        'https://app.example.com',
      ).action,
    ).toBe('fill');

    // Rejects mismatched exact origin even if SW returned fill
    expect(
      verifyContentAutofillDecision(
        {
          match: 'exact',
          identity: activeIdentity,
          created: false,
          decision: { action: 'fill', reason: 'Exact origin match.' },
        },
        'https://evil.example',
      ).action,
    ).toBe('block');

    // Rejects insecure HTTP remote page
    expect(
      verifyContentAutofillDecision(
        {
          match: 'exact',
          identity: { ...activeIdentity, origin: 'http://app.example.com' },
          created: false,
          decision: { action: 'fill', reason: 'Exact origin match.' },
        },
        'http://app.example.com',
      ).action,
    ).toBe('block');

    // Allows confirm for active sibling subdomain when SW confirmed registrable match
    expect(
      verifyContentAutofillDecision(
        {
          match: 'registrable',
          identity: activeIdentity,
          created: false,
          decision: { action: 'confirm', reason: 'Confirm sibling.' },
        },
        'https://www.example.com',
      ).action,
    ).toBe('confirm');

    // Blocks port mismatch on registrable match
    expect(
      verifyContentAutofillDecision(
        {
          match: 'registrable',
          identity: activeIdentity,
          created: false,
          decision: { action: 'confirm', reason: 'Confirm sibling.' },
        },
        'https://www.example.com:8443',
      ).action,
    ).toBe('block');
  });

  it('deduplicates content-script GET_STATUS, live-syncs CLAVIS_STATUS pushes, and preserves newer pushes over in-flight bootstrap', async () => {
    const runtimeListeners = new Set<(message: unknown) => void>();
    let resolveInitialStatus!: (value: unknown) => void;
    let sendCount = 0;

    const baseStatus: ExtensionStatus = {
      paired: true,
      ownerEmail: 'owner@example.com',
      apiBaseUrl: 'https://clavis.example',
      label: 'Chrome on Linux',
      vaultUnlocked: true,
      copilotMode: false,
      localePreference: 'ja',
      contentStrings: buildContentStrings('ja'),
      realtimeConnected: true,
      lastError: null,
    };

    (globalThis as { chrome?: unknown }).chrome = {
      runtime: {
        sendMessage: vi.fn((req: ExtensionRequest) => {
          sendCount += 1;
          if (req.type === 'GET_STATUS') {
            return new Promise((resolve) => {
              resolveInitialStatus = resolve;
            });
          }
          return Promise.resolve({ ok: true, data: {} });
        }),
        onMessage: {
          addListener: vi.fn((fn: (message: unknown) => void) => {
            runtimeListeners.add(fn);
          }),
          removeListener: vi.fn((fn: (message: unknown) => void) => {
            runtimeListeners.delete(fn);
          }),
        },
      },
    };

    const session = createContentSession();
    // Before GET_STATUS resolves, inline English fallback serves bootstrap strings.
    expect(session.t('overlay.ready')).toBe('Ready');

    const statusUpdates: Array<{ source: string; locale: string; localeChanged: boolean }> = [];
    const pushedTypes: string[] = [];

    const unsubStatus = session.subscribeStatus((u) => {
      statusUpdates.push({ source: u.source, locale: u.locale, localeChanged: u.localeChanged });
    });
    const unsubPush = session.subscribePush((msg) => {
      pushedTypes.push(msg.type);
    });
    expect(runtimeListeners.size).toBe(1);

    // Concurrent loadStatus calls collapse into a single GET_STATUS IPC.
    const p1 = session.loadStatus();
    const p2 = session.loadStatus();
    expect(sendCount).toBe(1);

    // A newer CLAVIS_STATUS push arrives while GET_STATUS is still in flight.
    for (const listener of runtimeListeners) {
      listener({
        type: 'CLAVIS_STATUS',
        status: {
          ...baseStatus,
          copilotMode: true,
          localePreference: 'ko',
          contentStrings: buildContentStrings('ko'),
        },
      });
    }
    expect(session.getLocale()).toBe('ko');

    // Now the older GET_STATUS resolves; newer push fields must not be clobbered.
    resolveInitialStatus({ ok: true, data: baseStatus });
    const [r1, r2] = await Promise.all([p1, p2]);
    expect(r1?.copilotMode).toBe(true);
    expect(r2?.localePreference).toBe('ko');
    expect(session.getLocale()).toBe('ko');
    expect(session.t('overlay.ready')).toBe('준비됨');

    // Switching back to English restores English strings cleanly.
    for (const listener of runtimeListeners) {
      listener({
        type: 'CLAVIS_STATUS',
        status: {
          ...baseStatus,
          localePreference: 'en',
          contentStrings: buildContentStrings('en'),
        },
      });
    }
    expect(session.getLocale()).toBe('en');
    expect(session.t('overlay.ready')).toBe('Ready');

    // Subsequent loadStatus hits cache with zero extra IPC.
    const cached = await session.loadStatus();
    expect(cached?.paired).toBe(true);
    expect(sendCount).toBe(1);

    // Non-status pushes are forwarded and unrelated messages are ignored cleanly.
    for (const listener of runtimeListeners) {
      listener({ type: 'UNRELATED_MSG' });
      listener({
        type: 'CLAVIS_APPROVAL_RESOLVED',
        event: { type: 'gateway.approval_resolved', approvalId: 'apr-1', status: 'approved' },
      });
    }
    expect(pushedTypes).toEqual(['CLAVIS_STATUS', 'CLAVIS_STATUS', 'CLAVIS_APPROVAL_RESOLVED']);
    expect(statusUpdates[0]).toEqual({ source: 'push', locale: 'ko', localeChanged: true });

    // Unsubscribing all listeners detaches the single runtime listener.
    unsubStatus();
    expect(runtimeListeners.size).toBe(1);
    unsubPush();
    expect(runtimeListeners.size).toBe(0);
    session.dispose();
  });
});
