import { afterEach, describe, expect, it } from 'vitest';
import type { IdentityDTO, MailSummaryDTO } from '@clavis/shared';
import { normalizeApiBase } from '../src/lib/api';
import { renderApprovalToastMarkup } from '../src/lib/approval-toast';
import { CAPTURE_CSS } from '../src/lib/key-capture-styles';
import type { ExtensionRequest, ExtensionStatus, OpenTabResult } from '../src/lib/messages';
import { errorCode, send, sendSafe } from '../src/lib/messages-client';
import { SHADOW_TOKENS_CSS } from '../src/lib/shadow-tokens';
import { detectDeviceLabel } from '../src/lib/use-extension-session';
import { computeOverlayPosition } from '../src/overlay/position';
import { INITIAL_OVERLAY_STATE, renderOverlayBody } from '../src/overlay/templates';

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
});
