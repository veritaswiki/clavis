import { createElement, type ReactNode } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { beforeAll, describe, expect, it } from 'vitest';
import { SUPPORTED_LOCALES } from '@clavis/shared';
import { GatewayActivityTab } from '../src/components/gateway/activity-tab';
import { GatewayAgentsTab } from '../src/components/gateway/agents-tab';
import { GatewayDraftsTab } from '../src/components/gateway/drafts-tab';
import { GatewayLimitsTab } from '../src/components/gateway/limits-tab';
import { GatewayServicesTab } from '../src/components/gateway/services-tab';
import { GatewaySharePasskeysTab } from '../src/components/gateway/share-tab';
import { Modal } from '../src/components/modal';
import { Button, SegmentedControl } from '../src/components/ui';
import { preloadAllWebLocales, translateWeb } from '../src/i18n';
import { I18nProvider } from '../src/lib/i18n';
import { SessionProvider } from '../src/lib/session';
import { ToastProvider } from '../src/lib/toast';
import type { GatewayTab } from '../src/pages/use-gateway-data';

function renderWithProviders(node: ReactNode): string {
  return renderToStaticMarkup(
    createElement(I18nProvider, {
      initialLocale: 'en',
      children: createElement(SessionProvider, {
        children: createElement(ToastProvider, { children: node }),
      }),
    }),
  );
}

const noopAsync = async () => undefined;
const noop = () => undefined;

describe('Gateway tabs rendering', () => {
  it('renders non-empty content cleanly for every Gateway tab (services, agents, limits, drafts, activity, share)', () => {
    const renderedByTab: Record<GatewayTab, { html: string; expectedTokens: string[] }> = {
      services: {
        html: renderWithProviders(
          createElement(GatewayServicesTab, {
            credentials: [],
            identities: [],
            onCredentialsChange: noop,
            onAddCredential: noop,
            onEditCredential: noop,
            onRefreshServices: noopAsync,
            onCredentialDeleted: noopAsync,
            onRefreshActivity: noopAsync,
          }),
        ),
        expectedTokens: [
          translateWeb('en', 'gwSvc.emptyTitle'),
          translateWeb('en', 'gwSvc.addFirst'),
        ],
      },
      agents: {
        html: renderWithProviders(
          createElement(GatewayAgentsTab, {
            agents: [],
            credentials: [],
            rules: [],
            mcpUrl: 'https://clavis.example.com/mcp',
            onAgentsChange: noop,
            onRulesChange: noop,
            onActiveAgentCountChange: noop,
            onRefreshAgents: noopAsync,
            onRefreshApprovals: noopAsync,
          }),
        ),
        expectedTokens: [
          translateWeb('en', 'gwAg.emptyTitle'),
          translateWeb('en', 'gwAg.connectFirst'),
        ],
      },
      limits: {
        html: renderWithProviders(
          createElement(GatewayLimitsTab, {
            credentials: [],
            quotas: [],
            usage: [],
            onRefreshLimits: noopAsync,
          }),
        ),
        expectedTokens: [
          translateWeb('en', 'gwLim.title'),
          translateWeb('en', 'gwLim.formTitle'),
        ],
      },
      drafts: {
        html: renderWithProviders(
          createElement(GatewayDraftsTab, {
            identities: [],
            credentials: [],
            agents: [],
            onRefreshActivity: noopAsync,
          }),
        ),
        expectedTokens: [
          translateWeb('en', 'gwDraft.title'),
          translateWeb('en', 'gwDraft.newBtn'),
        ],
      },
      activity: {
        html: renderWithProviders(createElement(GatewayActivityTab, { audit: [] })),
        expectedTokens: [
          translateWeb('en', 'gwAct.emptyTitle'),
          translateWeb('en', 'gwAct.filterAll'),
        ],
      },
      share: {
        html: renderWithProviders(
          createElement(GatewaySharePasskeysTab, {
            credentials: [],
            passkeys: [],
            trustWindows: [],
            shares: [],
            capabilities: [],
            onRefresh: noopAsync,
          }),
        ),
        expectedTokens: [
          translateWeb('en', 'gwShare.passkeysTitle'),
          translateWeb('en', 'gwShare.humanTitle'),
          translateWeb('en', 'gwShare.delegateTitle'),
        ],
      },
    };

    const allTabs: GatewayTab[] = ['services', 'agents', 'limits', 'drafts', 'activity', 'share'];
    for (const tab of allTabs) {
      const { html, expectedTokens } = renderedByTab[tab];
      expect(html.trim().length, `tab ${tab} rendered empty`).toBeGreaterThan(100);
      for (const token of expectedTokens) {
        expect(html, `tab ${tab} missing "${token}"`).toContain(token);
      }
    }
  });
});

describe('Round 1 UI/UX craft & regression guardrails', () => {
  beforeAll(async () => {
    await preloadAllWebLocales();
  });

  it('renders wrapping SegmentedControl without horizontal clipping and snug default width', () => {
    const html = renderWithProviders(
      createElement(SegmentedControl, {
        options: [
          { value: 'services', label: 'Services', count: 0 },
          { value: 'share', label: 'Share & Passkeys', count: 0 },
        ],
        value: 'share',
        onChange: noop,
        ariaLabel: 'Gateway sections',
        size: 'md',
      }),
    );

    expect(html).toContain('flex-wrap');
    expect(html).toContain('w-fit');
    expect(html).not.toContain('overflow-x-auto');
    expect(html).toContain('whitespace-nowrap');
    expect(html).toContain('Share &amp; Passkeys');
  });

  it('keeps Button single-line and gives disabled primary buttons crisp legible styling', () => {
    const html = renderToStaticMarkup(createElement(Button, { disabled: true }, 'Save'));
    expect(html).toContain('whitespace-nowrap');
    expect(html).toContain('shrink-0');
    expect(html).toContain('disabled:bg-surface-subtle');
    expect(html).toContain('disabled:text-fg-muted');
    expect(html).toContain('disabled:opacity-100');
  });

  it('renders Modal safely in SSR without document', () => {
    const html = renderWithProviders(
      createElement(Modal, {
        open: true,
        onClose: noop,
        title: 'New mail draft',
        children: createElement('p', null, 'Draft body'),
      }),
    );
    expect(html).toContain('role="dialog"');
    expect(html).toContain('New mail draft');
    expect(html).toContain('Draft body');
  });

  it('keeps /setup primary login and separate vault passphrase labels unambiguous in all 5 locales', async () => {
    const catalogs = await preloadAllWebLocales();
    for (const locale of SUPPORTED_LOCALES) {
      const cat = catalogs[locale];
      expect(cat['setup.singlePassLabel']).not.toBe(cat['setup.masterPassLabel']);
      expect(cat['setup.confirmOwnerPass']).not.toBe(cat['setup.confirmMasterPass']);
      expect(cat['mail.sandboxBadge']).not.toContain('iframe');
    }
    expect(catalogs.en['setup.separateVaultOpt']).toMatch(/separate master passphrase/i);
    expect(catalogs['zh-CN']['oidc.consentDesc']).not.toContain('保险库密码');
    expect(catalogs['zh-CN']['oidc.consentDesc']).toContain('密码库密码');
  });
});
