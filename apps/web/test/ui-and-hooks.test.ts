import { readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createElement, type SetStateAction } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, it, vi } from 'vitest';
import { DisclosureSection, SkeletonCard, SkeletonRow } from '../src/components/ui';
import { THEME_STORAGE_KEY } from '../src/lib/theme';
import type { ToastOptions, ToastTone } from '../src/lib/toast';
import { runOptimisticToggle, type OptimisticToggleConfig } from '../src/lib/use-optimistic-toggle';
import {
  fetchGatewayMountData,
  fetchGatewayTabData,
  type GatewayDataDeps,
} from '../src/pages/use-gateway-data';

describe('theme-init.js storage key parity & semantic styles.css guardrails', () => {
  it('reads the exact canonical THEME_STORAGE_KEY to prevent dark/light FOUC', () => {
    const themeInitPath = resolve(dirname(fileURLToPath(import.meta.url)), '../public/theme-init.js');
    const source = readFileSync(themeInitPath, 'utf8');
    expect(source).toContain(`'${THEME_STORAGE_KEY}'`);
    expect(source).not.toContain('clavis_theme');
  });

  it('keeps styles.css free of [class~=] light-mode override hacks and <= 450 LOC', () => {
    const stylesPath = resolve(dirname(fileURLToPath(import.meta.url)), '../src/styles.css');
    const css = readFileSync(stylesPath, 'utf8');
    expect(css).not.toContain('[class~=');
    expect(css).not.toContain('[class*=');
    expect(css).toContain(":root[data-theme='light']");
    expect(css).toContain('content-visibility: auto');
    expect(css.split('\n').length).toBeLessThanOrEqual(450);
  });

  it('renders shimmer SkeletonCard and SkeletonRow primitives cleanly', () => {
    const cardHtml = renderToStaticMarkup(createElement(SkeletonCard));
    const rowHtml = renderToStaticMarkup(createElement(SkeletonRow));
    expect(cardHtml).toContain('surface-card');
    expect(cardHtml).toContain('animate-shimmer');
    expect(rowHtml).toContain('animate-shimmer');
  });
});

describe('lazy /gateway tab data loading', () => {
  function makeDeps(pendingApprovalCount = 0) {
    const summary = {
      credentialCount: 2,
      activeAgentCount: 1,
      pendingApprovalCount,
      stoppedToolsToday: 0,
      callsToday: 4,
      costTodayUsd: 0.12,
      passkeyCount: 1,
      mcpUrl: 'https://clavis.example.com/mcp',
    };
    const deps: GatewayDataDeps = {
      gatewayApi: {
        summary: vi.fn(async () => summary),
        listCredentials: vi.fn(async () => ({ items: [] })),
        listAgents: vi.fn(async () => ({ items: [] })),
        listRules: vi.fn(async () => ({ items: [] })),
        listQuotas: vi.fn(async () => ({ quotas: [], usage: [] })),
        listAudit: vi.fn(async () => ({ items: [] })),
        listApprovals: vi.fn(async () => ({ items: [], trustWindows: [] })),
        listWebAuthn: vi.fn(async () => ({ items: [] })),
        listShares: vi.fn(async () => ({ items: [] })),
        listCapabilities: vi.fn(async () => ({ items: [] })),
      },
      api: {
        listIdentities: vi.fn(async () => ({ items: [] })),
      },
    };
    return deps;
  }

  it('fetches ONLY summary + active services tab on mount (3 calls instead of 11)', async () => {
    const deps = makeDeps(0);
    const result = await fetchGatewayMountData('services', deps);

    expect(result.summary.credentialCount).toBe(2);
    expect(deps.gatewayApi.summary).toHaveBeenCalledTimes(1);
    expect(deps.gatewayApi.listCredentials).toHaveBeenCalledTimes(1);
    expect(deps.api.listIdentities).toHaveBeenCalledTimes(1);

    // Non-active tabs must NOT be fetched eagerly on mount
    expect(deps.gatewayApi.listAgents).not.toHaveBeenCalled();
    expect(deps.gatewayApi.listRules).not.toHaveBeenCalled();
    expect(deps.gatewayApi.listQuotas).not.toHaveBeenCalled();
    expect(deps.gatewayApi.listAudit).not.toHaveBeenCalled();
    expect(deps.gatewayApi.listApprovals).not.toHaveBeenCalled();
    expect(deps.gatewayApi.listWebAuthn).not.toHaveBeenCalled();
    expect(deps.gatewayApi.listShares).not.toHaveBeenCalled();
    expect(deps.gatewayApi.listCapabilities).not.toHaveBeenCalled();
  });

  it('auto-fetches pending approvals on mount when summary reports pendingApprovalCount > 0', async () => {
    const deps = makeDeps(2);
    await fetchGatewayMountData('services', deps);
    expect(deps.gatewayApi.listApprovals).toHaveBeenCalledTimes(1);
    expect(deps.gatewayApi.listAgents).not.toHaveBeenCalled();
    expect(deps.gatewayApi.listAudit).not.toHaveBeenCalled();
  });

  it('fetches only tab-scoped endpoints when switching to agents, limits, activity, or share', async () => {
    const deps = makeDeps(0);

    await fetchGatewayTabData('agents', deps);
    expect(deps.gatewayApi.listAgents).toHaveBeenCalledTimes(1);
    expect(deps.gatewayApi.listRules).toHaveBeenCalledTimes(1);
    expect(deps.gatewayApi.listApprovals).toHaveBeenCalledTimes(1);
    expect(deps.gatewayApi.listQuotas).not.toHaveBeenCalled();
    expect(deps.gatewayApi.listAudit).not.toHaveBeenCalled();

    await fetchGatewayTabData('limits', deps);
    expect(deps.gatewayApi.listQuotas).toHaveBeenCalledTimes(1);
    expect(deps.gatewayApi.listAudit).not.toHaveBeenCalled();

    await fetchGatewayTabData('activity', deps);
    expect(deps.gatewayApi.listAudit).toHaveBeenCalledWith(100);
    expect(deps.gatewayApi.listShares).not.toHaveBeenCalled();

    await fetchGatewayTabData('share', deps);
    expect(deps.gatewayApi.listWebAuthn).toHaveBeenCalledTimes(1);
    expect(deps.gatewayApi.listShares).toHaveBeenCalledTimes(1);
    expect(deps.gatewayApi.listCapabilities).toHaveBeenCalledTimes(1);
  });
});

describe('DisclosureSection closed-state DOM omission', () => {
  it('omits children and nested submit buttons from DOM when open is false', () => {
    const closedHtml = renderToStaticMarkup(
      createElement(DisclosureSection, {
        open: false,
        onToggle: () => undefined,
        header: createElement('span', null, 'Advanced options'),
        children: createElement(
          'div',
          null,
          createElement('input', { id: 'hidden-secret', type: 'password' }),
          createElement('button', { type: 'submit' }, 'Hidden Submit'),
        ),
      }),
    );

    expect(closedHtml).toContain('Advanced options');
    expect(closedHtml).toContain('aria-expanded="false"');
    expect(closedHtml).not.toContain('type="submit"');
    expect(closedHtml).not.toContain('Hidden Submit');
    expect(closedHtml).not.toContain('hidden-secret');
  });

  it('mounts children into DOM when open is true', () => {
    const openHtml = renderToStaticMarkup(
      createElement(DisclosureSection, {
        open: true,
        onToggle: () => undefined,
        header: createElement('span', null, 'Advanced options'),
        children: createElement(
          'div',
          null,
          createElement('input', { id: 'visible-secret', type: 'password' }),
          createElement('button', { type: 'submit' }, 'Visible Submit'),
        ),
      }),
    );

    expect(openHtml).toContain('aria-expanded="true"');
    expect(openHtml).toContain('type="submit"');
    expect(openHtml).toContain('Visible Submit');
    expect(openHtml).toContain('visible-secret');
  });
});

interface MockToggleItem {
  id: string;
  label: string;
  status: 'active' | 'paused' | 'revoked';
}

describe('useOptimisticToggle runner', () => {
  function setupHarness(initial: MockToggleItem[], persistImpl: (id: string, next: 'active' | 'paused') => Promise<MockToggleItem>) {
    let items = initial.map((item) => ({ ...item }));
    const busyTrace: Array<[string, boolean]> = [];
    const toasts: Array<{ message: string; tone: ToastTone; options?: ToastOptions }> = [];
    const onErrorRefresh = vi.fn(async () => undefined);
    const onCommitted = vi.fn();

    const config: OptimisticToggleConfig<MockToggleItem, 'active' | 'paused'> = {
      getItems: () => items,
      setItems: (updater) => {
        items = typeof updater === 'function' ? updater(items) : updater;
      },
      getValue: (item) => (item.status === 'paused' ? 'paused' : 'active'),
      canToggle: (item) => item.status !== 'revoked',
      canUndo: (prev) => prev === 'active' || prev === 'paused',
      patchOptimistic: (item, next) => ({ ...item, status: next }),
      persist: persistImpl,
      onCommitted,
      getSuccessToast: (updated, next) => ({
        message: `${updated.label}:${next}`,
        tone: 'success',
      }),
      undoLabel: 'Undo',
      onErrorRefresh,
      pushToast: (message, tone, options) => {
        toasts.push({ message, tone, options });
      },
      setBusy: (id, busy) => {
        busyTrace.push([id, busy]);
      },
    };

    return {
      config,
      getItems: () => items,
      setItemsDirect: (next: MockToggleItem[]) => {
        items = next;
      },
      busyTrace,
      toasts,
      onErrorRefresh,
      onCommitted,
    };
  }

  it('patches optimistically, tracks busy state, commits server item, and supports undo with stale-state guard', async () => {
    const persist = vi.fn(async (id: string, next: 'active' | 'paused'): Promise<MockToggleItem> => ({
      id,
      label: 'GitHub',
      status: next,
    }));
    const h = setupHarness([{ id: 'id-1', label: 'GitHub', status: 'active' }], persist);

    const ok = await runOptimisticToggle(h.config, 'id-1', 'paused', true);
    expect(ok).toBe(true);
    expect(h.getItems()[0]!.status).toBe('paused');
    expect(h.busyTrace).toEqual([
      ['id-1', true],
      ['id-1', false],
    ]);
    expect(h.onCommitted).toHaveBeenCalledTimes(1);
    expect(h.toasts).toHaveLength(1);
    expect(h.toasts[0]!.message).toBe('GitHub:paused');
    expect(h.toasts[0]!.options?.action?.label).toBe('Undo');

    // Trigger Undo while state matches expected ('paused') -> reverts to 'active'
    h.toasts[0]!.options!.action!.onClick();
    await vi.waitFor(() => {
      expect(persist).toHaveBeenCalledTimes(2);
    });
    expect(h.getItems()[0]!.status).toBe('active');
    // Second toast (from undo) must not offer nested undo
    expect(h.toasts[1]!.options).toBeUndefined();

    // Re-triggering the stale first Undo when status is already 'active' is ignored
    h.toasts[0]!.options!.action!.onClick();
    await new Promise((r) => setTimeout(r, 10));
    expect(persist).toHaveBeenCalledTimes(2);
  });

  it('skips non-toggleable items and rolls back via onErrorRefresh when persist rejects', async () => {
    const persist = vi.fn(async () => {
      throw new Error('network down');
    });
    const h = setupHarness(
      [
        { id: 'revoked-1', label: 'Revoked', status: 'revoked' },
        { id: 'active-1', label: 'Stripe', status: 'active' },
      ],
      persist,
    );

    const skipped = await runOptimisticToggle(h.config, 'revoked-1', 'paused', true);
    expect(skipped).toBe(false);
    expect(persist).not.toHaveBeenCalled();

    const failed = await runOptimisticToggle(h.config, 'active-1', 'paused', true);
    expect(failed).toBe(false);
    expect(h.onErrorRefresh).toHaveBeenCalledTimes(1);
    expect(h.toasts).toHaveLength(1);
    expect(h.toasts[0]!.tone).toBe('error');
    expect(h.toasts[0]!.message).toContain('network down');
    expect(h.busyTrace).toEqual([
      ['active-1', true],
      ['active-1', false],
    ]);
  });

  it('passes accurate committed list to onCommitted when setItems updaters are deferred (React 19 batching) on toggle and undo', async () => {
    let items: MockToggleItem[] = [
      { id: 'ag-1', label: 'Agent One', status: 'active' },
      { id: 'ag-2', label: 'Agent Two', status: 'active' },
    ];
    const pendingUpdaters: Array<SetStateAction<MockToggleItem[]>> = [];
    const flushItems = () => {
      while (pendingUpdaters.length > 0) {
        const nextAction = pendingUpdaters.shift()!;
        if (typeof nextAction === 'function') {
          // Invoke twice like React 19 StrictMode to verify updater purity
          const first = nextAction(items);
          const second = nextAction(items);
          expect(second).toEqual(first);
          items = second;
        } else {
          items = nextAction;
        }
      }
    };

    const toasts: Array<{ message: string; tone: ToastTone; options?: ToastOptions }> = [];
    const onCommitted = vi.fn(
      (_updated: MockToggleItem, _next: 'active' | 'paused', _nextItems: MockToggleItem[]) =>
        undefined,
    );
    const persist = vi.fn(async (id: string, next: 'active' | 'paused'): Promise<MockToggleItem> => ({
      id,
      label: id === 'ag-1' ? 'Agent One' : 'Agent Two',
      status: next,
    }));

    const config: OptimisticToggleConfig<MockToggleItem, 'active' | 'paused'> = {
      getItems: () => items,
      setItems: (updater) => {
        pendingUpdaters.push(updater);
      },
      getValue: (item) => (item.status === 'paused' ? 'paused' : 'active'),
      patchOptimistic: (item, next) => ({ ...item, status: next }),
      persist,
      onCommitted,
      getSuccessToast: (updated, next) => ({ message: `${updated.label}:${next}`, tone: 'success' }),
      undoLabel: 'Undo',
      onErrorRefresh: vi.fn(async () => undefined),
      pushToast: (message, tone, options) => {
        toasts.push({ message, tone, options });
      },
      setBusy: () => undefined,
    };

    // 1. Primary toggle: setItems updaters remain queued (deferred) when onCommitted fires
    const ok = await runOptimisticToggle(config, 'ag-1', 'paused', true);
    expect(ok).toBe(true);
    expect(pendingUpdaters).toHaveLength(2);
    expect(onCommitted).toHaveBeenCalledTimes(1);
    const firstCommittedList = onCommitted.mock.calls[0]![2];
    expect(firstCommittedList).toHaveLength(2);
    expect(firstCommittedList.filter((item) => item.status === 'active')).toHaveLength(1);
    expect(firstCommittedList.find((item) => item.id === 'ag-1')?.status).toBe('paused');

    // Simulate React 19 committing the batched state updates before user clicks Undo
    flushItems();
    expect(items.find((item) => item.id === 'ag-1')?.status).toBe('paused');
    expect(onCommitted).toHaveBeenCalledTimes(1);

    // 2. Undo path: setItems updaters again remain deferred when onCommitted fires
    toasts[0]!.options!.action!.onClick();
    await vi.waitFor(() => {
      expect(onCommitted).toHaveBeenCalledTimes(2);
    });
    expect(pendingUpdaters).toHaveLength(2);
    const undoCommittedList = onCommitted.mock.calls[1]![2];
    expect(undoCommittedList).toHaveLength(2);
    expect(undoCommittedList.filter((item) => item.status === 'active')).toHaveLength(2);
    expect(undoCommittedList.find((item) => item.id === 'ag-1')?.status).toBe('active');

    flushItems();
    expect(items.filter((item) => item.status === 'active')).toHaveLength(2);
  });
});
