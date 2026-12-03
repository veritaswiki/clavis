import { readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, it, vi } from 'vitest';
import { DisclosureSection } from '../src/components/ui';
import { THEME_STORAGE_KEY } from '../src/lib/theme';
import type { ToastOptions, ToastTone } from '../src/lib/toast';
import { runOptimisticToggle, type OptimisticToggleConfig } from '../src/lib/use-optimistic-toggle';

describe('theme-init.js storage key parity', () => {
  it('reads the exact canonical THEME_STORAGE_KEY to prevent dark/light FOUC', () => {
    const themeInitPath = resolve(dirname(fileURLToPath(import.meta.url)), '../public/theme-init.js');
    const source = readFileSync(themeInitPath, 'utf8');
    expect(source).toContain(`'${THEME_STORAGE_KEY}'`);
    expect(source).not.toContain('clavis_theme');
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
});
