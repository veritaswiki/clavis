import { useCallback, useRef, useState, type Dispatch, type SetStateAction } from 'react';
import { errorMessage } from '@clavis/shared/format';
import { useToast, type ToastOptions, type ToastTone } from './toast';

export interface OptimisticToggleConfig<TItem extends { id: string }, TValue> {
  getItems: () => ReadonlyArray<TItem>;
  setItems: Dispatch<SetStateAction<TItem[]>>;
  getValue: (item: TItem) => TValue;
  canToggle?: (item: TItem) => boolean;
  canUndo?: (previous: TValue) => boolean;
  patchOptimistic: (item: TItem, next: TValue) => TItem;
  persist: (id: string, next: TValue) => Promise<TItem>;
  onCommitted?: (updated: TItem, next: TValue, nextItems: TItem[]) => void;
  getSuccessToast: (updated: TItem, next: TValue) => { message: string; tone?: ToastTone };
  getErrorMessage?: (err: unknown) => string;
  undoLabel: string;
  onErrorRefresh: () => Promise<void>;
  pushToast: (message: string, tone: ToastTone, options?: ToastOptions) => void;
  setBusy: (id: string, busy: boolean) => void;
  isOffline?: () => boolean;
  enqueueOffline?: (id: string, next: TValue, previous: TValue) => Promise<void> | void;
  getOfflineToast?: (item: TItem, next: TValue) => { message: string; tone?: ToastTone };
}

function defaultIsOffline(): boolean {
  return typeof navigator !== 'undefined' && navigator.onLine === false;
}

/**
 * Pure async runner shared by `useOptimisticToggle` and unit tests:
 * applies an optimistic list patch, guards stale undo clicks via `expected`,
 * persists to the server (or queues cleanly when offline), offers a one-click
 * Undo toast, and refreshes on error.
 */
export async function runOptimisticToggle<TItem extends { id: string }, TValue>(
  config: OptimisticToggleConfig<TItem, TValue>,
  id: string,
  next: TValue,
  offerUndo: boolean,
  expected?: TValue,
): Promise<boolean> {
  const live = config.getItems().find((item) => item.id === id);
  if (!live) return false;
  if (config.canToggle && !config.canToggle(live)) return false;

  const previous = config.getValue(live);
  if (expected !== undefined && previous !== expected) return false;

  const patched = config.patchOptimistic(live, next);
  config.setBusy(id, true);
  config.setItems((list) => list.map((item) => (item.id === id ? patched : item)));

  const offline = config.isOffline ? config.isOffline() : defaultIsOffline();
  if (offline && config.enqueueOffline) {
    try {
      await config.enqueueOffline(id, next, previous);
      const offlineToast = config.getOfflineToast?.(patched, next) ?? {
        message: config.getSuccessToast(patched, next).message,
        tone: 'info' as const,
      };
      const allowUndo = offerUndo && (config.canUndo ? config.canUndo(previous) : true);
      config.pushToast(
        offlineToast.message,
        offlineToast.tone ?? 'info',
        allowUndo
          ? {
              action: {
                label: config.undoLabel,
                onClick: () => void runOptimisticToggle(config, id, previous, false, next),
              },
            }
          : undefined,
      );
      return true;
    } finally {
      config.setBusy(id, false);
    }
  }

  try {
    const updated = await config.persist(id, next);
    const applyUpdated = (list: ReadonlyArray<TItem>): TItem[] =>
      list.map((item) => (item.id === updated.id ? updated : item));
    const committedList = applyUpdated(config.getItems());
    config.setItems(applyUpdated);
    config.onCommitted?.(updated, next, committedList);

    const toastSpec = config.getSuccessToast(updated, next);
    const allowUndo = offerUndo && (config.canUndo ? config.canUndo(previous) : true);
    config.pushToast(
      toastSpec.message,
      toastSpec.tone ?? 'success',
      allowUndo
        ? {
            action: {
              label: config.undoLabel,
              onClick: () => void runOptimisticToggle(config, updated.id, previous, false, next),
            },
          }
        : undefined,
    );
    return true;
  } catch (err) {
    const msg = config.getErrorMessage ? config.getErrorMessage(err) : errorMessage(err);
    config.pushToast(msg, 'error');
    await config.onErrorRefresh();
    return false;
  } finally {
    config.setBusy(id, false);
  }
}

export interface OptimisticMutationOptions<TResult = void> {
  applyOptimistic: () => void;
  rollback: () => void;
  persist: () => Promise<TResult>;
  enqueueOffline?: () => Promise<void> | void;
  isOffline?: () => boolean;
  onSuccess?: (result: TResult) => void;
  onUndo?: () => Promise<void> | void;
  pushToast?: (message: string, tone: ToastTone, options?: ToastOptions) => void;
  successMessage?: string;
  offlineMessage?: string;
  undoLabel?: string;
  getErrorMessage?: (err: unknown) => string;
}

/**
 * General optimistic mutation helper for vault/mail actions: applies local
 * state immediately, queues cleanly when offline, offers Undo, and rolls back
 * deterministically on server failure.
 */
export async function runOptimisticMutation<TResult = void>(
  options: OptimisticMutationOptions<TResult>,
): Promise<{ ok: boolean; queuedOffline: boolean; result?: TResult }> {
  options.applyOptimistic();

  const offline = options.isOffline ? options.isOffline() : defaultIsOffline();
  if (offline && options.enqueueOffline) {
    await options.enqueueOffline();
    if (options.pushToast && (options.offlineMessage ?? options.successMessage)) {
      options.pushToast(
        options.offlineMessage ?? options.successMessage!,
        'info',
        options.onUndo && options.undoLabel
          ? { action: { label: options.undoLabel, onClick: () => void options.onUndo?.() } }
          : undefined,
      );
    }
    return { ok: true, queuedOffline: true };
  }

  try {
    const result = await options.persist();
    options.onSuccess?.(result);
    if (options.pushToast && options.successMessage) {
      options.pushToast(
        options.successMessage,
        'success',
        options.onUndo && options.undoLabel
          ? { action: { label: options.undoLabel, onClick: () => void options.onUndo?.() } }
          : undefined,
      );
    }
    return { ok: true, queuedOffline: false, result };
  } catch (err) {
    options.rollback();
    if (options.pushToast) {
      const msg = options.getErrorMessage ? options.getErrorMessage(err) : errorMessage(err);
      options.pushToast(msg, 'error');
    }
    return { ok: false, queuedOffline: false };
  }
}

export interface UseOptimisticToggleOptions<TItem extends { id: string }, TValue> {
  items: ReadonlyArray<TItem>;
  setItems: Dispatch<SetStateAction<TItem[]>>;
  getValue: (item: TItem) => TValue;
  canToggle?: (item: TItem) => boolean;
  canUndo?: (previous: TValue) => boolean;
  patchOptimistic: (item: TItem, next: TValue) => TItem;
  persist: (id: string, next: TValue) => Promise<TItem>;
  onCommitted?: (updated: TItem, next: TValue, nextItems: TItem[]) => void;
  getSuccessToast: (updated: TItem, next: TValue) => { message: string; tone?: ToastTone };
  getErrorMessage?: (err: unknown) => string;
  undoLabel: string;
  onErrorRefresh: () => Promise<void>;
  enqueueOffline?: (id: string, next: TValue, previous: TValue) => Promise<void> | void;
  getOfflineToast?: (item: TItem, next: TValue) => { message: string; tone?: ToastTone };
}

/**
 * Shared busy-set + optimistic state patch + Undo toast + rollback + offline
 * queue hook for pause/resume, kill-switch, vault, and mail actions.
 */
export function useOptimisticToggle<TItem extends { id: string }, TValue>(
  options: UseOptimisticToggleOptions<TItem, TValue>,
) {
  const toast = useToast();
  const [busyIds, setBusyIds] = useState<Set<string>>(() => new Set());
  const itemsRef = useRef<ReadonlyArray<TItem>>(options.items);
  itemsRef.current = options.items;
  const optionsRef = useRef(options);
  optionsRef.current = options;

  const setBusy = useCallback((id: string, busy: boolean) => {
    setBusyIds((curr) => {
      const next = new Set(curr);
      if (busy) next.add(id);
      else next.delete(id);
      return next;
    });
  }, []);

  const applyToggle = useCallback(
    (id: string, next: TValue, offerUndo = true, expected?: TValue) => {
      const opts = optionsRef.current;
      return runOptimisticToggle(
        {
          getItems: () => itemsRef.current,
          setItems: opts.setItems,
          getValue: opts.getValue,
          canToggle: opts.canToggle,
          canUndo: opts.canUndo,
          patchOptimistic: opts.patchOptimistic,
          persist: opts.persist,
          onCommitted: opts.onCommitted,
          getSuccessToast: opts.getSuccessToast,
          getErrorMessage: opts.getErrorMessage,
          undoLabel: opts.undoLabel,
          onErrorRefresh: opts.onErrorRefresh,
          enqueueOffline: opts.enqueueOffline,
          getOfflineToast: opts.getOfflineToast,
          pushToast: toast.push,
          setBusy,
        },
        id,
        next,
        offerUndo,
        expected,
      );
    },
    [setBusy, toast.push],
  );

  return { busyIds, setBusy, applyToggle };
}
