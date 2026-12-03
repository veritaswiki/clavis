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
}

/**
 * Pure async runner shared by `useOptimisticToggle` and unit tests:
 * applies an optimistic list patch, guards stale undo clicks via `expected`,
 * persists to the server, offers a one-click Undo toast, and refreshes on error.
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

  config.setBusy(id, true);
  config.setItems((list) => list.map((item) => (item.id === id ? config.patchOptimistic(item, next) : item)));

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
}

/**
 * Shared busy-set + optimistic state patch + Undo toast + rollback hook
 * for pause/resume and kill-switch actions across Dashboard, Services, and Agents.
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
