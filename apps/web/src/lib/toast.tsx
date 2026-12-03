import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useRef,
  useState,
  type ReactNode,
} from 'react';
import { prefersReducedMotion } from '@clavis/shared/browser';

export type ToastTone = 'success' | 'error' | 'info';

export interface ToastAction {
  label: string;
  onClick: () => void | Promise<void>;
}

export interface ToastOptions {
  action?: ToastAction;
  durationMs?: number;
}

export interface ToastItem {
  id: string;
  message: string;
  tone: ToastTone;
  action?: ToastAction;
  durationMs: number;
  exiting: boolean;
}

interface ToastActionsValue {
  push: (message: string, tone?: ToastTone, options?: ToastOptions) => void;
  dismiss: (id: string) => void;
}

const ToastActionsContext = createContext<ToastActionsValue | null>(null);
const ToastItemsContext = createContext<ToastItem[] | null>(null);

/**
 * Pure toast state & lifecycle provider (`lib/` layer — zero UI component imports).
 * Visual presentation lives in `components/toast-viewport.tsx`.
 *
 * Actions (`push`, `dismiss`) are separated from `items` so pushing or dismissing a
 * toast never changes the `useToast()` object identity or re-triggers page data loads.
 */
export function ToastProvider({ children }: { children: ReactNode }) {
  const [items, setItems] = useState<ToastItem[]>([]);
  const exitTimers = useRef(new Map<string, number>());

  const removeNow = useCallback((id: string) => {
    const existing = exitTimers.current.get(id);
    if (existing !== undefined) {
      window.clearTimeout(existing);
      exitTimers.current.delete(id);
    }
    setItems((current) => current.filter((item) => item.id !== id));
  }, []);

  const dismiss = useCallback(
    (id: string) => {
      if (prefersReducedMotion()) {
        removeNow(id);
        return;
      }
      setItems((current) =>
        current.map((item) => (item.id === id ? { ...item, exiting: true } : item)),
      );
      if (exitTimers.current.has(id)) return;
      const timer = window.setTimeout(() => removeNow(id), 180);
      exitTimers.current.set(id, timer);
    },
    [removeNow],
  );

  const push = useCallback(
    (message: string, tone: ToastTone = 'info', options?: ToastOptions) => {
      const id = crypto.randomUUID();
      const durationMs = options?.durationMs ?? (options?.action ? 6000 : 4200);
      setItems((current) => [
        ...current.filter((item) => !item.exiting).slice(-2),
        { id, message, tone, action: options?.action, durationMs, exiting: false },
      ]);
    },
    [],
  );

  useEffect(() => {
    const timers = exitTimers.current;
    return () => {
      for (const timer of timers.values()) window.clearTimeout(timer);
      timers.clear();
    };
  }, []);

  const actions = useMemo<ToastActionsValue>(() => ({ push, dismiss }), [push, dismiss]);

  return (
    <ToastActionsContext.Provider value={actions}>
      <ToastItemsContext.Provider value={items}>{children}</ToastItemsContext.Provider>
    </ToastActionsContext.Provider>
  );
}

export function useToast(): ToastActionsValue {
  const value = useContext(ToastActionsContext);
  if (!value) throw new Error('useToast must be used inside ToastProvider');
  return value;
}

export function useToastItems(): ToastItem[] {
  const items = useContext(ToastItemsContext);
  if (!items) throw new Error('useToastItems must be used inside ToastProvider');
  return items;
}
