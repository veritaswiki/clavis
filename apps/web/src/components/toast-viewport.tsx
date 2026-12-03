import {
  useEffect,
  useRef,
  useState,
  type PointerEvent as ReactPointerEvent,
} from 'react';
import { useI18n } from '../lib/i18n';
import { useToast, useToastItems, type ToastItem } from '../lib/toast';
import { CheckIcon, ShieldAlertIcon, XIcon } from './icons';

export function ToastViewport() {
  const items = useToastItems();
  const { dismiss } = useToast();
  return (
    <div
      aria-live="polite"
      aria-atomic="false"
      className="pointer-events-none fixed inset-x-0 bottom-4 z-[80] flex flex-col items-center gap-2 px-4 sm:items-end sm:pr-6"
    >
      {items.map((item) => (
        <ToastCard key={item.id} item={item} onDismiss={dismiss} />
      ))}
    </div>
  );
}

function ToastCard({
  item,
  onDismiss,
}: {
  item: ToastItem;
  onDismiss: (id: string) => void;
}) {
  const { t } = useI18n();
  const [hovered, setHovered] = useState(false);
  const [focused, setFocused] = useState(false);
  const [dragX, setDragX] = useState(0);
  const [dragging, setDragging] = useState(false);
  const [dismissedByDrag, setDismissedByDrag] = useState(false);
  const startXRef = useRef<number | null>(null);
  const remainingRef = useRef(item.durationMs);
  const startedAtRef = useRef(Date.now());
  const actionFiredRef = useRef(false);
  const paused = hovered || focused;

  useEffect(() => {
    if (item.exiting || paused || dragging) return;
    startedAtRef.current = Date.now();
    const timer = window.setTimeout(() => {
      onDismiss(item.id);
    }, remainingRef.current);
    return () => {
      window.clearTimeout(timer);
      remainingRef.current = Math.max(400, remainingRef.current - (Date.now() - startedAtRef.current));
    };
  }, [item.id, item.exiting, paused, dragging, onDismiss]);

  const onPointerDown = (event: ReactPointerEvent<HTMLDivElement>) => {
    if (item.exiting) return;
    if (event.pointerType === 'mouse' && event.button !== 0) return;
    if ((event.target as HTMLElement).closest('button')) return;
    startXRef.current = event.clientX;
    setDragging(true);
    event.currentTarget.setPointerCapture(event.pointerId);
  };

  const onPointerMove = (event: ReactPointerEvent<HTMLDivElement>) => {
    if (!dragging || startXRef.current === null) return;
    const dx = event.clientX - startXRef.current;
    setDragX(dx);
  };

  const cancelDrag = (event: ReactPointerEvent<HTMLDivElement>) => {
    if (!dragging) return;
    if (event.currentTarget.hasPointerCapture(event.pointerId)) {
      event.currentTarget.releasePointerCapture(event.pointerId);
    }
    setDragging(false);
    startXRef.current = null;
    setDragX(0);
  };

  const finishDrag = (event: ReactPointerEvent<HTMLDivElement>) => {
    if (!dragging) return;
    if (event.currentTarget.hasPointerCapture(event.pointerId)) {
      event.currentTarget.releasePointerCapture(event.pointerId);
    }
    setDragging(false);
    startXRef.current = null;
    if (Math.abs(dragX) > 72) {
      setDismissedByDrag(true);
      setDragX(dragX > 0 ? 360 : -360);
      onDismiss(item.id);
    } else {
      setDragX(0);
    }
  };

  const toneClass =
    item.tone === 'success'
      ? 'clavis-toast-success'
      : item.tone === 'error'
        ? 'clavis-toast-error'
        : 'clavis-toast-info';

  const dragOpacity = dismissedByDrag
    ? 0
    : dragging
      ? Math.max(0.25, 1 - Math.abs(dragX) / 180)
      : undefined;

  return (
    <div
      className="grid transition-[grid-template-rows,opacity] duration-[170ms] ease-[var(--ease-apple)]"
      style={{
        gridTemplateRows: item.exiting ? '0fr' : '1fr',
        opacity: item.exiting ? 0 : 1,
      }}
    >
      <div className="overflow-hidden">
        <div
          role={item.tone === 'error' ? 'alert' : 'status'}
          onMouseEnter={() => setHovered(true)}
          onMouseLeave={() => setHovered(false)}
          onFocus={() => setFocused(true)}
          onBlur={() => setFocused(false)}
          onPointerDown={onPointerDown}
          onPointerMove={onPointerMove}
          onPointerUp={finishDrag}
          onPointerCancel={cancelDrag}
          style={{
            transform: dragX !== 0 || dismissedByDrag ? `translate3d(${dragX}px, 0, 0)` : undefined,
            opacity: dragOpacity,
            transition: dragging
              ? 'none'
              : dismissedByDrag
                ? 'transform 170ms var(--ease-exit), opacity 160ms var(--ease-exit)'
                : 'transform 200ms var(--ease-apple), opacity 160ms var(--ease-apple)',
            touchAction: 'pan-y',
          }}
          className={`${
            dismissedByDrag ? '' : item.exiting ? 'animate-rise-out' : 'animate-rise'
          } ${toneClass} ${
            item.exiting ? 'pointer-events-none' : 'pointer-events-auto'
          } flex w-full max-w-sm select-none items-center gap-2.5 rounded-xl border px-3.5 py-2.5 text-sm shadow-2xl backdrop-blur-xl`}
        >
          <span className="flex h-5 w-5 shrink-0 items-center justify-center">
            {item.tone === 'success' ? (
              <CheckIcon className="animate-check-draw h-4 w-4" />
            ) : item.tone === 'error' ? (
              <ShieldAlertIcon className="h-4 w-4" />
            ) : (
              <span className="h-1.5 w-1.5 rounded-full bg-brass-300" />
            )}
          </span>
          <span className="min-w-0 flex-1 text-[13px] leading-snug">{item.message}</span>
          {item.action ? (
            <button
              type="button"
              disabled={item.exiting}
              onClick={() => {
                if (actionFiredRef.current || item.exiting) return;
                actionFiredRef.current = true;
                const fn = item.action?.onClick;
                onDismiss(item.id);
                void fn?.();
              }}
              className="shrink-0 rounded-md border border-current/25 bg-current/10 px-2 py-0.5 text-xs font-semibold transition-transform duration-100 hover:bg-current/15 active:scale-95 disabled:opacity-50"
            >
              {item.action.label}
            </button>
          ) : null}
          <button
            type="button"
            disabled={item.exiting}
            onClick={() => onDismiss(item.id)}
            className="shrink-0 rounded-md p-1 opacity-65 transition-[opacity,background-color] duration-150 hover:bg-surface-hover hover:opacity-100"
            aria-label={t('common.dismissNotification')}
          >
            <XIcon className="h-3.5 w-3.5" />
          </button>
        </div>
      </div>
    </div>
  );
}
