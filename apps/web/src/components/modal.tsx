import {
  useEffect,
  useId,
  useRef,
  useState,
  type PointerEvent as ReactPointerEvent,
  type ReactNode,
  type RefObject,
} from 'react';
import { useI18n } from '../lib/i18n';
import { lockBodyScroll, prefersReducedMotion } from '../lib/motion';
import { XIcon } from './icons';
import { Button, buttonClass, cn } from './ui';

export function Modal({
  open,
  onClose,
  title,
  description,
  children,
  footer,
  width = 'max-w-lg',
  initialFocusRef,
  dismissible = true,
}: {
  open: boolean;
  onClose: () => void;
  title: string;
  description?: string;
  children: ReactNode;
  footer?: ReactNode;
  width?: string;
  initialFocusRef?: RefObject<HTMLElement | null>;
  dismissible?: boolean;
}) {
  const { t } = useI18n();
  const titleId = useId();
  const dialogRef = useRef<HTMLDivElement | null>(null);
  const previousFocusRef = useRef<HTMLElement | null>(
    open && typeof document !== 'undefined' ? (document.activeElement as HTMLElement | null) : null,
  );
  const [rendered, setRendered] = useState(open);
  const [closing, setClosing] = useState(false);

  const onCloseRef = useRef(onClose);
  onCloseRef.current = onClose;
  const dismissibleRef = useRef(dismissible);
  dismissibleRef.current = dismissible;
  const openRef = useRef(open);
  openRef.current = open;

  // Direct 1:1 pointer drag-to-dismiss on mobile bottom sheets
  const [sheetY, setSheetY] = useState(0);
  const [sheetDragging, setSheetDragging] = useState(false);
  const [dismissedByDrag, setDismissedByDrag] = useState(false);
  const dragDismissPendingRef = useRef(false);
  const dragStartYRef = useRef<number | null>(null);
  const dragStartTimeRef = useRef<number>(0);

  useEffect(() => {
    if (open) {
      if (!rendered) {
        previousFocusRef.current = document.activeElement as HTMLElement | null;
      }
      dragDismissPendingRef.current = false;
      setRendered(true);
      setClosing(false);
      setSheetY(0);
      setSheetDragging(false);
      setDismissedByDrag(false);
      return;
    }
    if (!rendered) return;
    if (prefersReducedMotion()) {
      dragDismissPendingRef.current = false;
      setRendered(false);
      setClosing(false);
      setSheetY(0);
      setDismissedByDrag(false);
      previousFocusRef.current?.focus?.();
      return;
    }
    if (dragDismissPendingRef.current) {
      setDismissedByDrag(true);
      setSheetY(window.innerHeight);
    }
    setClosing(true);
    const timer = window.setTimeout(() => {
      dragDismissPendingRef.current = false;
      setRendered(false);
      setClosing(false);
      setSheetY(0);
      setDismissedByDrag(false);
      previousFocusRef.current?.focus?.();
    }, 155);
    return () => window.clearTimeout(timer);
  }, [open, rendered]);

  useEffect(() => {
    if (!open) return;
    const unlockScroll = lockBodyScroll();
    const onKey = (event: KeyboardEvent) => {
      if (event.key === 'Escape') {
        if (!dismissibleRef.current) return;
        event.stopPropagation();
        onCloseRef.current();
        return;
      }
      if (event.key === 'Tab') {
        const container = dialogRef.current;
        if (!container) return;
        const focusables = Array.from(
          container.querySelectorAll<HTMLElement>(
            'a[href], button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])',
          ),
        ).filter((el) => !el.closest('[inert]') && el.offsetParent !== null);
        if (focusables.length === 0) {
          event.preventDefault();
          container.focus({ preventScroll: true });
          return;
        }
        const first = focusables[0]!;
        const last = focusables[focusables.length - 1]!;
        const active = document.activeElement as HTMLElement | null;
        if (event.shiftKey) {
          if (!active || active === first || !container.contains(active)) {
            event.preventDefault();
            last.focus({ preventScroll: true });
          }
        } else if (!active || active === last || !container.contains(active)) {
          event.preventDefault();
          first.focus({ preventScroll: true });
        }
      }
    };
    document.addEventListener('keydown', onKey);
    return () => {
      document.removeEventListener('keydown', onKey);
      unlockScroll();
    };
  }, [open]);

  useEffect(() => {
    if (!open || !rendered) return;
    const focusFrame = window.requestAnimationFrame(() => {
      if (initialFocusRef?.current) {
        initialFocusRef.current.focus({ preventScroll: true });
        return;
      }
      const container = dialogRef.current;
      if (!container) return;
      if (container.contains(document.activeElement)) return;
      const focusable = container.querySelector<HTMLElement>(
        'input:not([disabled]), textarea:not([disabled]), select:not([disabled]), button:not([disabled]):not([data-close-icon])',
      );
      (focusable ?? container).focus({ preventScroll: true });
    });
    return () => {
      window.cancelAnimationFrame(focusFrame);
    };
  }, [open, rendered, initialFocusRef]);

  const onSheetPointerDown = (event: ReactPointerEvent<HTMLDivElement>) => {
    if (!dismissibleRef.current) return;
    if (window.innerWidth >= 640) return;
    if (event.pointerType === 'mouse' && event.button !== 0) return;
    if ((event.target as HTMLElement | null)?.closest('button, a, input, textarea, select')) {
      return;
    }
    dragStartYRef.current = event.clientY;
    dragStartTimeRef.current = performance.now();
    setSheetDragging(true);
    event.currentTarget.setPointerCapture(event.pointerId);
  };

  const onSheetPointerMove = (event: ReactPointerEvent<HTMLDivElement>) => {
    if (!sheetDragging || dragStartYRef.current === null) return;
    const delta = event.clientY - dragStartYRef.current;
    // Rubber-band resistance when pulling upward; 1:1 tracking downward
    setSheetY(delta < 0 ? Math.round(delta * 0.22) : delta);
  };

  const onSheetPointerCancel = (event: ReactPointerEvent<HTMLDivElement>) => {
    if (!sheetDragging) return;
    if (event.currentTarget.hasPointerCapture(event.pointerId)) {
      event.currentTarget.releasePointerCapture(event.pointerId);
    }
    setSheetDragging(false);
    dragStartYRef.current = null;
    dragDismissPendingRef.current = false;
    setSheetY(0);
  };

  const onSheetPointerEnd = (event: ReactPointerEvent<HTMLDivElement>) => {
    if (!sheetDragging) return;
    if (event.currentTarget.hasPointerCapture(event.pointerId)) {
      event.currentTarget.releasePointerCapture(event.pointerId);
    }
    const elapsed = Math.max(1, performance.now() - dragStartTimeRef.current);
    const velocity = sheetY / elapsed; // px/ms
    setSheetDragging(false);
    dragStartYRef.current = null;
    if (dismissibleRef.current && (sheetY > 96 || (sheetY > 36 && velocity > 0.45))) {
      dragDismissPendingRef.current = true;
      onCloseRef.current();
      // If parent refuses to close (e.g. async lock), snap back instead of stranding off-screen
      window.requestAnimationFrame(() => {
        if (openRef.current) {
          dragDismissPendingRef.current = false;
          setSheetY(0);
        }
      });
    } else {
      setSheetY(0);
    }
  };

  if (!rendered) return null;
  const isMobile = typeof window !== 'undefined' && window.innerWidth < 640;
  const useDragTransform = sheetDragging || sheetY !== 0 || dismissedByDrag;

  return (
    <div
      className="fixed inset-0 z-[70] flex items-end justify-center p-0 sm:items-center sm:p-4"
      data-state={closing ? 'closing' : 'open'}
    >
      <div
        className={cn(
          'clavis-backdrop absolute inset-0 bg-black/70 backdrop-blur-[3px]',
          closing ? 'animate-fade-out' : 'animate-fade',
        )}
        style={
          !closing && sheetY > 0 ? { opacity: Math.max(0.2, 1 - sheetY / 320) } : undefined
        }
        onClick={() => {
          if (dismissible) onClose();
        }}
        aria-hidden="true"
      />
      <div
        ref={dialogRef}
        tabIndex={-1}
        role="dialog"
        aria-modal="true"
        aria-labelledby={titleId}
        style={
          useDragTransform
            ? {
                transform: `translate3d(0, ${sheetY}px, 0)`,
                transition: sheetDragging
                  ? 'none'
                  : dismissedByDrag
                    ? 'transform 155ms var(--ease-exit)'
                    : 'transform 220ms var(--ease-apple)',
              }
            : undefined
        }
        className={cn(
          'relative max-h-[92vh] w-full overflow-y-auto rounded-t-2xl border border-white/10 bg-ink-900 shadow-[0_40px_120px_-30px_rgba(0,0,0,0.95)] focus:outline-none sm:rounded-2xl',
          dismissedByDrag
            ? ''
            : closing
              ? isMobile
                ? 'animate-sheet-out'
                : 'animate-rise-out'
              : isMobile
                ? 'animate-sheet-in'
                : 'animate-rise',
          width,
        )}
      >
        <div
          className="flex justify-center pt-2.5 pb-0.5 sm:hidden"
          onPointerDown={onSheetPointerDown}
          onPointerMove={onSheetPointerMove}
          onPointerUp={onSheetPointerEnd}
          onPointerCancel={onSheetPointerCancel}
          style={{ touchAction: 'none' }}
          aria-hidden="true"
        >
          <div className="h-1 w-9 rounded-full bg-white/20" />
        </div>
        <div
          className="flex items-start justify-between gap-4 border-b border-white/[0.06] px-5 py-4"
          onPointerDown={onSheetPointerDown}
          onPointerMove={onSheetPointerMove}
          onPointerUp={onSheetPointerEnd}
          onPointerCancel={onSheetPointerCancel}
          style={isMobile ? { touchAction: 'none' } : undefined}
        >
          <div>
            <h2 id={titleId} className="font-display text-xl text-mist-50">
              {title}
            </h2>
            {description ? <p className="mt-1 text-sm text-mist-400">{description}</p> : null}
          </div>
          <button
            type="button"
            data-close-icon="true"
            disabled={!dismissible}
            onClick={() => {
              if (dismissible) onClose();
            }}
            className="rounded-md p-1 text-mist-500 transition-[background-color,color,transform] duration-150 hover:bg-white/[0.06] hover:text-white active:scale-90 disabled:pointer-events-none disabled:opacity-40"
            aria-label={t('common.close')}
          >
            <XIcon className="h-4 w-4" />
          </button>
        </div>
        <div className="px-5 py-5">{children}</div>
        {footer ? (
          <div className="flex flex-wrap items-center justify-end gap-2 border-t border-white/[0.06] px-5 py-4">
            {footer}
          </div>
        ) : null}
      </div>
    </div>
  );
}

/**
 * Standardized confirmation modal for irreversible or access-cutting actions.
 * Always focuses the safe Cancel action by default so accidental Enter never triggers loss.
 */
export function ConfirmModal({
  open,
  onClose,
  onConfirm,
  title,
  description,
  confirmLabel,
  cancelLabel,
  tone = 'danger',
  loading = false,
  children,
}: {
  open: boolean;
  onClose: () => void;
  onConfirm: () => void | Promise<void>;
  title: string;
  description: string;
  confirmLabel: string;
  cancelLabel?: string;
  tone?: 'danger' | 'primary';
  loading?: boolean;
  children?: ReactNode;
}) {
  const { t } = useI18n();
  const cancelRef = useRef<HTMLButtonElement | null>(null);
  const safeClose = () => {
    if (!loading) onClose();
  };
  return (
    <Modal
      open={open}
      onClose={safeClose}
      dismissible={!loading}
      title={title}
      description={description}
      initialFocusRef={cancelRef}
      width="max-w-md"
      footer={
        <>
          <button
            ref={cancelRef}
            type="button"
            onClick={safeClose}
            disabled={loading}
            className={buttonClass('secondary', 'md')}
          >
            {cancelLabel ?? t('common.cancel')}
          </button>
          <Button
            variant={tone === 'danger' ? 'danger' : 'primary'}
            onClick={() => void onConfirm()}
            loading={loading}
          >
            {confirmLabel}
          </Button>
        </>
      }
    >
      {children}
    </Modal>
  );
}
