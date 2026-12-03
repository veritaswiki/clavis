import {
  useEffect,
  useRef,
  useState,
  type PointerEvent as ReactPointerEvent,
  type RefObject,
} from 'react';
import { prefersReducedMotion } from '@clavis/shared/browser';
import { lockBodyScroll } from './motion';

const FOCUSABLE_SELECTOR =
  'a[href], button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])';

const INITIAL_FOCUS_SELECTOR =
  'input:not([disabled]), textarea:not([disabled]), select:not([disabled]), button:not([disabled]):not([data-close-icon])';

export interface UseDismissibleLayerOptions {
  open: boolean;
  onClose: () => void;
  dismissible?: boolean;
  containerRef: RefObject<HTMLDivElement | null>;
  initialFocusRef?: RefObject<HTMLElement | null>;
  returnFocusRef?: RefObject<HTMLElement | null>;
  axis: 'x' | 'y';
  canDrag?: () => boolean;
  ignoreTargetSelector?: string;
  rubberBandFactor?: number;
  distanceThreshold?: number;
  velocityDistanceThreshold?: number;
  velocityThreshold?: number;
  dismissOffset: () => number;
  backdropFadeDivisor?: number;
  exitDurationMs?: number;
}

/**
 * Shared dismissible overlay lifecycle for Modal sheets and Shell drawers:
 * - 155ms reduced-motion-aware exit animation before unmount
 * - Ref-counted body scroll lock
 * - Escape key dismissal and strict Tab/Shift+Tab focus-trap
 * - Direct 1:1 pointer-capture drag-to-dismiss with velocity & rubber-band physics
 */
export function useDismissibleLayer({
  open,
  onClose,
  dismissible = true,
  containerRef,
  initialFocusRef,
  returnFocusRef,
  axis,
  canDrag,
  ignoreTargetSelector = 'button, a, input, textarea, select',
  rubberBandFactor = 0.22,
  distanceThreshold = 96,
  velocityDistanceThreshold = 36,
  velocityThreshold = 0.45,
  dismissOffset,
  backdropFadeDivisor = 320,
  exitDurationMs = 155,
}: UseDismissibleLayerOptions) {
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
  const canDragRef = useRef(canDrag);
  canDragRef.current = canDrag;
  const dismissOffsetRef = useRef(dismissOffset);
  dismissOffsetRef.current = dismissOffset;

  const [dragOffset, setDragOffset] = useState(0);
  const [dragging, setDragging] = useState(false);
  const [dismissedByDrag, setDismissedByDrag] = useState(false);
  const dragDismissPendingRef = useRef(false);
  const dragStartPosRef = useRef<number | null>(null);
  const dragStartTimeRef = useRef<number>(0);

  useEffect(() => {
    const restoreFocus = () => {
      if (returnFocusRef?.current) {
        returnFocusRef.current.focus({ preventScroll: true });
      } else {
        previousFocusRef.current?.focus?.();
      }
    };

    if (open) {
      if (!rendered && !returnFocusRef) {
        previousFocusRef.current = document.activeElement as HTMLElement | null;
      }
      dragDismissPendingRef.current = false;
      setRendered(true);
      setClosing(false);
      setDragOffset(0);
      setDragging(false);
      setDismissedByDrag(false);
      return;
    }
    if (!rendered) return;
    if (prefersReducedMotion()) {
      dragDismissPendingRef.current = false;
      setRendered(false);
      setClosing(false);
      setDragOffset(0);
      setDismissedByDrag(false);
      restoreFocus();
      return;
    }
    if (dragDismissPendingRef.current) {
      setDismissedByDrag(true);
      setDragOffset(dismissOffsetRef.current());
    }
    setClosing(true);
    const timer = window.setTimeout(() => {
      dragDismissPendingRef.current = false;
      setRendered(false);
      setClosing(false);
      setDragOffset(0);
      setDismissedByDrag(false);
      restoreFocus();
    }, exitDurationMs);
    return () => window.clearTimeout(timer);
  }, [open, rendered, exitDurationMs, returnFocusRef]);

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
        const container = containerRef.current;
        if (!container) return;
        const focusables = Array.from(container.querySelectorAll<HTMLElement>(FOCUSABLE_SELECTOR)).filter(
          (el) => !el.closest('[inert]') && el.offsetParent !== null,
        );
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
  }, [open, containerRef]);

  useEffect(() => {
    if (!open || !rendered) return;
    const focusFrame = window.requestAnimationFrame(() => {
      if (initialFocusRef?.current) {
        initialFocusRef.current.focus({ preventScroll: true });
        return;
      }
      const container = containerRef.current;
      if (!container) return;
      if (container.contains(document.activeElement)) return;
      const focusable = container.querySelector<HTMLElement>(INITIAL_FOCUS_SELECTOR);
      (focusable ?? container).focus({ preventScroll: true });
    });
    return () => {
      window.cancelAnimationFrame(focusFrame);
    };
  }, [open, rendered, initialFocusRef, containerRef]);

  const onPointerDown = (event: ReactPointerEvent<HTMLDivElement>) => {
    if (!dismissibleRef.current) return;
    if (canDragRef.current && !canDragRef.current()) return;
    if (event.pointerType === 'mouse' && event.button !== 0) return;
    if ((event.target as HTMLElement | null)?.closest(ignoreTargetSelector)) return;
    dragStartPosRef.current = axis === 'x' ? event.clientX : event.clientY;
    dragStartTimeRef.current = performance.now();
    setDragging(true);
    event.currentTarget.setPointerCapture(event.pointerId);
  };

  const onPointerMove = (event: ReactPointerEvent<HTMLDivElement>) => {
    if (!dragging || dragStartPosRef.current === null) return;
    const currentPos = axis === 'x' ? event.clientX : event.clientY;
    const delta = currentPos - dragStartPosRef.current;
    setDragOffset(delta < 0 ? Math.round(delta * rubberBandFactor) : delta);
  };

  const onPointerCancel = (event: ReactPointerEvent<HTMLDivElement>) => {
    if (!dragging) return;
    if (event.currentTarget.hasPointerCapture(event.pointerId)) {
      event.currentTarget.releasePointerCapture(event.pointerId);
    }
    setDragging(false);
    dragStartPosRef.current = null;
    dragDismissPendingRef.current = false;
    setDragOffset(0);
  };

  const onPointerUp = (event: ReactPointerEvent<HTMLDivElement>) => {
    if (!dragging) return;
    if (event.currentTarget.hasPointerCapture(event.pointerId)) {
      event.currentTarget.releasePointerCapture(event.pointerId);
    }
    const elapsed = Math.max(1, performance.now() - dragStartTimeRef.current);
    const velocity = dragOffset / elapsed;
    setDragging(false);
    dragStartPosRef.current = null;
    if (
      dismissibleRef.current &&
      (dragOffset > distanceThreshold ||
        (dragOffset > velocityDistanceThreshold && velocity > velocityThreshold))
    ) {
      dragDismissPendingRef.current = true;
      onCloseRef.current();
      window.requestAnimationFrame(() => {
        if (openRef.current) {
          dragDismissPendingRef.current = false;
          setDragOffset(0);
        }
      });
    } else {
      setDragOffset(0);
    }
  };

  const backdropOpacity =
    !closing && dragOffset > 0 ? Math.max(0.2, 1 - dragOffset / backdropFadeDivisor) : undefined;

  return {
    rendered,
    closing,
    dragOffset,
    dragging,
    dismissedByDrag,
    backdropOpacity,
    pointerHandlers: {
      onPointerDown,
      onPointerMove,
      onPointerUp,
      onPointerCancel,
    },
  };
}
