import { useEffect, useLayoutEffect, useRef, useState } from 'react';
import { prefersReducedMotion } from '@clavis/shared/browser';

/**
 * Smoothly interpolates numeric KPI values using an Apple ease-out-expo curve.
 * Interruptible mid-flight, zero layout shift (paired with tabular-nums), and
 * immediate when prefers-reduced-motion is enabled.
 */
export function useAnimatedNumber(target: number, durationMs = 260): number {
  const [display, setDisplay] = useState(target);
  const currentRef = useRef(target);
  const rafRef = useRef<number | null>(null);

  useEffect(() => {
    if (!Number.isFinite(target)) {
      currentRef.current = target;
      setDisplay(target);
      return;
    }
    const startVal = currentRef.current;
    if (startVal === target || prefersReducedMotion()) {
      currentRef.current = target;
      setDisplay(target);
      return;
    }
    const startTime = performance.now();
    const tick = (now: number) => {
      const elapsed = now - startTime;
      const t = Math.min(1, elapsed / durationMs);
      // Ease-out expo matching --ease-apple
      const eased = t === 1 ? 1 : 1 - Math.pow(2, -10 * t);
      const next = startVal + (target - startVal) * eased;
      currentRef.current = next;
      setDisplay(Math.round(next));
      if (t < 1) {
        rafRef.current = window.requestAnimationFrame(tick);
      } else {
        currentRef.current = target;
        setDisplay(target);
        rafRef.current = null;
      }
    };
    rafRef.current = window.requestAnimationFrame(tick);
    return () => {
      if (rafRef.current !== null) {
        window.cancelAnimationFrame(rafRef.current);
        rafRef.current = null;
      }
    };
  }, [target, durationMs]);

  return display;
}

export interface IndicatorRect {
  x: number;
  y: number;
  width: number;
  height: number;
  ready: boolean;
  animate: boolean;
}

/**
 * Ref-counted document body scroll lock shared across Modal and Shell drawer
 * so overlapping overlays closing out of order never leak `overflow: hidden`.
 */
let activeScrollLocks = 0;
let savedBodyOverflow: string | null = null;

export function lockBodyScroll(): () => void {
  if (typeof document === 'undefined') return () => {};
  if (activeScrollLocks === 0) {
    savedBodyOverflow = document.body.style.overflow;
    document.body.style.overflow = 'hidden';
  }
  activeScrollLocks += 1;
  let released = false;
  return () => {
    if (released) return;
    released = true;
    activeScrollLocks = Math.max(0, activeScrollLocks - 1);
    if (activeScrollLocks === 0) {
      document.body.style.overflow = savedBodyOverflow ?? '';
      savedBodyOverflow = null;
    }
  };
}

/**
 * Tracks the active item inside a container (segmented control or sidebar nav)
 * and computes GPU-composited translate3d + size coordinates with ResizeObserver.
 * Suppresses animation on initial mount so indicators never fly in from (0,0).
 */
export function useSlidingIndicator(activeKey: string | null, layoutKey?: string) {
  const containerRef = useRef<HTMLDivElement | null>(null);
  const itemRefs = useRef(new Map<string, HTMLElement>());
  const hasMountedRef = useRef(false);
  const prevActiveKeyRef = useRef<string | null>(activeKey);
  const [rect, setRect] = useState<IndicatorRect>({
    x: 0,
    y: 0,
    width: 0,
    height: 0,
    ready: false,
    animate: false,
  });

  const registerItem = (key: string) => (el: HTMLElement | null) => {
    if (el) itemRefs.current.set(key, el);
    else itemRefs.current.delete(key);
  };

  useLayoutEffect(() => {
    const measure = (shouldAnimate: boolean) => {
      const container = containerRef.current;
      const activeEl = activeKey ? itemRefs.current.get(activeKey) : null;
      if (!container || !activeEl) {
        setRect((prev) => (prev.ready ? { ...prev, ready: false } : prev));
        return;
      }
      const cRect = container.getBoundingClientRect();
      const elRect = activeEl.getBoundingClientRect();
      const width = elRect.width;
      const height = elRect.height;
      if (width === 0 || height === 0) return;
      const x = elRect.left - cRect.left - container.clientLeft + container.scrollLeft;
      const y = elRect.top - cRect.top - container.clientTop + container.scrollTop;
      setRect({
        x,
        y,
        width,
        height,
        ready: true,
        animate: shouldAnimate && !prefersReducedMotion(),
      });
    };

    const activeChanged = prevActiveKeyRef.current !== activeKey;
    const animate = hasMountedRef.current && activeChanged;
    measure(animate);
    hasMountedRef.current = true;
    prevActiveKeyRef.current = activeKey;

    const container = containerRef.current;
    const activeEl = activeKey ? itemRefs.current.get(activeKey) : null;
    if (!container || typeof ResizeObserver === 'undefined') return;
    const ro = new ResizeObserver(() => measure(false));
    ro.observe(container);
    if (activeEl) ro.observe(activeEl);
    return () => ro.disconnect();
  }, [activeKey, layoutKey]);

  return { containerRef, registerItem, rect };
}
