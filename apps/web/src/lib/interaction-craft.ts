import { useCallback, useEffect, useRef, useState } from 'react';
import { prefersReducedMotion } from '@clavis/shared/browser';

export interface CoyoteController {
  setActive: (next: boolean) => void;
  isWithinGrace: () => boolean;
  dispose: () => void;
}

/**
 * Pure controller backing `useCoyoteTime`: activates immediately and holds the
 * active state for `graceMs` after deactivation so slight pointer/timing slips
 * still register cleanly.
 */
export function createCoyoteController(
  graceMs: number,
  onChange: (effectiveActive: boolean) => void,
): CoyoteController {
  let effective = false;
  let timer: ReturnType<typeof setTimeout> | null = null;

  const clear = () => {
    if (timer !== null) {
      clearTimeout(timer);
      timer = null;
    }
  };

  return {
    setActive(next: boolean) {
      if (next) {
        clear();
        if (!effective) {
          effective = true;
          onChange(true);
        }
        return;
      }
      if (!effective) return;
      clear();
      const clamped = Math.max(0, graceMs);
      if (clamped === 0) {
        effective = false;
        onChange(false);
        return;
      }
      timer = setTimeout(() => {
        timer = null;
        effective = false;
        onChange(false);
      }, clamped);
    },
    isWithinGrace: () => effective,
    dispose() {
      clear();
    },
  };
}

/**
 * Coyote-time grace window for hover menus, popovers, and dismissible controls.
 * Remains `true` for `graceMs` after `active` turns `false`.
 */
export function useCoyoteTime(active: boolean, graceMs = 180): boolean {
  const [effective, setEffective] = useState(active);
  const timerRef = useRef<ReturnType<typeof setTimeout> | null>(null);

  useEffect(() => {
    if (active) {
      if (timerRef.current !== null) {
        clearTimeout(timerRef.current);
        timerRef.current = null;
      }
      setEffective(true);
      return;
    }
    const clamped = Math.max(0, graceMs);
    if (clamped === 0) {
      setEffective(false);
      return;
    }
    timerRef.current = setTimeout(() => {
      timerRef.current = null;
      setEffective(false);
    }, clamped);
    return () => {
      if (timerRef.current !== null) {
        clearTimeout(timerRef.current);
        timerRef.current = null;
      }
    };
  }, [active, graceMs]);

  return effective;
}

/**
 * Pure hitstop helper: introduces a subtle micro-pause before executing a
 * high-stakes confirmation action (kill-switch, vault unlock, KEK rotation,
 * session revoke). Automatically collapses to 0ms when `prefersReducedMotion()`
 * is active.
 */
export async function runHitstop<T>(
  action: () => Promise<T> | T,
  durationMs = 45,
): Promise<T> {
  const delay = prefersReducedMotion() ? 0 : Math.max(0, durationMs);
  if (delay > 0) {
    await new Promise<void>((resolve) => {
      setTimeout(resolve, delay);
    });
  }
  return action();
}

/**
 * React hook wrapping `runHitstop` with an `active` flag so the triggering
 * control can show a brief tactile press/freeze state before executing.
 */
export function useHitstop(durationMs = 45) {
  const [active, setActive] = useState(false);
  const mountedRef = useRef(true);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

  const execute = useCallback(
    async <T,>(action: () => Promise<T> | T): Promise<T> => {
      const delay = prefersReducedMotion() ? 0 : Math.max(0, durationMs);
      if (delay > 0) {
        setActive(true);
        await new Promise<void>((resolve) => {
          setTimeout(resolve, delay);
        });
        if (mountedRef.current) setActive(false);
      }
      return action();
    },
    [durationMs],
  );

  return { active, execute };
}

export interface ImpactFrameState {
  active: boolean;
  reducedMotion: boolean;
  trigger: () => void;
  className: string;
  dataAttr: { 'data-impact'?: 'active' | 'reduced' };
}

/**
 * Crisp tactile visual feedback pulse for commit actions (copy secret, verify
 * PQ signature, lock vault, send mail). Respects `prefersReducedMotion()` by
 * switching to a static accent-border cue without scale/pulse animation.
 */
export function useImpactFrame(durationMs = 110): ImpactFrameState {
  const [active, setActive] = useState(false);
  const [reducedMotion, setReducedMotion] = useState(false);
  const timerRef = useRef<ReturnType<typeof setTimeout> | null>(null);

  useEffect(() => {
    return () => {
      if (timerRef.current !== null) {
        clearTimeout(timerRef.current);
        timerRef.current = null;
      }
    };
  }, []);

  const trigger = useCallback(() => {
    const reduced = prefersReducedMotion();
    setReducedMotion(reduced);
    setActive(true);
    if (timerRef.current !== null) clearTimeout(timerRef.current);
    const hold = Math.max(40, durationMs);
    timerRef.current = setTimeout(() => {
      timerRef.current = null;
      setActive(false);
    }, hold);
  }, [durationMs]);

  return {
    active,
    reducedMotion,
    trigger,
    className: active ? 'clavis-impact-frame' : '',
    dataAttr: active ? { 'data-impact': reducedMotion ? 'reduced' : 'active' } : {},
  };
}

/**
 * Delays showing a pending/spinner indicator by `delayMs` (default 150ms) so
 * fast responses never flicker a loading spinner, improving perceived latency.
 */
export function useDelayedPending(loading: boolean, delayMs = 150): boolean {
  const [visible, setVisible] = useState(false);

  useEffect(() => {
    if (!loading) {
      setVisible(false);
      return;
    }
    const clamped = Math.max(0, delayMs);
    if (clamped === 0) {
      setVisible(true);
      return;
    }
    const timer = setTimeout(() => {
      setVisible(true);
    }, clamped);
    return () => clearTimeout(timer);
  }, [loading, delayMs]);

  return visible;
}

export interface HoverPrefetchHandlers {
  onMouseEnter: () => void;
  onMouseLeave: () => void;
  onFocus: () => void;
  onBlur: () => void;
  cancel: () => void;
}

/**
 * Pre-warms route chunks or data queries after sustained pointer hover or
 * keyboard focus (`delayMs = 80ms`), cancelling if the user moves past quickly.
 */
export function useHoverPrefetch(
  prefetchFn: () => void | Promise<unknown>,
  delayMs = 80,
): HoverPrefetchHandlers {
  const fnRef = useRef(prefetchFn);
  fnRef.current = prefetchFn;
  const timerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const firedRef = useRef(false);

  const cancel = useCallback(() => {
    if (timerRef.current !== null) {
      clearTimeout(timerRef.current);
      timerRef.current = null;
    }
  }, []);

  useEffect(() => cancel, [cancel]);

  const schedule = useCallback(() => {
    if (firedRef.current) return;
    cancel();
    const clamped = Math.max(0, delayMs);
    if (clamped === 0) {
      firedRef.current = true;
      void Promise.resolve(fnRef.current()).catch(() => undefined);
      return;
    }
    timerRef.current = setTimeout(() => {
      timerRef.current = null;
      firedRef.current = true;
      void Promise.resolve(fnRef.current()).catch(() => undefined);
    }, clamped);
  }, [cancel, delayMs]);

  return {
    onMouseEnter: schedule,
    onMouseLeave: cancel,
    onFocus: schedule,
    onBlur: cancel,
    cancel,
  };
}
