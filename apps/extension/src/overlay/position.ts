import { isVisible, type DetectedFields } from '../lib/dom-utils';

export const OVERLAY_CARD_WIDTH = 344;
export const OVERLAY_MARGIN = 12;

export interface RectLike {
  left: number;
  top: number;
  right: number;
  bottom: number;
  width: number;
  height: number;
}

export interface OverlayPositionInput {
  viewportWidth: number;
  viewportHeight: number;
  anchorRect: RectLike | null;
  formRect: RectLike | null;
  containerRect: RectLike | null;
  protectedRects: RectLike[];
  cardWidth: number;
  cardHeight: number;
  collapsed: boolean;
  autoCollapsed: boolean;
  userExpanded: boolean;
  userPosition: { left: number; top: number } | null;
  isIdlePhase: boolean;
}

export type OverlayPositionResult =
  | { action: 'expand' }
  | { action: 'collapse' }
  | { action: 'place'; left: number; top: number; clampedUserPosition?: { left: number; top: number } };

export function collectProtectedRects(fields: DetectedFields): DOMRect[] {
  const elements = new Set<Element>();
  if (fields.email) elements.add(fields.email);
  if (fields.secret) elements.add(fields.secret);
  if (fields.otp) elements.add(fields.otp);

  const form = fields.anchor?.closest('form');
  const scope: ParentNode = form ?? document;
  for (const el of scope.querySelectorAll(
    'input[type="password"], input[type="submit"], button[type="submit"], button:not([type]), input[autocomplete*="one-time-code"]',
  )) {
    if (isVisible(el)) elements.add(el);
  }

  const rects: DOMRect[] = [];
  for (const el of elements) {
    const r = el.getBoundingClientRect();
    if (r.width > 4 && r.height > 4) rects.push(r);
  }
  return rects;
}

/**
 * Pure non-obstructing overlay placement solver.
 * Prefers placing the card beside or below the form/card container without overlapping
 * password/submit controls, auto-collapsing to a pill chip on narrow or crowded viewports.
 */
export function computeOverlayPosition(input: OverlayPositionInput): OverlayPositionResult {
  const {
    viewportWidth: vw,
    viewportHeight: vh,
    anchorRect,
    formRect,
    containerRect,
    protectedRects,
    cardWidth: width,
    cardHeight: height,
    collapsed,
    autoCollapsed,
    userExpanded,
    userPosition,
    isIdlePhase,
  } = input;

  const margin = OVERLAY_MARGIN;
  const gap = 28;

  let groupLeft = anchorRect?.left ?? margin;
  let groupRight = anchorRect?.right ?? vw - margin;
  let groupTop = anchorRect?.top ?? margin;
  let groupBottom = anchorRect?.bottom ?? margin;

  if (formRect && formRect.width > 0 && formRect.height > 0) {
    groupLeft = Math.min(groupLeft, formRect.left);
    groupRight = Math.max(groupRight, formRect.right);
    groupTop = Math.min(groupTop, formRect.top);
    groupBottom = Math.max(groupBottom, formRect.bottom);

    // Include an enclosing sign-in card container when it tightly wraps the form
    // so neither the desktop card nor collapsed mobile chip touches its border (N3c).
    if (
      containerRect &&
      containerRect.width > 0 &&
      containerRect.height > 0 &&
      containerRect.width <= formRect.width + 128 &&
      containerRect.height <= formRect.height + 180 &&
      containerRect.bottom >= formRect.bottom &&
      containerRect.bottom - formRect.bottom <= 64
    ) {
      groupLeft = Math.min(groupLeft, containerRect.left);
      groupRight = Math.max(groupRight, containerRect.right);
      groupTop = Math.min(groupTop, containerRect.top);
      groupBottom = Math.max(groupBottom, containerRect.bottom);
    }
  }

  for (const r of protectedRects) {
    groupLeft = Math.min(groupLeft, r.left);
    groupRight = Math.max(groupRight, r.right);
    groupTop = Math.min(groupTop, r.top);
    groupBottom = Math.max(groupBottom, r.bottom);
  }

  const clampX = (x: number) => Math.max(margin, Math.min(x, vw - width - margin));
  const clampY = (y: number) => Math.max(margin, Math.min(y, vh - height - margin));

  // Respect explicit user-dragged position without auto-collapsing on scroll/resize
  if (userPosition) {
    const left = Math.round(clampX(userPosition.left));
    const top = Math.round(clampY(userPosition.top));
    return { action: 'place', left, top, clampedUserPosition: { left, top } };
  }

  // Restore an auto-collapsed mobile chip automatically when the viewport widens back to desktop.
  if (collapsed && autoCollapsed && vw > 520) {
    return { action: 'expand' };
  }

  const candidates: Array<{ left: number; top: number; fits: boolean }> = [
    // 1. Right of form/anchor — never obscures vertical form stack (email -> password -> submit)
    {
      left: groupRight + gap,
      top: clampY(anchorRect ? anchorRect.top : groupTop),
      fits: groupRight + gap + width <= vw - margin,
    },
    // 2. Left of form/anchor
    {
      left: groupLeft - width - gap,
      top: clampY(anchorRect ? anchorRect.top : groupTop),
      fits: groupLeft - width - gap >= margin,
    },
    // 3. Below the entire form/card (below password, submit button, and card border)
    {
      left: clampX(groupLeft),
      top: groupBottom + (collapsed ? 16 : gap),
      fits: groupBottom + (collapsed ? 16 : gap) + height <= vh - margin,
    },
    // 4. Above the entire form/anchor
    {
      left: clampX(groupLeft),
      top: groupTop - height - (collapsed ? 16 : gap),
      fits: groupTop - height - (collapsed ? 16 : gap) >= margin,
    },
    // 5. Viewport corner docks (bottom-right, top-right, bottom-left, top-left)
    { left: vw - width - margin, top: vh - height - margin, fits: true },
    { left: vw - width - margin, top: margin, fits: true },
    { left: margin, top: vh - height - margin, fits: true },
    { left: margin, top: margin, fits: true },
  ];

  const overlapScore = (x: number, y: number): number => {
    const r1 = { left: x, top: y, right: x + width, bottom: y + height };
    let area = 0;
    for (const r2 of protectedRects) {
      const dx = Math.max(0, Math.min(r1.right, r2.right) - Math.max(r1.left, r2.left));
      const dy = Math.max(0, Math.min(r1.bottom, r2.bottom) - Math.max(r1.top, r2.top));
      area += dx * dy;
    }
    return area;
  };

  let best = candidates[candidates.length - 1]!;
  let bestScore = Number.POSITIVE_INFINITY;
  for (const candidate of candidates) {
    if (!candidate.fits) continue;
    const x = clampX(candidate.left);
    const y = clampY(candidate.top);
    const score = overlapScore(x, y);
    if (score < bestScore) {
      bestScore = score;
      best = { left: x, top: y, fits: true };
      if (score === 0) break;
    }
  }

  // If the best full-card spot overlaps password/submit controls, or on a narrow mobile
  // viewport where the card cannot sit beside the form and the user has not manually
  // expanded it, collapse to a compact non-obstructing chip.
  const fitsBeside = candidates[0]!.fits || candidates[1]!.fits;
  const isNarrowMobile = vw <= 520 && !fitsBeside && isIdlePhase;
  if (
    !collapsed &&
    !userExpanded &&
    (bestScore > 0 || isNarrowMobile) &&
    protectedRects.length > 0
  ) {
    return { action: 'collapse' };
  }

  return { action: 'place', left: Math.round(best.left), top: Math.round(best.top) };
}

/**
 * Direct 1:1 pointer dragging on the overlay header bar, clamped to viewport margins,
 * with double-click snapping back to automatic form anchoring.
 */
export function attachOverlayDrag(opts: {
  headEl: HTMLDivElement;
  hostEl: HTMLDivElement;
  cardEl: HTMLDivElement;
  onUserPosition: (pos: { left: number; top: number } | null) => void;
  onResetPosition: () => void;
}): void {
  const { headEl, hostEl, cardEl, onUserPosition, onResetPosition } = opts;
  let dragging = false;
  let dragOffsetX = 0;
  let dragOffsetY = 0;
  let dragWidth = OVERLAY_CARD_WIDTH;
  let dragHeight = 180;

  headEl.addEventListener('pointerdown', (event: PointerEvent) => {
    if (!event.isTrusted || event.button !== 0) return;
    if ((event.target as Element | null)?.closest('[data-action]')) return;
    const rect = hostEl.getBoundingClientRect();
    const cardRect = cardEl.getBoundingClientRect();
    dragging = true;
    dragOffsetX = event.clientX - rect.left;
    dragOffsetY = event.clientY - rect.top;
    dragWidth = cardRect.width || OVERLAY_CARD_WIDTH;
    dragHeight = cardRect.height || 180;
    headEl.dataset.dragging = 'true';
    headEl.setPointerCapture(event.pointerId);
    event.preventDefault();
  });

  headEl.addEventListener('pointermove', (event: PointerEvent) => {
    if (!dragging) return;
    const margin = OVERLAY_MARGIN;
    const maxX = Math.max(margin, window.innerWidth - dragWidth - margin);
    const maxY = Math.max(margin, window.innerHeight - dragHeight - margin);
    const left = Math.round(Math.max(margin, Math.min(maxX, event.clientX - dragOffsetX)));
    const top = Math.round(Math.max(margin, Math.min(maxY, event.clientY - dragOffsetY)));
    onUserPosition({ left, top });
    hostEl.style.left = `${left}px`;
    hostEl.style.top = `${top}px`;
  });

  const endDrag = (event: PointerEvent) => {
    if (!dragging) return;
    dragging = false;
    delete headEl.dataset.dragging;
    if (headEl.hasPointerCapture(event.pointerId)) {
      headEl.releasePointerCapture(event.pointerId);
    }
  };
  headEl.addEventListener('pointerup', endDrag);
  headEl.addEventListener('pointercancel', endDrag);
  headEl.addEventListener('dblclick', (event: MouseEvent) => {
    if (!event.isTrusted) return;
    if ((event.target as Element | null)?.closest('[data-action]')) return;
    onUserPosition(null);
    onResetPosition();
  });
}
