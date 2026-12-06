import { prefersReducedMotion } from '@clavis/shared/browser';
import type { MailSummaryDTO } from '@clavis/shared/types';
import type { ContentTranslationKey } from '../i18n/content';
import { createContentSession, type ContentSession } from '../lib/content-session';
import { findFields, type DetectedFields } from '../lib/dom-utils';
import { OVERLAY_HOST_Z_INDEX } from '../lib/shadow-tokens';
import { createOverlayFieldActions } from './field-actions';
import {
  attachOverlayDrag,
  collectProtectedRects,
  computeOverlayPosition,
  OVERLAY_CARD_WIDTH,
  OVERLAY_MARGIN,
} from './position';
import { OVERLAY_STYLE } from './styles';
import {
  INITIAL_OVERLAY_STATE,
  renderOverlayBody,
  renderOverlayHeaderMarkup,
  type OverlayPhase,
  type OverlayState,
} from './templates';

export const OVERLAY_HOST_ID = 'clavis-one-tap-root';

/**
 * Factory-backed one-tap sign-in Shadow DOM overlay controller.
 * Keeping internal state in closure bindings allows the content-script bundle
 * to minify private state names without affecting external semantics.
 */
export function createClavisOverlay(session: ContentSession = createContentSession()): {
  start: () => void;
} {
  const host = document.createElement('div');
  host.id = OVERLAY_HOST_ID;
  host.style.cssText = [
    'position:fixed',
    `left:${OVERLAY_MARGIN}px`,
    `top:${OVERLAY_MARGIN}px`,
    `z-index:${OVERLAY_HOST_Z_INDEX}`,
    `width:${OVERLAY_CARD_WIDTH}px`,
    'max-width:calc(100vw - 24px)',
    'pointer-events:none',
    'display:none',
  ].join(';');
  const shadow = host.attachShadow({ mode: 'closed' });
  const style = document.createElement('style');
  style.textContent = OVERLAY_STYLE;
  shadow.appendChild(style);
  const mount = document.createElement('div');
  const cardEl = document.createElement('div');
  cardEl.className = 'card';
  cardEl.dataset.state = 'hidden';
  const headEl = document.createElement('div');
  headEl.className = 'head';
  const bodyEl = document.createElement('div');
  bodyEl.className = 'body';
  cardEl.appendChild(headEl);
  cardEl.appendChild(bodyEl);
  mount.appendChild(cardEl);
  shadow.appendChild(mount);

  let fields: DetectedFields = findFields();
  let state: OverlayState = { ...INITIAL_OVERLAY_STATE };
  let lastRenderedPhase: OverlayPhase | null = null;
  let renderedHeaderRevision = -1;
  let copilotMode = false;
  let collapsed = false;
  let autoCollapsed = false;
  let userExpanded = false;
  let suppressed = false;
  let dismissed = false;
  let userPosition: { left: number; top: number } | null = null;
  let copiedAction: string | null = null;
  let copiedTimer: number | undefined;
  let positionFrame = 0;
  let openFrame = 0;
  let closeTimer: number | undefined;
  let mutationTimer: number | undefined;
  let waitTimer: number | undefined;

  const t = (key: ContentTranslationKey): string => session.t(key);
  const hasNonPasswordAnchor = (target: DetectedFields = fields): boolean =>
    Boolean(target.email || target.otp);

  const shouldShowForFields = (target: DetectedFields): boolean => {
    if (suppressed || !target.anchor) return false;
    if (copilotMode && !hasNonPasswordAnchor(target)) return false;
    return true;
  };

  const renderHeader = (): void => {
    const revision = session.getStringsRevision();
    cardEl.dataset.collapsed = collapsed ? 'true' : 'false';
    const existingToggle = headEl.querySelector('[data-action="toggle-collapse"]');
    if (!existingToggle || renderedHeaderRevision !== revision) {
      headEl.innerHTML = renderOverlayHeaderMarkup(session.t);
      renderedHeaderRevision = revision;
    }
    const toggle = headEl.querySelector('[data-action="toggle-collapse"]');
    if (toggle) {
      toggle.textContent = collapsed ? '+' : '−';
      toggle.setAttribute('aria-label', t(collapsed ? 'overlay.expandAria' : 'overlay.minimizeAria'));
      toggle.setAttribute('aria-expanded', collapsed ? 'false' : 'true');
    }
  };

  const position = (): void => {
    const vw = window.innerWidth;
    const vh = window.innerHeight;
    const fullWidth = Math.min(OVERLAY_CARD_WIDTH, vw - OVERLAY_MARGIN * 2);
    cardEl.dataset.collapsed = collapsed ? 'true' : 'false';
    host.style.width = collapsed ? 'auto' : `${fullWidth}px`;
    const measured = cardEl.getBoundingClientRect();
    const cardWidth = collapsed ? Math.max(132, Math.ceil(measured.width) || 148) : fullWidth;
    const cardHeight = Math.ceil(measured.height) || (collapsed ? 38 : 210);

    const anchor = fields.anchor;
    const formEl = anchor?.closest('form') ?? null;
    const containerEl =
      formEl?.parentElement &&
      formEl.parentElement !== document.body &&
      formEl.parentElement !== document.documentElement
        ? formEl.parentElement
        : null;

    const layout = computeOverlayPosition({
      viewportWidth: vw,
      viewportHeight: vh,
      anchorRect: anchor?.getBoundingClientRect() ?? null,
      formRect: formEl?.getBoundingClientRect() ?? null,
      containerRect: containerEl?.getBoundingClientRect() ?? null,
      protectedRects: collectProtectedRects(fields),
      cardWidth,
      cardHeight,
      collapsed,
      autoCollapsed,
      userExpanded,
      userPosition,
      isIdlePhase: state.phase === 'idle',
    });

    if (layout.action === 'expand' || layout.action === 'collapse') {
      collapsed = layout.action === 'collapse';
      autoCollapsed = collapsed;
      renderHeader();
      position();
      return;
    }
    if (layout.clampedUserPosition) userPosition = layout.clampedUserPosition;
    host.style.left = `${layout.left}px`;
    host.style.top = `${layout.top}px`;
  };

  const schedulePosition = (): void => {
    if (positionFrame) return;
    positionFrame = window.requestAnimationFrame(() => {
      positionFrame = 0;
      position();
    });
  };

  const render = (): void => {
    const body = renderOverlayBody({
      state,
      fields,
      hostname: window.location.hostname,
      copilotMode,
      copiedAction,
      t: session.t,
    });

    // Preserve active focus inside the card body across state updates without recreating the card shell.
    const activeEl = shadow.activeElement as HTMLElement | null;
    const activeInBody = activeEl && bodyEl.contains(activeEl);
    const activeAction = activeInBody ? activeEl.getAttribute('data-action') : null;
    const activeUrl = activeInBody ? activeEl.getAttribute('data-url') : null;
    const phaseChanged = lastRenderedPhase !== null && lastRenderedPhase !== state.phase;
    lastRenderedPhase = state.phase;

    renderHeader();
    bodyEl.innerHTML = phaseChanged ? `<div class="body-enter">${body}</div>` : body;

    if (activeAction) {
      const selector = activeUrl
        ? `[data-action="${CSS.escape(activeAction)}"][data-url="${CSS.escape(activeUrl)}"]`
        : `[data-action="${CSS.escape(activeAction)}"]`;
      const restored = bodyEl.querySelector(selector) as HTMLElement | null;
      if (restored && !restored.hasAttribute('disabled')) {
        restored.focus({ preventScroll: true });
      }
    }
    schedulePosition();
  };

  const show = (): void => {
    dismissed = false;
    if (closeTimer) {
      window.clearTimeout(closeTimer);
      closeTimer = undefined;
    }
    if (openFrame) {
      window.cancelAnimationFrame(openFrame);
      openFrame = 0;
    }
    const wasHidden = host.style.display === 'none';
    host.style.display = 'block';
    render();
    if (wasHidden && !prefersReducedMotion()) {
      cardEl.dataset.state = 'hidden';
      openFrame = window.requestAnimationFrame(() => {
        openFrame = 0;
        cardEl.dataset.state = 'open';
      });
    } else {
      cardEl.dataset.state = 'open';
    }
  };

  const dismiss = (): void => {
    dismissed = true;
    if (openFrame) {
      window.cancelAnimationFrame(openFrame);
      openFrame = 0;
    }
    if (copiedTimer) {
      window.clearTimeout(copiedTimer);
      copiedTimer = undefined;
      copiedAction = null;
    }
    if (closeTimer) {
      window.clearTimeout(closeTimer);
      closeTimer = undefined;
    }
    if (prefersReducedMotion() || host.style.display === 'none') {
      cardEl.dataset.state = 'hidden';
      host.style.display = 'none';
      return;
    }
    cardEl.dataset.state = 'closing';
    closeTimer = window.setTimeout(() => {
      closeTimer = undefined;
      if (dismissed) {
        cardEl.dataset.state = 'hidden';
        host.style.display = 'none';
      }
    }, 185);
  };

  const toggleCollapse = (): void => {
    collapsed = !collapsed;
    autoCollapsed = false;
    userExpanded = !collapsed;
    renderHeader();
    schedulePosition();
  };

  const flashCopied = (actionKey: string): void => {
    copiedAction = actionKey;
    if (copiedTimer) window.clearTimeout(copiedTimer);
    render();
    copiedTimer = window.setTimeout(() => {
      copiedAction = null;
      copiedTimer = undefined;
      render();
    }, 1500);
  };

  renderHeader();

  const actions = createOverlayFieldActions({
    getState: () => state,
    setState: (next) => {
      state = next;
    },
    getFields: () => fields,
    getOrigin: () => window.location.origin,
    t,
    render,
    show,
    dismiss,
    toggleCollapse,
    flashCopied,
    scheduleWaitReminder: (callback, delayMs) => {
      if (waitTimer) window.clearTimeout(waitTimer);
      waitTimer = window.setTimeout(callback, delayMs);
    },
    clearWaitReminder: () => {
      if (waitTimer) {
        window.clearTimeout(waitTimer);
        waitTimer = undefined;
      }
    },
  });

  shadow.addEventListener('click', (event) => {
    if (!event.isTrusted) return;
    const target = (event.target as Element | null)?.closest('[data-action]');
    if (!target) return;
    event.preventDefault();
    event.stopPropagation();
    const action = target.getAttribute('data-action');
    const url = target.getAttribute('data-url');
    if (action) void actions.handleAction(action, url);
  });

  shadow.addEventListener('keydown', (event: Event) => {
    if (!event.isTrusted) return;
    if ((event as KeyboardEvent).key === 'Escape') {
      event.preventDefault();
      dismiss();
    }
  });

  attachOverlayDrag({
    headEl,
    hostEl: host,
    cardEl,
    onUserPosition: (pos) => {
      userPosition = pos;
    },
    onResetPosition: schedulePosition,
  });

  document.addEventListener(
    'focusin',
    (event: FocusEvent) => {
      const target = event.target;
      if (!(target instanceof HTMLInputElement)) return;
      if (copilotMode && target.type === 'password') return;
      const next = findFields();
      if (!shouldShowForFields(next)) return;
      fields = next;
      dismissed = false;
      show();
    },
    true,
  );
  window.addEventListener('resize', schedulePosition, { passive: true });
  window.addEventListener('scroll', schedulePosition, { passive: true, capture: true });

  const observer = new MutationObserver(() => {
    if (mutationTimer) window.clearTimeout(mutationTimer);
    mutationTimer = window.setTimeout(() => {
      const next = findFields();
      if (!shouldShowForFields(next)) {
        host.style.display = 'none';
        return;
      }
      fields = next;
      if (!dismissed) show();
      schedulePosition();
    }, 200);
  });
  observer.observe(document.documentElement, { childList: true, subtree: true });

  session.subscribePush((message) => {
    if (message.type !== 'CLAVIS_MAIL') return;
    const event = message.event as {
      type?: string;
      identityId?: string;
      message?: MailSummaryDTO;
    };
    if (event?.type === 'mail.received' && event.identityId === state.identity?.id && event.message) {
      actions.applyIncomingMail(event.message);
    }
  });

  session.subscribeStatus(({ status, localeChanged, source }) => {
    if (suppressed) return;
    if (source !== 'push') {
      if (localeChanged && host.style.display !== 'none') render();
      return;
    }
    if (typeof status.copilotMode === 'boolean') {
      copilotMode = status.copilotMode;
      if (copilotMode && !hasNonPasswordAnchor()) {
        host.style.display = 'none';
      } else if (host.style.display !== 'none') {
        render();
      }
    } else if (localeChanged && host.style.display !== 'none') {
      render();
    }
    if (status.vaultUnlocked === false && !copilotMode && state.phase === 'ready') {
      state.note = t('overlay.noteVaultLocked');
      render();
    }
  });

  return {
    start(): void {
      document.documentElement.appendChild(host);
      void session.loadStatus().then((status) => {
        if (!status) {
          if (fields.anchor) show();
          return;
        }
        copilotMode = Boolean(status.copilotMode);
        if (status.apiBaseUrl && status.apiBaseUrl === window.location.origin) {
          suppressed = true;
          host.style.display = 'none';
          observer.disconnect();
          return;
        }
        if (shouldShowForFields(fields)) {
          show();
        } else {
          host.style.display = 'none';
        }
      });
    },
  };
}

export class ClavisOverlay {
  private readonly controller: { start: () => void };

  constructor(session: ContentSession = createContentSession()) {
    this.controller = createClavisOverlay(session);
  }

  start(): void {
    this.controller.start();
  }
}
