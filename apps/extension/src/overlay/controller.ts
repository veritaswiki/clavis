import type { Locale, MailSummaryDTO } from '@clavis/shared';
import { resolveExtensionLocale, translateExt, type ExtensionTranslationKey } from '../i18n/index';
import {
  findFields,
  prefersReducedMotion,
  type DetectedFields,
} from '../lib/dom-utils';
import type { ExtensionStatus } from '../lib/messages';
import { send } from '../lib/messages-client';
import { createOverlayFieldActions, type OverlayFieldActions } from './field-actions';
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

export class ClavisOverlay {
  private readonly host: HTMLDivElement;
  private readonly shadow: ShadowRoot;
  private readonly mount: HTMLDivElement;
  private readonly cardEl: HTMLDivElement;
  private readonly headEl: HTMLDivElement;
  private readonly bodyEl: HTMLDivElement;
  private readonly actions: OverlayFieldActions;
  private fields: DetectedFields;
  private state: OverlayState = { ...INITIAL_OVERLAY_STATE };
  private lastRenderedPhase: OverlayPhase | null = null;
  private locale: Locale = resolveExtensionLocale('auto');
  private renderedHeaderLocale: Locale | null = null;
  private copilotMode = false;
  private collapsed = false;
  private autoCollapsed = false;
  private userExpanded = false;
  private suppressed = false;
  private dismissed = false;
  private userPosition: { left: number; top: number } | null = null;
  private copiedAction: string | null = null;
  private copiedTimer: number | undefined;
  private positionFrame = 0;
  private openFrame = 0;
  private closeTimer: number | undefined;
  private mutationTimer: number | undefined;
  private waitTimer: number | undefined;
  private observer: MutationObserver | null = null;

  constructor() {
    this.host = document.createElement('div');
    this.host.id = OVERLAY_HOST_ID;
    this.host.style.cssText = [
      'position:fixed',
      `left:${OVERLAY_MARGIN}px`,
      `top:${OVERLAY_MARGIN}px`,
      'z-index:2147483646',
      `width:${OVERLAY_CARD_WIDTH}px`,
      'max-width:calc(100vw - 24px)',
      'pointer-events:none',
      'display:none',
    ].join(';');
    this.shadow = this.host.attachShadow({ mode: 'closed' });
    const style = document.createElement('style');
    style.textContent = OVERLAY_STYLE;
    this.shadow.appendChild(style);
    this.mount = document.createElement('div');
    this.cardEl = document.createElement('div');
    this.cardEl.className = 'card';
    this.cardEl.dataset.state = 'hidden';
    this.headEl = document.createElement('div');
    this.headEl.className = 'head';
    this.bodyEl = document.createElement('div');
    this.bodyEl.className = 'body';
    this.cardEl.appendChild(this.headEl);
    this.cardEl.appendChild(this.bodyEl);
    this.mount.appendChild(this.cardEl);
    this.shadow.appendChild(this.mount);
    this.renderHeader();
    this.fields = findFields();

    this.actions = createOverlayFieldActions({
      getState: () => this.state,
      setState: (next) => {
        this.state = next;
      },
      getFields: () => this.fields,
      getOrigin: () => window.location.origin,
      t: (key) => this.t(key),
      render: () => this.render(),
      show: () => this.show(),
      dismiss: () => this.dismiss(),
      toggleCollapse: () => this.toggleCollapse(),
      flashCopied: (actionKey) => this.flashCopied(actionKey),
      scheduleWaitReminder: (callback, delayMs) => {
        if (this.waitTimer) window.clearTimeout(this.waitTimer);
        this.waitTimer = window.setTimeout(callback, delayMs);
      },
      clearWaitReminder: () => {
        if (this.waitTimer) {
          window.clearTimeout(this.waitTimer);
          this.waitTimer = undefined;
        }
      },
    });

    this.shadow.addEventListener('click', (event) => {
      if (!event.isTrusted) return;
      const target = (event.target as Element | null)?.closest('[data-action]');
      if (!target) return;
      event.preventDefault();
      event.stopPropagation();
      const action = target.getAttribute('data-action');
      const url = target.getAttribute('data-url');
      if (action) void this.actions.handleAction(action, url);
    });

    this.shadow.addEventListener('keydown', (event: Event) => {
      if (!event.isTrusted) return;
      if ((event as KeyboardEvent).key === 'Escape') {
        event.preventDefault();
        this.dismiss();
      }
    });

    attachOverlayDrag({
      headEl: this.headEl,
      hostEl: this.host,
      cardEl: this.cardEl,
      onUserPosition: (pos) => {
        this.userPosition = pos;
      },
      onResetPosition: () => {
        this.schedulePosition();
      },
    });

    document.addEventListener('focusin', this.onFocusIn, true);
    window.addEventListener('resize', this.schedulePosition, { passive: true });
    window.addEventListener('scroll', this.schedulePosition, { passive: true, capture: true });

    this.observer = new MutationObserver(() => {
      if (this.mutationTimer) window.clearTimeout(this.mutationTimer);
      this.mutationTimer = window.setTimeout(() => {
        const next = findFields();
        if (!this.shouldShowForFields(next)) {
          this.host.style.display = 'none';
          return;
        }
        this.fields = next;
        if (!this.dismissed) this.show();
        this.schedulePosition();
      }, 200);
    });
    this.observer.observe(document.documentElement, { childList: true, subtree: true });

    chrome.runtime.onMessage.addListener((message: unknown) => {
      if (!message || typeof message !== 'object') return;
      const typed = message as { type?: string; event?: unknown; status?: unknown };
      if (typed.type === 'CLAVIS_MAIL') {
        const event = typed.event as {
          type?: string;
          identityId?: string;
          message?: MailSummaryDTO;
        };
        if (
          event?.type === 'mail.received' &&
          event.identityId === this.state.identity?.id &&
          event.message
        ) {
          this.actions.applyIncomingMail(event.message);
        }
      }
      if (typed.type === 'CLAVIS_STATUS') {
        const status = typed.status as Partial<ExtensionStatus> | undefined;
        let localeChanged = false;
        if (status?.localePreference) {
          const nextLocale = resolveExtensionLocale(status.localePreference);
          if (nextLocale !== this.locale) {
            this.locale = nextLocale;
            localeChanged = true;
          }
        }
        if (typeof status?.copilotMode === 'boolean') {
          this.copilotMode = status.copilotMode;
          if (this.copilotMode && !this.hasNonPasswordAnchor()) {
            this.host.style.display = 'none';
          } else if (this.host.style.display !== 'none') {
            this.render();
          }
        } else if (localeChanged && this.host.style.display !== 'none') {
          this.render();
        }
        if (
          status &&
          status.vaultUnlocked === false &&
          !this.copilotMode &&
          this.state.phase === 'ready'
        ) {
          this.state.note = this.t('overlay.noteVaultLocked');
          this.render();
        }
      }
    });
  }

  private t(key: ExtensionTranslationKey): string {
    return translateExt(this.locale, key);
  }

  start(): void {
    document.documentElement.appendChild(this.host);
    void send({ type: 'GET_STATUS' })
      .then((status) => {
        this.copilotMode = Boolean(status.copilotMode);
        if (status.localePreference) this.locale = resolveExtensionLocale(status.localePreference);
        if (status.apiBaseUrl && status.apiBaseUrl === window.location.origin) {
          this.suppressed = true;
          this.host.style.display = 'none';
          this.observer?.disconnect();
          return;
        }
        if (this.shouldShowForFields(this.fields)) {
          this.show();
        } else {
          this.host.style.display = 'none';
        }
      })
      .catch(() => {
        if (this.fields.anchor) this.show();
      });
  }

  private hasNonPasswordAnchor(fields: DetectedFields = this.fields): boolean {
    return Boolean(fields.email || fields.otp);
  }

  private shouldShowForFields(fields: DetectedFields): boolean {
    if (this.suppressed) return false;
    if (!fields.anchor) return false;
    if (this.copilotMode && !this.hasNonPasswordAnchor(fields)) return false;
    return true;
  }

  private readonly onFocusIn = (event: FocusEvent): void => {
    const target = event.target;
    if (!(target instanceof HTMLInputElement)) return;
    if (this.copilotMode && target.type === 'password') return;
    const next = findFields();
    if (!this.shouldShowForFields(next)) return;
    this.fields = next;
    this.dismissed = false;
    this.show();
  };

  private toggleCollapse(): void {
    this.collapsed = !this.collapsed;
    this.autoCollapsed = false;
    this.userExpanded = !this.collapsed;
    this.renderHeader();
    this.schedulePosition();
  }

  private show(): void {
    this.dismissed = false;
    if (this.closeTimer) {
      window.clearTimeout(this.closeTimer);
      this.closeTimer = undefined;
    }
    if (this.openFrame) {
      window.cancelAnimationFrame(this.openFrame);
      this.openFrame = 0;
    }
    const wasHidden = this.host.style.display === 'none';
    this.host.style.display = 'block';
    this.render();
    if (wasHidden && !prefersReducedMotion()) {
      this.cardEl.dataset.state = 'hidden';
      this.openFrame = window.requestAnimationFrame(() => {
        this.openFrame = 0;
        this.cardEl.dataset.state = 'open';
      });
    } else {
      this.cardEl.dataset.state = 'open';
    }
  }

  private dismiss(): void {
    this.dismissed = true;
    if (this.openFrame) {
      window.cancelAnimationFrame(this.openFrame);
      this.openFrame = 0;
    }
    if (this.copiedTimer) {
      window.clearTimeout(this.copiedTimer);
      this.copiedTimer = undefined;
      this.copiedAction = null;
    }
    if (this.closeTimer) {
      window.clearTimeout(this.closeTimer);
      this.closeTimer = undefined;
    }
    if (prefersReducedMotion() || this.host.style.display === 'none') {
      this.cardEl.dataset.state = 'hidden';
      this.host.style.display = 'none';
      return;
    }
    this.cardEl.dataset.state = 'closing';
    this.closeTimer = window.setTimeout(() => {
      this.closeTimer = undefined;
      if (this.dismissed) {
        this.cardEl.dataset.state = 'hidden';
        this.host.style.display = 'none';
      }
    }, 185);
  }

  private schedulePosition = (): void => {
    if (this.positionFrame) return;
    this.positionFrame = window.requestAnimationFrame(() => {
      this.positionFrame = 0;
      this.position();
    });
  };

  private position(): void {
    const vw = window.innerWidth;
    const vh = window.innerHeight;
    const fullWidth = Math.min(OVERLAY_CARD_WIDTH, vw - OVERLAY_MARGIN * 2);
    this.cardEl.dataset.collapsed = this.collapsed ? 'true' : 'false';
    this.host.style.width = this.collapsed ? 'auto' : `${fullWidth}px`;
    const measured = this.cardEl.getBoundingClientRect();
    const cardWidth = this.collapsed ? Math.max(132, Math.ceil(measured.width) || 148) : fullWidth;
    const cardHeight = Math.ceil(measured.height) || (this.collapsed ? 38 : 210);

    const anchor = this.fields.anchor;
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
      protectedRects: collectProtectedRects(this.fields),
      cardWidth,
      cardHeight,
      collapsed: this.collapsed,
      autoCollapsed: this.autoCollapsed,
      userExpanded: this.userExpanded,
      userPosition: this.userPosition,
      isIdlePhase: this.state.phase === 'idle',
    });

    if (layout.action === 'expand' || layout.action === 'collapse') {
      this.collapsed = layout.action === 'collapse';
      this.autoCollapsed = this.collapsed;
      this.renderHeader();
      this.position();
      return;
    }
    if (layout.clampedUserPosition) this.userPosition = layout.clampedUserPosition;
    this.host.style.left = `${layout.left}px`;
    this.host.style.top = `${layout.top}px`;
  }

  private flashCopied(actionKey: string): void {
    this.copiedAction = actionKey;
    if (this.copiedTimer) window.clearTimeout(this.copiedTimer);
    this.render();
    this.copiedTimer = window.setTimeout(() => {
      this.copiedAction = null;
      this.copiedTimer = undefined;
      this.render();
    }, 1500);
  }

  private render(): void {
    const body = renderOverlayBody({
      state: this.state,
      fields: this.fields,
      hostname: window.location.hostname,
      copilotMode: this.copilotMode,
      copiedAction: this.copiedAction,
      locale: this.locale,
    });

    // Preserve active focus inside the card body across state updates without recreating the card shell.
    const activeEl = this.shadow.activeElement as HTMLElement | null;
    const activeInBody = activeEl && this.bodyEl.contains(activeEl);
    const activeAction = activeInBody ? activeEl.getAttribute('data-action') : null;
    const activeUrl = activeInBody ? activeEl.getAttribute('data-url') : null;
    const phaseChanged =
      this.lastRenderedPhase !== null && this.lastRenderedPhase !== this.state.phase;
    this.lastRenderedPhase = this.state.phase;

    this.renderHeader();
    this.bodyEl.innerHTML = phaseChanged ? `<div class="body-enter">${body}</div>` : body;

    if (activeAction) {
      const selector = activeUrl
        ? `[data-action="${CSS.escape(activeAction)}"][data-url="${CSS.escape(activeUrl)}"]`
        : `[data-action="${CSS.escape(activeAction)}"]`;
      const restored = this.bodyEl.querySelector(selector) as HTMLElement | null;
      if (restored && !restored.hasAttribute('disabled')) {
        restored.focus({ preventScroll: true });
      }
    }
    this.schedulePosition();
  }

  private renderHeader(): void {
    this.cardEl.dataset.collapsed = this.collapsed ? 'true' : 'false';
    const existingToggle = this.headEl.querySelector('[data-action="toggle-collapse"]');
    if (!existingToggle || this.renderedHeaderLocale !== this.locale) {
      this.headEl.innerHTML = renderOverlayHeaderMarkup(this.locale);
      this.renderedHeaderLocale = this.locale;
    }
    const toggle = this.headEl.querySelector('[data-action="toggle-collapse"]');
    if (toggle) {
      toggle.textContent = this.collapsed ? '+' : '−';
      toggle.setAttribute(
        'aria-label',
        this.t(this.collapsed ? 'overlay.expandAria' : 'overlay.minimizeAria'),
      );
      toggle.setAttribute('aria-expanded', this.collapsed ? 'false' : 'true');
    }
  }
}
