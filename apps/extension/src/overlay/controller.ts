import {
  decideAutofill,
  type IdentityDTO,
  type Locale,
  type MailSummaryDTO,
} from '@clavis/shared';
import { resolveExtensionLocale, translateExt, type ExtensionTranslationKey } from '../i18n/index';
import {
  copyToClipboard,
  fillInput,
  findFields,
  prefersReducedMotion,
  type DetectedFields,
} from '../lib/dom-utils';
import type { ContinueResult, CredentialResult, ExtensionStatus } from '../lib/messages';
import { errorCode, errorMessage, send } from '../lib/messages-client';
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

    this.shadow.addEventListener('click', (event) => {
      if (!event.isTrusted) return;
      const target = (event.target as Element | null)?.closest('[data-action]');
      if (!target) return;
      event.preventDefault();
      event.stopPropagation();
      const action = target.getAttribute('data-action');
      const url = target.getAttribute('data-url');
      if (action) void this.onAction(action, url);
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
          this.handleMail(event.message);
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
    void send<ExtensionStatus>({ type: 'GET_STATUS' })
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

  private show(): void {
    this.dismissed = false;
    if (this.closeTimer) { window.clearTimeout(this.closeTimer); this.closeTimer = undefined; }
    if (this.openFrame) { window.cancelAnimationFrame(this.openFrame); this.openFrame = 0; }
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
    if (this.openFrame) { window.cancelAnimationFrame(this.openFrame); this.openFrame = 0; }
    if (this.copiedTimer) {
      window.clearTimeout(this.copiedTimer);
      this.copiedTimer = undefined;
      this.copiedAction = null;
    }
    if (this.closeTimer) { window.clearTimeout(this.closeTimer); this.closeTimer = undefined; }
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

  private async onAction(action: string, url: string | null): Promise<void> {
    switch (action) {
      case 'close':
        this.dismiss();
        return;
      case 'toggle-collapse':
        this.collapsed = !this.collapsed;
        this.autoCollapsed = false;
        this.userExpanded = !this.collapsed;
        this.renderHeader();
        this.schedulePosition();
        return;
      case 'open-console':
        await send({ type: 'OPEN_CONSOLE', path: '/mail' }).catch(() => undefined);
        return;
      case 'retry':
        this.state = { ...INITIAL_OVERLAY_STATE };
        this.show();
        return;
      case 'continue':
        await this.continueFlow();
        return;
      case 'confirm':
        if (this.state.identity) {
          this.fillEmail(this.state.identity.alias);
          this.state.phase = 'ready';
          this.state.reason = null;
          this.state.note = this.t('overlay.noteAliasConfirmed');
          this.render();
          await this.watch(this.state.identity, true);
        }
        return;
      case 'copy-alias':
        if (this.state.identity) {
          await copyToClipboard(this.state.identity.alias);
          this.flashCopied('copy-alias');
        }
        return;
      case 'use-credential':
        await this.runVaultPasswordAction('fill');
        return;
      case 'generate-password':
        await this.runVaultPasswordAction('generate');
        return;
      case 'fill-otp':
        this.fillOtp();
        return;
      case 'copy-otp':
        if (this.state.message?.otp) {
          await copyToClipboard(this.state.message.otp.code);
          this.flashCopied('copy-otp');
        }
        return;
      case 'open-link':
        if (url) {
          await send({ type: 'OPEN_URL', url }).catch((error) => {
            this.state.note = errorMessage(error, this.t('overlay.noteCouldNotOpenLink'));
            this.render();
          });
        }
        return;
      case 'latest':
        await this.latestFlow();
    }
  }

  private async continueFlow(): Promise<void> {
    this.state.phase = 'loading';
    this.state.reason = null;
    this.state.note = null;
    this.render();
    try {
      const result = await send<ContinueResult>({
        type: 'CONTINUE',
        origin: window.location.origin,
      });
      const decision = decideAutofill({
        match: result.match,
        identity: { origin: result.identity.origin, status: result.identity.status },
        pageOrigin: window.location.origin,
      });
      this.state.identity = result.identity;
      this.state.match = result.match;
      this.state.created = result.created;

      if (decision.action === 'confirm') {
        this.state.phase = 'confirm';
        this.state.reason = decision.reason;
        this.render();
        return;
      }
      if (decision.action !== 'fill') {
        this.state.phase = 'error';
        this.state.reason = decision.reason;
        this.render();
        return;
      }
      this.fillEmail(result.identity.alias);
      this.state.phase = 'ready';
      this.state.note = result.created ? this.t('overlay.noteNewAliasCreated') : null;
      this.render();
      await this.watch(result.identity, true);
    } catch (error) {
      this.state.phase = 'error';
      this.state.reason = errorMessage(error, this.t('common.genericError'));
      this.render();
    }
  }

  private async latestFlow(): Promise<void> {
    this.state.phase = 'loading';
    this.render();
    try {
      const lookup = await send<{ match: string; identity: IdentityDTO | null }>({
        type: 'LOOKUP',
        origin: window.location.origin,
      });
      if (!lookup.identity || lookup.match !== 'exact') {
        this.state.phase = 'error';
        this.state.reason = this.t('overlay.noteNoExactAlias');
        this.render();
        return;
      }
      this.state.identity = lookup.identity;
      this.state.match = 'exact';
      const result = await send<{ latest: MailSummaryDTO | null }>({
        type: 'GET_LATEST_OTP',
        identityId: lookup.identity.id,
      });
      if (result.latest) this.handleMail(result.latest);
      else {
        this.state.phase = 'waiting';
        this.state.note = this.t('overlay.noteNoMailYet');
        this.render();
      }
    } catch (error) {
      this.state.phase = 'error';
      this.state.reason = errorMessage(error, this.t('common.genericError'));
      this.render();
    }
  }

  private async watch(identity: IdentityDTO, keepReady = false): Promise<void> {
    if (!keepReady) {
      this.state.phase = 'waiting';
      this.render();
    }
    if (this.waitTimer) window.clearTimeout(this.waitTimer);
    this.waitTimer = window.setTimeout(() => {
      if (this.state.phase === 'waiting') {
        this.state.note = this.t('overlay.noteStillWaiting');
        this.render();
      }
    }, 180_000);
    try {
      const result = await send<{ latest: MailSummaryDTO | null }>({
        type: 'WATCH_IDENTITY',
        origin: window.location.origin,
        identityId: identity.id,
      });
      if (result.latest) this.handleMail(result.latest);
    } catch (error) {
      this.state.note = errorMessage(error, this.t('common.genericError'));
      this.render();
    }
  }

  private handleMail(message: MailSummaryDTO): void {
    this.state.message = message;
    this.state.phase = message.otp || message.linkCount > 0 ? 'otp' : 'waiting';
    if (this.waitTimer) window.clearTimeout(this.waitTimer);
    this.render();
    if (message.otp && this.fields.otp) {
      this.state.note = this.t('overlay.noteCodeReceived');
      this.render();
    }
  }

  private setNote(note: string): void {
    this.state.note = note;
    this.render();
  }

  private async runVaultPasswordAction(mode: 'fill' | 'generate'): Promise<void> {
    if (!this.state.identity) return;
    this.setNote(
      this.t(mode === 'fill' ? 'overlay.noteCheckingVault' : 'overlay.noteGeneratingPassword'),
    );
    try {
      const password =
        mode === 'fill'
          ? (
              await send<CredentialResult | null>({
                type: 'FILL_CREDENTIAL',
                origin: window.location.origin,
                identityId: this.state.identity.id,
              })
            )?.password
          : (
              await send<{ password: string }>({
                type: 'GENERATE_PASSWORD',
                origin: window.location.origin,
                identityId: this.state.identity.id,
              })
            ).password;
      if (!password) {
        this.setNote(this.t('overlay.noteNoSavedCred'));
        return;
      }
      if (!this.fields.secret) {
        this.setNote(this.t('overlay.noteNoPasswordField'));
        return;
      }
      fillInput(this.fields.secret, password);
      this.setNote(
        this.t(mode === 'fill' ? 'overlay.notePasswordFilled' : 'overlay.notePasswordGenerated'),
      );
    } catch (error) {
      if (errorCode(error) === 'vault_locked') {
        this.setNote(
          this.t(mode === 'fill' ? 'overlay.noteUnlockFirst' : 'overlay.noteUnlockToSave'),
        );
      } else {
        this.setNote(errorMessage(error, this.t('common.genericError')));
      }
    }
  }

  private fillEmail(value: string): void {
    if (this.fields.email) fillInput(this.fields.email, value);
  }

  private fillOtp(): void {
    const code = this.state.message?.otp?.code;
    if (!code) return;
    if (!this.fields.otp) {
      this.setNote(this.t('overlay.noteNoOtpField'));
      return;
    }
    fillInput(this.fields.otp, code);
    this.setNote(this.t('overlay.noteCodeFilled'));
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
