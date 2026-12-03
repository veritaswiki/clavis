import {
  detectApiKeyCandidates,
  escapeHtml,
  isAllowedKeyCaptureOrigin,
  prefersReducedMotion,
  type AgentConnectionDTO,
  type CredentialOwnerMode,
  type DetectedApiKey,
} from '@clavis/shared';
import { mountApprovalToastCard } from './approval-toast';
import { createContentSession, type ContentSession } from './content-session';
import { CAPTURE_CSS } from './key-capture-styles';
import type { ApprovalPush } from './messages';
import { sendSafe } from './messages-client';

const CAPTURE_HOST_ID = 'clavis-key-capture-root';

export class ClavisKeyCapture {
  private readonly session: ContentSession;
  private host: HTMLDivElement | null = null;
  private cardEl: HTMLDivElement | null = null;
  private dismissedFingerprints = new Set<string>();
  private activeCandidate: DetectedApiKey | null = null;
  private ownerMode: CredentialOwnerMode = 'shared';
  private assignedAgentId = '';
  private label = '';
  private agents: AgentConnectionDTO[] = [];
  private saving = false;
  private statusMsg: { ok: boolean; text: string } | null = null;
  private activeApproval: ApprovalPush['event'] | null = null;
  private scanTimer: number | null = null;
  private hideTimer: number | null = null;
  private autoHideTimer: number | null = null;
  private openFrame = 0;

  constructor(session: ContentSession = createContentSession()) {
    this.session = session;
  }

  start(): void {
    // 1. Always listen for status/locale updates and real-time biometric approval pushes
    this.session.subscribeStatus(({ status, localeChanged, source }) => {
      if (status.paired === false && this.activeCandidate) {
        this.hide();
      } else if (
        (this.activeCandidate || this.activeApproval) &&
        (source === 'push' || localeChanged)
      ) {
        this.render();
      }
    });

    this.session.subscribePush((msg) => {
      if (msg.type === 'CLAVIS_APPROVAL' && msg.event) {
        this.activeApproval = msg.event;
        this.activeCandidate = null;
        if (!this.session.getStatus()?.localePreference) {
          void this.session.loadStatus();
        }
        this.render();
        return;
      }
      if (msg.type === 'CLAVIS_APPROVAL_RESOLVED' && msg.event) {
        if (this.activeApproval?.approvalId === msg.event.approvalId) {
          this.hide();
        }
      }
    });

    // B3: Automatic key capture ONLY activates on trusted HTTPS developer-portal consoles
    if (!isAllowedKeyCaptureOrigin(window.location.href)) {
      return;
    }

    // 2. Detect freshly copied API keys on allowed developer portals (trusted user copy events only)
    document.addEventListener('copy', (event) => {
      if (!event.isTrusted) return;
      const selected = window.getSelection()?.toString() ?? '';
      if (selected) void this.inspectText(selected);
    });

    // 3. Detect newly revealed read-only API keys in modals / code blocks
    const observer = new MutationObserver(() => {
      if (this.scanTimer) window.clearTimeout(this.scanTimer);
      this.scanTimer = window.setTimeout(() => {
        void this.scanRevealedNodes();
      }, 450);
    });
    if (document.body) {
      observer.observe(document.body, { childList: true, subtree: true });
    }
  }

  private async ensurePaired(): Promise<boolean> {
    const current = this.session.getStatus();
    if (typeof current?.paired === 'boolean') return current.paired;
    const loaded = await this.session.loadStatus();
    return Boolean(loaded?.paired);
  }

  private async scanRevealedNodes(): Promise<void> {
    if (this.activeCandidate) return;
    const nodes = document.querySelectorAll('code, pre, input[readonly], textarea[readonly]');
    for (let i = 0; i < Math.min(nodes.length, 40); i += 1) {
      const node = nodes[i];
      const text =
        node instanceof HTMLInputElement || node instanceof HTMLTextAreaElement
          ? node.value
          : node?.textContent ?? '';
      if (text.length >= 20 && text.length <= 400) {
        if (await this.inspectText(text)) return;
      }
    }
  }

  private async inspectText(text: string): Promise<boolean> {
    if (!isAllowedKeyCaptureOrigin(window.location.href)) return false;
    const candidates = detectApiKeyCandidates(text);
    if (candidates.length === 0) return false;
    const candidate = candidates[0]!;
    if (this.dismissedFingerprints.has(candidate.fingerprint)) return false;
    if (!(await this.ensurePaired())) return false;

    this.activeCandidate = candidate;
    this.activeApproval = null;
    this.ownerMode = 'shared';
    this.assignedAgentId = '';
    this.label = `${candidate.provider} (${window.location.hostname})`;
    this.statusMsg = null;
    void this.loadAgents();
    this.render();
    return true;
  }

  private async loadAgents(): Promise<void> {
    const res = await sendSafe({ type: 'GATEWAY_LIST_AGENTS' });
    if (res.ok) {
      this.agents = res.data.items.filter((a) => a.status !== 'killed' && a.status !== 'expired');
      if (this.activeCandidate && this.ownerMode === 'agent') this.render();
    }
  }

  private ensureCard(): HTMLDivElement {
    if (this.hideTimer !== null) {
      window.clearTimeout(this.hideTimer);
      this.hideTimer = null;
    }
    if (this.autoHideTimer !== null) {
      window.clearTimeout(this.autoHideTimer);
      this.autoHideTimer = null;
    }
    if (this.openFrame) {
      window.cancelAnimationFrame(this.openFrame);
      this.openFrame = 0;
    }
    if (this.cardEl && this.host?.isConnected) {
      this.cardEl.dataset.state = 'open';
      return this.cardEl;
    }
    const existing = document.getElementById(CAPTURE_HOST_ID);
    if (existing) existing.remove();
    const host = document.createElement('div');
    host.id = CAPTURE_HOST_ID;
    // B3: Closed ShadowRoot prevents page scripts from reaching into the capture UI or clicking Save
    const shadow = host.attachShadow({ mode: 'closed' });
    const style = document.createElement('style');
    style.textContent = CAPTURE_CSS;
    shadow.appendChild(style);
    const card = document.createElement('div');
    card.className = 'card';
    card.setAttribute('role', 'dialog');
    card.dataset.state = prefersReducedMotion() ? 'open' : 'hidden';
    shadow.addEventListener('keydown', (event: Event) => {
      if (!event.isTrusted) return;
      if ((event as KeyboardEvent).key === 'Escape') {
        event.preventDefault();
        this.hide();
      }
    });
    shadow.appendChild(card);
    document.documentElement.appendChild(host);
    this.host = host;
    this.cardEl = card;
    if (!prefersReducedMotion()) {
      this.openFrame = window.requestAnimationFrame(() => {
        this.openFrame = 0;
        if (this.cardEl && (this.activeCandidate || this.activeApproval)) {
          this.cardEl.dataset.state = 'open';
        }
      });
    }
    return card;
  }

  private hide(): void {
    if (this.openFrame) {
      window.cancelAnimationFrame(this.openFrame);
      this.openFrame = 0;
    }
    if (this.autoHideTimer !== null) {
      window.clearTimeout(this.autoHideTimer);
      this.autoHideTimer = null;
    }
    if (this.activeCandidate) {
      this.dismissedFingerprints.add(this.activeCandidate.fingerprint);
    }
    this.activeCandidate = null;
    this.activeApproval = null;
    this.statusMsg = null;
    if (!this.host) return;
    const hostToRemove = this.host;
    if (prefersReducedMotion() || !this.cardEl) {
      hostToRemove.remove();
      this.host = null;
      this.cardEl = null;
      return;
    }
    this.cardEl.dataset.state = 'closing';
    if (this.hideTimer !== null) window.clearTimeout(this.hideTimer);
    this.hideTimer = window.setTimeout(() => {
      this.hideTimer = null;
      if (!this.activeCandidate && !this.activeApproval) {
        hostToRemove.remove();
        this.host = null;
        this.cardEl = null;
      }
    }, 155);
  }

  private render(): void {
    if (!this.activeCandidate && !this.activeApproval) {
      this.hide();
      return;
    }
    const card = this.ensureCard();

    if (this.activeApproval) {
      mountApprovalToastCard(card, this.activeApproval, this.session.t, () => this.hide());
      return;
    }

    const c = this.activeCandidate!;
    const fp = c.fingerprint;
    const agentOptions = this.agents
      .map(
        (a) =>
          `<option value="${escapeHtml(a.id)}" ${
            this.assignedAgentId === a.id ? 'selected' : ''
          }>${escapeHtml(a.name)}</option>`,
      )
      .join('');

    card.setAttribute('aria-label', this.session.t('capture.ariaLabel'));
    card.innerHTML = `
      <div class="head">
        <span class="badge">${escapeHtml(this.session.t('capture.badge'))}</span>
        <button class="close" data-action="close" aria-label="${escapeHtml(this.session.t('common.dismiss'))}">&times;</button>
      </div>
      <div class="title">${escapeHtml(this.session.t('capture.title', { provider: c.provider }))}</div>
      <p class="sub">
        ${escapeHtml(this.session.t('capture.sub'))}
        <span class="fp">${escapeHtml(fp)}</span>
      </p>

      <div class="field">
        <label>${escapeHtml(this.session.t('capture.label'))}</label>
        <input type="text" data-field="label" value="${escapeHtml(this.label)}" />
      </div>

      <div class="field">
        <label>${escapeHtml(this.session.t('capture.ownership'))}</label>
        <div class="seg">
          <button type="button" data-owner="shared" class="${this.ownerMode === 'shared' ? 'active' : ''}">${escapeHtml(this.session.t('capture.ownerShared'))}</button>
          <button type="button" data-owner="human" class="${this.ownerMode === 'human' ? 'active' : ''}">${escapeHtml(this.session.t('capture.ownerHuman'))}</button>
          <button type="button" data-owner="agent" class="${this.ownerMode === 'agent' ? 'active' : ''}">${escapeHtml(this.session.t('capture.ownerAgent'))}</button>
        </div>
      </div>

      ${
        this.ownerMode === 'agent'
          ? `<div class="field">
              <label>${escapeHtml(this.session.t('capture.assignClient'))}</label>
              <select data-field="agent">
                <option value="">${escapeHtml(this.session.t('capture.anyAuthorizedAi'))}</option>
                ${agentOptions}
              </select>
            </div>`
          : ''
      }

      <div class="actions">
        <button class="btn btn-primary" data-action="save" ${this.saving ? 'disabled' : ''}>
          ${escapeHtml(this.saving ? this.session.t('capture.encrypting') : this.session.t('capture.save'))}
        </button>
        <button class="btn btn-secondary" data-action="close">${escapeHtml(this.session.t('common.dismiss'))}</button>
      </div>

      ${
        this.statusMsg
          ? `<div class="msg ${this.statusMsg.ok ? 'msg-ok' : 'msg-err'}">${escapeHtml(
              this.statusMsg.text,
            )}</div>`
          : ''
      }
    `;

    card.querySelectorAll('[data-action="close"]').forEach((el) =>
      el.addEventListener('click', (e) => {
        if (!e.isTrusted) return;
        this.hide();
      }),
    );
    card.querySelector<HTMLInputElement>('[data-field="label"]')?.addEventListener('input', (e) => {
      if (!e.isTrusted) return;
      this.label = (e.target as HTMLInputElement).value;
    });
    card
      .querySelector<HTMLSelectElement>('[data-field="agent"]')
      ?.addEventListener('change', (e) => {
        if (!e.isTrusted) return;
        this.assignedAgentId = (e.target as HTMLSelectElement).value;
      });
    card.querySelectorAll<HTMLButtonElement>('[data-owner]').forEach((btn) => {
      btn.addEventListener('click', (e) => {
        if (!e.isTrusted) return;
        this.ownerMode = btn.dataset.owner as CredentialOwnerMode;
        this.render();
      });
    });
    card.querySelector('[data-action="save"]')?.addEventListener('click', (e) => {
      if (!e.isTrusted) return;
      void this.saveCandidate();
    });
  }

  private async saveCandidate(): Promise<void> {
    if (!this.activeCandidate || this.saving) return;
    this.saving = true;
    this.statusMsg = null;
    this.render();

    const c = this.activeCandidate;
    const res = await sendSafe({
      type: 'GATEWAY_CAPTURE_KEY',
      payload: {
        service: c.provider,
        label: this.label.trim() || `${c.provider} Key`,
        ownerMode: this.ownerMode,
        assignedAgentId:
          this.ownerMode === 'agent' && this.assignedAgentId ? this.assignedAgentId : null,
        allowedDomains:
          c.suggestedDomains.length > 0 ? c.suggestedDomains : [window.location.hostname],
        envVarName: c.suggestedEnvVar,
        authInjectionMode: c.suggestedHeaderMode,
        authHeaderName: c.suggestedHeaderName,
        secretValue: c.token,
      },
    });
    this.saving = false;
    if (res.ok) {
      this.statusMsg = {
        ok: true,
        text: this.session.t('capture.savedOk'),
      };
      this.render();
      if (this.autoHideTimer !== null) window.clearTimeout(this.autoHideTimer);
      this.autoHideTimer = window.setTimeout(() => {
        this.autoHideTimer = null;
        this.hide();
      }, 1800);
    } else {
      this.statusMsg = { ok: false, text: res.error.message };
      this.render();
    }
  }
}
