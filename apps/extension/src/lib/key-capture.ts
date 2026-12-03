import { prefersReducedMotion } from '@clavis/shared/browser';
import { escapeHtml } from '@clavis/shared/format';
import {
  detectApiKeyCandidates,
  isAllowedKeyCaptureOrigin,
  type DetectedApiKey,
} from '@clavis/shared/gateway/providers';
import type { AgentConnectionDTO, CredentialOwnerMode } from '@clavis/shared/gateway/types';
import { mountApprovalToastCard } from './approval-toast';
import { createContentSession, type ContentSession } from './content-session';
import { CAPTURE_CSS } from './key-capture-styles';
import type { ApprovalPush } from './messages';
import { sendSafe } from './messages-client';

const CAPTURE_HOST_ID = 'clavis-key-capture-root';

/**
 * Factory-backed developer-portal API key capture & approval toast controller.
 * Keeping internal state in closure bindings allows the content-script bundle
 * to minify private state names without affecting external semantics.
 */
export function createClavisKeyCapture(session: ContentSession = createContentSession()): {
  start: () => void;
} {
  let host: HTMLDivElement | null = null;
  let cardEl: HTMLDivElement | null = null;
  const dismissedFingerprints = new Set<string>();
  let activeCandidate: DetectedApiKey | null = null;
  let ownerMode: CredentialOwnerMode = 'shared';
  let assignedAgentId = '';
  let label = '';
  let agents: AgentConnectionDTO[] = [];
  let saving = false;
  let statusMsg: { ok: boolean; text: string } | null = null;
  let activeApproval: ApprovalPush['event'] | null = null;
  let scanTimer: number | null = null;
  let hideTimer: number | null = null;
  let autoHideTimer: number | null = null;
  let openFrame = 0;

  const ensurePaired = async (): Promise<boolean> => {
    const current = session.getStatus();
    if (typeof current?.paired === 'boolean') return current.paired;
    const loaded = await session.loadStatus();
    return Boolean(loaded?.paired);
  };

  const hide = (): void => {
    if (openFrame) {
      window.cancelAnimationFrame(openFrame);
      openFrame = 0;
    }
    if (autoHideTimer !== null) {
      window.clearTimeout(autoHideTimer);
      autoHideTimer = null;
    }
    if (activeCandidate) {
      dismissedFingerprints.add(activeCandidate.fingerprint);
    }
    activeCandidate = null;
    activeApproval = null;
    statusMsg = null;
    if (!host) return;
    const hostToRemove = host;
    if (prefersReducedMotion() || !cardEl) {
      hostToRemove.remove();
      host = null;
      cardEl = null;
      return;
    }
    cardEl.dataset.state = 'closing';
    if (hideTimer !== null) window.clearTimeout(hideTimer);
    hideTimer = window.setTimeout(() => {
      hideTimer = null;
      if (!activeCandidate && !activeApproval) {
        hostToRemove.remove();
        host = null;
        cardEl = null;
      }
    }, 155);
  };

  const ensureCard = (): HTMLDivElement => {
    if (hideTimer !== null) {
      window.clearTimeout(hideTimer);
      hideTimer = null;
    }
    if (autoHideTimer !== null) {
      window.clearTimeout(autoHideTimer);
      autoHideTimer = null;
    }
    if (openFrame) {
      window.cancelAnimationFrame(openFrame);
      openFrame = 0;
    }
    if (cardEl && host?.isConnected) {
      cardEl.dataset.state = 'open';
      return cardEl;
    }
    const existing = document.getElementById(CAPTURE_HOST_ID);
    if (existing) existing.remove();
    const nextHost = document.createElement('div');
    nextHost.id = CAPTURE_HOST_ID;
    // B3: Closed ShadowRoot prevents page scripts from reaching into the capture UI or clicking Save
    const shadow = nextHost.attachShadow({ mode: 'closed' });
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
        hide();
      }
    });
    shadow.appendChild(card);
    document.documentElement.appendChild(nextHost);
    host = nextHost;
    cardEl = card;
    if (!prefersReducedMotion()) {
      openFrame = window.requestAnimationFrame(() => {
        openFrame = 0;
        if (cardEl && (activeCandidate || activeApproval)) {
          cardEl.dataset.state = 'open';
        }
      });
    }
    return card;
  };

  const saveCandidate = async (): Promise<void> => {
    if (!activeCandidate || saving) return;
    saving = true;
    statusMsg = null;
    render();

    const c = activeCandidate;
    const res = await sendSafe({
      type: 'GATEWAY_CAPTURE_KEY',
      payload: {
        service: c.provider,
        label: label.trim() || `${c.provider} Key`,
        ownerMode,
        assignedAgentId: ownerMode === 'agent' && assignedAgentId ? assignedAgentId : null,
        allowedDomains:
          c.suggestedDomains.length > 0 ? c.suggestedDomains : [window.location.hostname],
        envVarName: c.suggestedEnvVar,
        authInjectionMode: c.suggestedHeaderMode,
        authHeaderName: c.suggestedHeaderName,
        secretValue: c.token,
      },
    });
    saving = false;
    if (res.ok) {
      statusMsg = {
        ok: true,
        text: session.t('capture.savedOk'),
      };
      render();
      if (autoHideTimer !== null) window.clearTimeout(autoHideTimer);
      autoHideTimer = window.setTimeout(() => {
        autoHideTimer = null;
        hide();
      }, 1800);
    } else {
      statusMsg = { ok: false, text: res.error.message };
      render();
    }
  };

  const render = (): void => {
    if (!activeCandidate && !activeApproval) {
      hide();
      return;
    }
    const card = ensureCard();

    if (activeApproval) {
      mountApprovalToastCard(card, activeApproval, session.t, hide);
      return;
    }

    const c = activeCandidate!;
    const fp = c.fingerprint;
    const agentOptions = agents
      .map(
        (a) =>
          `<option value="${escapeHtml(a.id)}" ${
            assignedAgentId === a.id ? 'selected' : ''
          }>${escapeHtml(a.name)}</option>`,
      )
      .join('');

    card.setAttribute('aria-label', session.t('capture.ariaLabel'));
    card.innerHTML = `
      <div class="head">
        <span class="badge">${escapeHtml(session.t('capture.badge'))}</span>
        <button class="close" data-action="close" aria-label="${escapeHtml(session.t('common.dismiss'))}">&times;</button>
      </div>
      <div class="title">${escapeHtml(session.t('capture.title', { provider: c.provider }))}</div>
      <p class="sub">
        ${escapeHtml(session.t('capture.sub'))}
        <span class="fp">${escapeHtml(fp)}</span>
      </p>

      <div class="field">
        <label>${escapeHtml(session.t('capture.label'))}</label>
        <input type="text" data-field="label" value="${escapeHtml(label)}" />
      </div>

      <div class="field">
        <label>${escapeHtml(session.t('capture.ownership'))}</label>
        <div class="seg">
          <button type="button" data-owner="shared" class="${ownerMode === 'shared' ? 'active' : ''}">${escapeHtml(session.t('capture.ownerShared'))}</button>
          <button type="button" data-owner="human" class="${ownerMode === 'human' ? 'active' : ''}">${escapeHtml(session.t('capture.ownerHuman'))}</button>
          <button type="button" data-owner="agent" class="${ownerMode === 'agent' ? 'active' : ''}">${escapeHtml(session.t('capture.ownerAgent'))}</button>
        </div>
      </div>

      ${
        ownerMode === 'agent'
          ? `<div class="field">
              <label>${escapeHtml(session.t('capture.assignClient'))}</label>
              <select data-field="agent">
                <option value="">${escapeHtml(session.t('capture.anyAuthorizedAi'))}</option>
                ${agentOptions}
              </select>
            </div>`
          : ''
      }

      <div class="actions">
        <button class="btn btn-primary" data-action="save" ${saving ? 'disabled' : ''}>
          ${escapeHtml(saving ? session.t('capture.encrypting') : session.t('capture.save'))}
        </button>
        <button class="btn btn-secondary" data-action="close">${escapeHtml(session.t('common.dismiss'))}</button>
      </div>

      ${
        statusMsg
          ? `<div class="msg ${statusMsg.ok ? 'msg-ok' : 'msg-err'}">${escapeHtml(
              statusMsg.text,
            )}</div>`
          : ''
      }
    `;

    card.querySelectorAll('[data-action="close"]').forEach((el) =>
      el.addEventListener('click', (e) => {
        if (!e.isTrusted) return;
        hide();
      }),
    );
    card.querySelector<HTMLInputElement>('[data-field="label"]')?.addEventListener('input', (e) => {
      if (!e.isTrusted) return;
      label = (e.target as HTMLInputElement).value;
    });
    card
      .querySelector<HTMLSelectElement>('[data-field="agent"]')
      ?.addEventListener('change', (e) => {
        if (!e.isTrusted) return;
        assignedAgentId = (e.target as HTMLSelectElement).value;
      });
    card.querySelectorAll<HTMLButtonElement>('[data-owner]').forEach((btn) => {
      btn.addEventListener('click', (e) => {
        if (!e.isTrusted) return;
        ownerMode = btn.dataset.owner as CredentialOwnerMode;
        render();
      });
    });
    card.querySelector('[data-action="save"]')?.addEventListener('click', (e) => {
      if (!e.isTrusted) return;
      void saveCandidate();
    });
  };

  const loadAgents = async (): Promise<void> => {
    const res = await sendSafe({ type: 'GATEWAY_LIST_AGENTS' });
    if (res.ok) {
      agents = res.data.items.filter((a) => a.status !== 'killed' && a.status !== 'expired');
      if (activeCandidate && ownerMode === 'agent') render();
    }
  };

  const inspectText = async (text: string): Promise<boolean> => {
    if (!isAllowedKeyCaptureOrigin(window.location.href)) return false;
    const candidates = detectApiKeyCandidates(text);
    if (candidates.length === 0) return false;
    const candidate = candidates[0]!;
    if (dismissedFingerprints.has(candidate.fingerprint)) return false;
    if (!(await ensurePaired())) return false;

    activeCandidate = candidate;
    activeApproval = null;
    ownerMode = 'shared';
    assignedAgentId = '';
    label = `${candidate.provider} (${window.location.hostname})`;
    statusMsg = null;
    void loadAgents();
    render();
    return true;
  };

  const scanRevealedNodes = async (): Promise<void> => {
    if (activeCandidate) return;
    const nodes = document.querySelectorAll('code, pre, input[readonly], textarea[readonly]');
    for (let i = 0; i < Math.min(nodes.length, 40); i += 1) {
      const node = nodes[i];
      const text =
        node instanceof HTMLInputElement || node instanceof HTMLTextAreaElement
          ? node.value
          : node?.textContent ?? '';
      if (text.length >= 20 && text.length <= 400) {
        if (await inspectText(text)) return;
      }
    }
  };

  return {
    start(): void {
      // 1. Always listen for status/locale updates and real-time biometric approval pushes
      session.subscribeStatus(({ status, localeChanged, source }) => {
        if (status.paired === false && activeCandidate) {
          hide();
        } else if ((activeCandidate || activeApproval) && (source === 'push' || localeChanged)) {
          render();
        }
      });

      session.subscribePush((msg) => {
        if (msg.type === 'CLAVIS_APPROVAL' && msg.event) {
          activeApproval = msg.event;
          activeCandidate = null;
          if (!session.getStatus()?.localePreference) {
            void session.loadStatus();
          }
          render();
          return;
        }
        if (msg.type === 'CLAVIS_APPROVAL_RESOLVED' && msg.event) {
          if (activeApproval?.approvalId === msg.event.approvalId) {
            hide();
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
        if (selected) void inspectText(selected);
      });

      // 3. Detect newly revealed read-only API keys in modals / code blocks
      const observer = new MutationObserver(() => {
        if (scanTimer) window.clearTimeout(scanTimer);
        scanTimer = window.setTimeout(() => {
          void scanRevealedNodes();
        }, 450);
      });
      if (document.body) {
        observer.observe(document.body, { childList: true, subtree: true });
      }
    },
  };
}

export class ClavisKeyCapture {
  private readonly controller: { start: () => void };

  constructor(session: ContentSession = createContentSession()) {
    this.controller = createClavisKeyCapture(session);
  }

  start(): void {
    this.controller.start();
  }
}
