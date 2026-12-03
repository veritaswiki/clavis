import { escapeHtml, type TranslationParams } from '@clavis/shared';
import type { ExtensionTranslationKey } from '../i18n/index';
import type { ApprovalPush } from './messages';
import { sendSafe } from './messages-client';

export type ApprovalToastTranslator = (
  key: ExtensionTranslationKey,
  params?: TranslationParams,
) => string;

export function renderApprovalToastMarkup(
  event: ApprovalPush['event'],
  t: ApprovalToastTranslator,
): string {
  return `
    <div class="head">
      <span class="badge">${escapeHtml(t('approval.badge'))}</span>
      <button class="close" data-action="close" aria-label="${escapeHtml(t('common.dismiss'))}">&times;</button>
    </div>
    <div class="title">${escapeHtml(t('approval.title', { agent: event.agentName, service: event.service }))}</div>
    <p class="sub">${escapeHtml(event.scopeSummary)}</p>
    <div class="actions">
      <button class="btn btn-primary" data-action="open-approval">${escapeHtml(t('approval.reviewApprove'))}</button>
      <button class="btn btn-secondary" data-action="close">${escapeHtml(t('common.later'))}</button>
    </div>
  `;
}

export function mountApprovalToastCard(
  card: HTMLDivElement,
  event: ApprovalPush['event'],
  t: ApprovalToastTranslator,
  onDismiss: () => void,
): void {
  card.setAttribute('aria-label', t('approval.ariaLabel'));
  card.innerHTML = renderApprovalToastMarkup(event, t);

  card.querySelectorAll('[data-action="close"]').forEach((el) =>
    el.addEventListener('click', (e) => {
      if (!e.isTrusted) return;
      onDismiss();
    }),
  );
  card.querySelector('[data-action="open-approval"]')?.addEventListener('click', (e) => {
    if (!e.isTrusted) return;
    void sendSafe({ type: 'OPEN_CONSOLE', path: '/gateway' });
    onDismiss();
  });
}
