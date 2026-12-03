import {
  DEFAULT_LOCALE,
  escapeHtml,
  isSuspiciousSender,
  type IdentityDTO,
  type Locale,
  type MagicLinkDTO,
  type MailSummaryDTO,
  type TrustLevel,
} from '@clavis/shared';
import { translateExt, trustLabelExt, type ExtensionTranslationKey } from '../i18n/index';
import { shortHost, type DetectedFields } from '../lib/dom-utils';

export type OverlayPhase = 'idle' | 'loading' | 'confirm' | 'ready' | 'waiting' | 'otp' | 'error';

export interface OverlayState {
  phase: OverlayPhase;
  identity: IdentityDTO | null;
  match: 'exact' | 'registrable' | 'none';
  reason: string | null;
  note: string | null;
  message: MailSummaryDTO | null;
  created: boolean;
}

export const INITIAL_OVERLAY_STATE: OverlayState = {
  phase: 'idle',
  identity: null,
  match: 'none',
  reason: null,
  note: null,
  message: null,
  created: false,
};

export interface OverlayRenderContext {
  state: OverlayState;
  fields: Pick<DetectedFields, 'email' | 'secret' | 'otp'>;
  hostname: string;
  copilotMode: boolean;
  copiedAction: string | null;
  locale?: Locale;
}

function shieldIcon(): string {
  return '<svg width="9" height="9" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4" aria-hidden="true"><path d="M12 3 5 6v5.5c0 4.3 2.9 7.8 7 9.5 4.1-1.7 7-5.2 7-9.5V6l-7-3Z"/></svg>';
}

function keyIcon(): string {
  return '<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="7.5" cy="15.5" r="4"/><path d="M10.5 12.5 20 3m-4 0h4v4M15 8l2 2"/></svg>';
}

function renderMonoTemplate(
  locale: Locale,
  key: ExtensionTranslationKey,
  token: 'host' | 'origin',
  value: string,
): string {
  const sentinel = `__CLV_${token.toUpperCase()}__`;
  const text = translateExt(locale, key, { [token]: sentinel });
  return escapeHtml(text).replace(sentinel, `<span class="mono">${escapeHtml(value)}</span>`);
}

export function renderTrustBadge(trust: TrustLevel, locale: Locale = DEFAULT_LOCALE): string {
  const tone =
    trust === 'verified' ? 'green' : trust === 'dkim_only' ? 'amber' : trust === 'unverified' ? 'red' : '';
  return `<span class="badge ${tone}">${shieldIcon()} ${escapeHtml(trustLabelExt(locale, trust))}</span>`;
}

export function renderOverlayHeaderMarkup(locale: Locale = DEFAULT_LOCALE): string {
  const t = (key: ExtensionTranslationKey) => escapeHtml(translateExt(locale, key));
  return `
    <div class="brand">
      <span class="mark">${keyIcon()}</span>
      <span class="brand-name">Clavis</span>
      <span class="dot" title="${t('overlay.ready')}"></span>
    </div>
    <div class="head-actions">
      <button class="icon" data-action="toggle-collapse" aria-label="${t('overlay.minimizeAria')}">−</button>
      <button class="icon" data-action="close" aria-label="${t('overlay.closeAria')}">×</button>
    </div>
  `;
}

function renderPasswordActions(locale: Locale): string {
  const t = (key: ExtensionTranslationKey) => escapeHtml(translateExt(locale, key));
  return `
    <div class="actions">
      <button class="secondary" data-action="use-credential">${t('overlay.useSavedPassword')}</button>
      <button class="secondary" data-action="generate-password">${t('overlay.generateAndSave')}</button>
    </div>
    <div class="fine">${shieldIcon()} ${t('overlay.encryptedLocally')}</div>
  `;
}

function renderLinks(links: MagicLinkDTO[], locale: Locale): string {
  const t = (key: ExtensionTranslationKey) => escapeHtml(translateExt(locale, key));
  return `
    <div class="links">
      ${links
        .slice(0, 2)
        .map(
          (link) => `
        <div class="link">
          <span title="${escapeHtml(link.url)}">${escapeHtml(link.anchorText || link.host)}</span>
          <button class="secondary" data-action="open-link" data-url="${escapeHtml(link.url)}">${t('common.open')}</button>
        </div>`,
        )
        .join('')}
    </div>
    <div class="fine">${shieldIcon()} ${t('overlay.linksNeverAuto')}</div>
  `;
}

export function renderOverlayBody(ctx: OverlayRenderContext): string {
  const { state, fields, copilotMode, copiedAction } = ctx;
  const locale: Locale = ctx.locale ?? DEFAULT_LOCALE;
  const t = (key: ExtensionTranslationKey) => escapeHtml(translateExt(locale, key));
  const host = shortHost(ctx.hostname);
  const identity = state.identity;
  const suspicious = state.message
    ? isSuspiciousSender(state.message.trust, state.message.senderAlignment)
    : false;

  if (state.phase === 'idle') {
    if (fields.email) {
      const sub = host
        ? renderMonoTemplate(locale, 'overlay.continueSubHost', 'host', host)
        : t('overlay.continueSubGeneric');
      return `
        <div class="title">${t('overlay.continueTitle')}</div>
        <div class="sub">${sub}</div>
        <button class="primary" data-action="continue">${t('overlay.continueButton')} <span aria-hidden="true">→</span></button>
        <div class="fine">${shieldIcon()} ${t('overlay.onlyFillsOrigin')}</div>
      `;
    }
    if (fields.otp) {
      const sub = host
        ? renderMonoTemplate(locale, 'overlay.otpIdleSubHost', 'host', host)
        : t('overlay.otpIdleSubGeneric');
      return `
        <div class="title">${t('overlay.otpIdleTitle')}</div>
        <div class="sub">${sub}</div>
        <button class="primary" data-action="latest">${t('overlay.findLatestCode')} <span aria-hidden="true">→</span></button>
        <div class="fine">${shieldIcon()} ${t('overlay.userConfirmedOnly')}</div>
      `;
    }
    return `
      <div class="title">${t('overlay.loginIdleTitle')}</div>
      <div class="sub">${renderMonoTemplate(locale, 'overlay.loginIdleSub', 'host', host)}</div>
      <button class="primary" data-action="latest">${t('overlay.useClavis')} <span aria-hidden="true">→</span></button>
    `;
  }

  if (state.phase === 'loading') {
    return `
      <div class="title">${t('overlay.loadingTitle')}</div>
      <div class="sub">${t('overlay.loadingSub')}</div>
      <div class="actions"><span class="badge amber"><span class="dots"><span></span><span></span><span></span></span> ${t('overlay.pleaseWait')}</span></div>
    `;
  }

  if (state.phase === 'confirm' && identity) {
    return `
      <div class="title">${t('overlay.confirmTitle')}</div>
      <div class="sub">${renderMonoTemplate(locale, 'overlay.confirmSub', 'origin', identity.origin)}</div>
      <div class="warn">${escapeHtml(state.reason ?? translateExt(locale, 'overlay.confirmDefaultReason'))}</div>
      <div class="actions">
        <button class="primary" data-action="confirm" style="margin-top:10px">${t('overlay.useThisAlias')}</button>
        <button class="secondary" data-action="retry">${t('common.cancel')}</button>
      </div>
    `;
  }

  if (state.phase === 'ready' && identity) {
    const aliasCopied = copiedAction === 'copy-alias';
    return `
      <div class="title">${t('overlay.aliasFilled')}</div>
      <div class="alias">
        <code>${escapeHtml(identity.alias)}</code>
        <button class="copy ${aliasCopied ? 'copied' : ''}" data-action="copy-alias">${aliasCopied ? t('common.copied') : t('common.copy')}</button>
      </div>
      <div class="row" style="margin-top:8px">
        <span class="badge green">${shieldIcon()} ${state.created ? t('overlay.newAlias') : t('overlay.exactOrigin')}</span>
        <span class="badge">${escapeHtml(shortHost(identity.origin))}</span>
        <span class="badge amber"><span class="dots"><span></span><span></span><span></span></span> ${t('overlay.listening')}</span>
        ${copilotMode ? `<span class="badge">${t('overlay.copilotBadge')}</span>` : ''}
      </div>
      ${fields.secret && !copilotMode ? renderPasswordActions(locale) : ''}
      ${
        copilotMode
          ? `<div class="fine">${shieldIcon()} ${t('overlay.copilotFine')}</div>`
          : ''
      }
      ${state.note ? `<div class="info">${escapeHtml(state.note)}</div>` : ''}
      <div class="footer">
        <button class="ghost" data-action="open-console">${t('common.openInbox')}</button>
        <button class="ghost" data-action="close">${t('common.dismiss')}</button>
      </div>
    `;
  }

  if (state.phase === 'waiting') {
    return `
      <div class="title">${t('overlay.waitingTitle')}</div>
      <div class="sub">${t('overlay.waitingSub')}</div>
      <div class="actions"><span class="badge amber"><span class="dots"><span></span><span></span><span></span></span> ${t('overlay.listening')}</span></div>
      ${state.note ? `<div class="info">${escapeHtml(state.note)}</div>` : ''}
      <div class="footer">
        <button class="ghost" data-action="open-console">${t('common.openInbox')}</button>
        <button class="ghost" data-action="close">${t('common.dismiss')}</button>
      </div>
    `;
  }

  if (state.phase === 'otp' && state.message) {
    const message = state.message;
    const auth = message.auth;
    const otpCopied = copiedAction === 'copy-otp';
    return `
      <div class="title">${message.otp ? t('overlay.otpReceivedTitle') : t('overlay.mailReceivedTitle')}</div>
      <div class="sub">${escapeHtml(message.from.name || message.from.address)} · ${escapeHtml(shortHost(message.from.address.split('@')[1] ?? ''))}</div>
      <div class="row" style="margin-top:8px">
        ${renderTrustBadge(message.trust, locale)}
        <span class="badge">SPF ${escapeHtml(auth.spf)}</span>
        <span class="badge">DKIM ${escapeHtml(auth.dkim)}</span>
        <span class="badge">DMARC ${escapeHtml(auth.dmarc)}</span>
      </div>
      ${
        suspicious
          ? `<div class="warn">${
              message.senderAlignment === 'mismatch'
                ? t('overlay.warnMismatch')
                : t('overlay.warnUnverified')
            }</div>`
          : ''
      }
      ${
        message.otp
          ? `<div class="otp-box"><div class="otp-label">${t('overlay.oneTimeCode')}</div><div class="otp-code">${escapeHtml(message.otp.code)}</div></div>`
          : `<div class="info">${message.linkCount > 0 ? t('overlay.noOtpMagicLink') : t('overlay.noOtpOpenInbox')}</div>`
      }
      <div class="actions">
        ${message.otp ? `<button class="primary" data-action="fill-otp" ${fields.otp ? '' : 'disabled'}>${t('overlay.fillCode')}</button>` : ''}
        ${message.otp ? `<button class="secondary ${otpCopied ? 'copied' : ''}" data-action="copy-otp">${otpCopied ? t('common.copied') : t('common.copy')}</button>` : ''}
      </div>
      ${(message.links?.length ?? 0) > 0 ? renderLinks(message.links ?? [], locale) : ''}
      ${state.note ? `<div class="info">${escapeHtml(state.note)}</div>` : ''}
      <div class="footer">
        <button class="ghost" data-action="open-console">${t('common.openInbox')}</button>
        <button class="ghost" data-action="close">${t('common.dismiss')}</button>
      </div>
    `;
  }

  return `
    <div class="title">${t('overlay.errorTitle')}</div>
    <div class="error" style="margin-top:6px">${escapeHtml(state.reason ?? translateExt(locale, 'common.genericError'))}</div>
    <div class="actions">
      <button class="primary" data-action="retry">${t('common.tryAgain')}</button>
      <button class="secondary" data-action="open-console">${t('common.openInbox')}</button>
    </div>
  `;
}
