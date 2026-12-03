import { copyToClipboard } from '@clavis/shared/browser';
import { parseCanonicalOrigin } from '@clavis/shared/host';
import type { AutofillDecision } from '@clavis/shared/origin';
import type { IdentityDTO, MailSummaryDTO } from '@clavis/shared/types';
import type { ContentTranslationKey } from '../i18n/content';
import { fillInput, type DetectedFields } from '../lib/dom-utils';
import type { ContinueResult } from '../lib/messages';
import { errorCode, errorMessage, send } from '../lib/messages-client';
import { INITIAL_OVERLAY_STATE, type OverlayState } from './templates';

const WAIT_REMINDER_MS = 180_000;

/**
 * Local zero-`tldts` content-script gate complementing the background service
 * worker's full PSL `decideAutofill()` decision. Re-checks page origin validity,
 * HTTPS/localhost enforcement, exact origin equality for silent fill, and
 * protocol/port invariants before ever touching DOM form fields.
 */
export function verifyContentAutofillDecision(
  result: ContinueResult,
  pageOrigin: string,
): AutofillDecision {
  const page = parseCanonicalOrigin(pageOrigin);
  if (!page) {
    return { action: 'block', reason: 'This page origin is not valid.' };
  }
  if (page.protocol === 'http:' && !page.isLocalhost) {
    return { action: 'block', reason: 'Clavis refuses to fill credentials on an insecure page.' };
  }
  if (!result.decision || result.decision.action === 'block') {
    return {
      action: 'block',
      reason: result.decision?.reason ?? 'The alias is bound to a different domain.',
    };
  }

  if (result.match === 'exact') {
    if (result.identity.origin !== page.origin) {
      return { action: 'block', reason: 'Origin mismatch: the alias belongs to a different site.' };
    }
    if (result.identity.status !== 'active') {
      return {
        action: 'block',
        reason:
          result.identity.status === 'paused'
            ? 'This alias is paused.'
            : 'This alias has been revoked.',
      };
    }
    if (result.decision.action !== 'fill') {
      return { action: 'block', reason: result.decision.reason };
    }
    return result.decision;
  }

  if (result.match === 'registrable') {
    if (result.identity.status !== 'active') {
      return { action: 'block', reason: 'This alias is not active.' };
    }
    const idOrigin = parseCanonicalOrigin(result.identity.origin);
    if (
      !idOrigin ||
      page.isIp ||
      page.isLocalhost ||
      idOrigin.isIp ||
      idOrigin.isLocalhost ||
      idOrigin.protocol !== page.protocol ||
      idOrigin.port !== page.port ||
      result.decision.action !== 'confirm'
    ) {
      return { action: 'block', reason: 'The alias is not bound to this registrable domain.' };
    }
    return result.decision;
  }

  return { action: 'block', reason: 'The alias is bound to a different domain.' };
}

export interface OverlayActionContext {
  getState: () => OverlayState;
  setState: (next: OverlayState) => void;
  getFields: () => DetectedFields;
  getOrigin: () => string;
  t: (key: ContentTranslationKey) => string;
  render: () => void;
  show: () => void;
  dismiss: () => void;
  toggleCollapse: () => void;
  flashCopied: (actionKey: string) => void;
  scheduleWaitReminder: (callback: () => void, delayMs: number) => void;
  clearWaitReminder: () => void;
}

export interface OverlayFieldActions {
  handleAction: (action: string, url: string | null) => Promise<void>;
  applyIncomingMail: (message: MailSummaryDTO) => void;
}

export function createOverlayFieldActions(ctx: OverlayActionContext): OverlayFieldActions {
  function setNote(note: string): void {
    ctx.getState().note = note;
    ctx.render();
  }

  function fillEmail(value: string): void {
    const emailField = ctx.getFields().email;
    if (emailField) fillInput(emailField, value);
  }

  function fillOtp(): void {
    const code = ctx.getState().message?.otp?.code;
    if (!code) return;
    const otpField = ctx.getFields().otp;
    if (!otpField) {
      setNote(ctx.t('overlay.noteNoOtpField'));
      return;
    }
    fillInput(otpField, code);
    setNote(ctx.t('overlay.noteCodeFilled'));
  }

  function applyIncomingMail(message: MailSummaryDTO): void {
    const state = ctx.getState();
    state.message = message;
    state.phase = message.otp || message.linkCount > 0 ? 'otp' : 'waiting';
    ctx.clearWaitReminder();
    ctx.render();
    if (message.otp && ctx.getFields().otp) {
      state.note = ctx.t('overlay.noteCodeReceived');
      ctx.render();
    }
  }

  async function watchIdentity(identity: IdentityDTO, keepReady = false): Promise<void> {
    const state = ctx.getState();
    if (!keepReady) {
      state.phase = 'waiting';
      ctx.render();
    }
    ctx.scheduleWaitReminder(() => {
      const current = ctx.getState();
      if (current.phase === 'waiting') {
        current.note = ctx.t('overlay.noteStillWaiting');
        ctx.render();
      }
    }, WAIT_REMINDER_MS);
    try {
      const result = await send({
        type: 'WATCH_IDENTITY',
        origin: ctx.getOrigin(),
        identityId: identity.id,
      });
      if (result.latest) applyIncomingMail(result.latest);
    } catch (error) {
      ctx.getState().note = errorMessage(error, ctx.t('common.genericError'));
      ctx.render();
    }
  }

  async function continueFlow(): Promise<void> {
    const state = ctx.getState();
    state.phase = 'loading';
    state.reason = null;
    state.note = null;
    ctx.render();
    try {
      const origin = ctx.getOrigin();
      const result = await send({ type: 'CONTINUE', origin });
      const decision = verifyContentAutofillDecision(result, origin);
      state.identity = result.identity;
      state.match = result.match;
      state.created = result.created;

      if (decision.action === 'confirm') {
        state.phase = 'confirm';
        state.reason = decision.reason;
        ctx.render();
        return;
      }
      if (decision.action !== 'fill') {
        state.phase = 'error';
        state.reason = decision.reason;
        ctx.render();
        return;
      }
      fillEmail(result.identity.alias);
      state.phase = 'ready';
      state.note = result.created ? ctx.t('overlay.noteNewAliasCreated') : null;
      ctx.render();
      await watchIdentity(result.identity, true);
    } catch (error) {
      state.phase = 'error';
      state.reason = errorMessage(error, ctx.t('common.genericError'));
      ctx.render();
    }
  }

  async function latestFlow(): Promise<void> {
    const state = ctx.getState();
    state.phase = 'loading';
    ctx.render();
    try {
      const lookup = await send({ type: 'LOOKUP', origin: ctx.getOrigin() });
      if (!lookup.identity || lookup.match !== 'exact') {
        state.phase = 'error';
        state.reason = ctx.t('overlay.noteNoExactAlias');
        ctx.render();
        return;
      }
      state.identity = lookup.identity;
      state.match = 'exact';
      const result = await send({ type: 'GET_LATEST_OTP', identityId: lookup.identity.id });
      if (result.latest) {
        applyIncomingMail(result.latest);
      } else {
        state.phase = 'waiting';
        state.note = ctx.t('overlay.noteNoMailYet');
        ctx.render();
      }
    } catch (error) {
      state.phase = 'error';
      state.reason = errorMessage(error, ctx.t('common.genericError'));
      ctx.render();
    }
  }

  async function runVaultPasswordAction(mode: 'fill' | 'generate'): Promise<void> {
    const identity = ctx.getState().identity;
    if (!identity) return;
    setNote(
      ctx.t(mode === 'fill' ? 'overlay.noteCheckingVault' : 'overlay.noteGeneratingPassword'),
    );
    try {
      const origin = ctx.getOrigin();
      const password =
        mode === 'fill'
          ? (
              await send({
                type: 'FILL_CREDENTIAL',
                origin,
                identityId: identity.id,
              })
            )?.password
          : (
              await send({
                type: 'GENERATE_PASSWORD',
                origin,
                identityId: identity.id,
              })
            ).password;
      if (!password) {
        setNote(ctx.t('overlay.noteNoSavedCred'));
        return;
      }
      const secretField = ctx.getFields().secret;
      if (!secretField) {
        setNote(ctx.t('overlay.noteNoPasswordField'));
        return;
      }
      fillInput(secretField, password);
      setNote(
        ctx.t(mode === 'fill' ? 'overlay.notePasswordFilled' : 'overlay.notePasswordGenerated'),
      );
    } catch (error) {
      if (errorCode(error) === 'vault_locked') {
        setNote(
          ctx.t(mode === 'fill' ? 'overlay.noteUnlockFirst' : 'overlay.noteUnlockToSave'),
        );
      } else {
        setNote(errorMessage(error, ctx.t('common.genericError')));
      }
    }
  }

  async function handleAction(action: string, url: string | null): Promise<void> {
    const state = ctx.getState();
    switch (action) {
      case 'close':
        ctx.dismiss();
        return;
      case 'toggle-collapse':
        ctx.toggleCollapse();
        return;
      case 'open-console':
        await send({ type: 'OPEN_CONSOLE', path: '/mail' }).catch(() => undefined);
        return;
      case 'retry':
        ctx.setState({ ...INITIAL_OVERLAY_STATE });
        ctx.show();
        return;
      case 'continue':
        await continueFlow();
        return;
      case 'confirm':
        if (state.identity) {
          fillEmail(state.identity.alias);
          state.phase = 'ready';
          state.reason = null;
          state.note = ctx.t('overlay.noteAliasConfirmed');
          ctx.render();
          await watchIdentity(state.identity, true);
        }
        return;
      case 'copy-alias':
        if (state.identity) {
          await copyToClipboard(state.identity.alias);
          ctx.flashCopied('copy-alias');
        }
        return;
      case 'use-credential':
        await runVaultPasswordAction('fill');
        return;
      case 'generate-password':
        await runVaultPasswordAction('generate');
        return;
      case 'fill-otp':
        fillOtp();
        return;
      case 'copy-otp':
        if (state.message?.otp) {
          await copyToClipboard(state.message.otp.code);
          ctx.flashCopied('copy-otp');
        }
        return;
      case 'open-link':
        if (url) {
          await send({ type: 'OPEN_URL', url }).catch((error) => {
            setNote(errorMessage(error, ctx.t('overlay.noteCouldNotOpenLink')));
          });
        }
        return;
      case 'latest':
        await latestFlow();
    }
  }

  return { handleAction, applyIncomingMail };
}
