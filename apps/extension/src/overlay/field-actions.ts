import {
  copyToClipboard,
  decideAutofill,
  type IdentityDTO,
  type MailSummaryDTO,
} from '@clavis/shared';
import type { ExtensionTranslationKey } from '../i18n/index';
import { fillInput, type DetectedFields } from '../lib/dom-utils';
import { errorCode, errorMessage, send } from '../lib/messages-client';
import { INITIAL_OVERLAY_STATE, type OverlayState } from './templates';

const WAIT_REMINDER_MS = 180_000;

export interface OverlayActionContext {
  getState: () => OverlayState;
  setState: (next: OverlayState) => void;
  getFields: () => DetectedFields;
  getOrigin: () => string;
  t: (key: ExtensionTranslationKey) => string;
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
      const decision = decideAutofill({
        match: result.match,
        identity: { origin: result.identity.origin, status: result.identity.status },
        pageOrigin: origin,
      });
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
