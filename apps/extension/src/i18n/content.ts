import {
  getBrowserLocales,
  interpolate,
  resolveLocale,
  type Locale,
  type LocalePreference,
  type TranslationParams,
} from '@clavis/shared/i18n';
import type { TrustLevel } from '@clavis/shared/types';

export type ContentTranslationKey =
  | 'common.cancel'
  | 'common.dismiss'
  | 'common.copy'
  | 'common.copied'
  | 'common.open'
  | 'common.openInbox'
  | 'common.tryAgain'
  | 'common.later'
  | 'common.trustVerified'
  | 'common.trustDkimOnly'
  | 'common.trustUnverified'
  | 'common.trustUntrusted'
  | 'common.genericError'
  | 'overlay.ready'
  | 'overlay.minimizeAria'
  | 'overlay.expandAria'
  | 'overlay.closeAria'
  | 'overlay.useSavedPassword'
  | 'overlay.generateAndSave'
  | 'overlay.encryptedLocally'
  | 'overlay.linksNeverAuto'
  | 'overlay.continueTitle'
  | 'overlay.continueSubHost'
  | 'overlay.continueSubGeneric'
  | 'overlay.continueButton'
  | 'overlay.onlyFillsOrigin'
  | 'overlay.otpIdleTitle'
  | 'overlay.otpIdleSubHost'
  | 'overlay.otpIdleSubGeneric'
  | 'overlay.findLatestCode'
  | 'overlay.userConfirmedOnly'
  | 'overlay.loginIdleTitle'
  | 'overlay.loginIdleSub'
  | 'overlay.useClavis'
  | 'overlay.loadingTitle'
  | 'overlay.loadingSub'
  | 'overlay.pleaseWait'
  | 'overlay.confirmTitle'
  | 'overlay.confirmSub'
  | 'overlay.confirmDefaultReason'
  | 'overlay.useThisAlias'
  | 'overlay.aliasFilled'
  | 'overlay.newAlias'
  | 'overlay.exactOrigin'
  | 'overlay.listening'
  | 'overlay.copilotBadge'
  | 'overlay.copilotFine'
  | 'overlay.waitingTitle'
  | 'overlay.waitingSub'
  | 'overlay.otpReceivedTitle'
  | 'overlay.mailReceivedTitle'
  | 'overlay.warnMismatch'
  | 'overlay.warnUnverified'
  | 'overlay.oneTimeCode'
  | 'overlay.noOtpMagicLink'
  | 'overlay.noOtpOpenInbox'
  | 'overlay.fillCode'
  | 'overlay.errorTitle'
  | 'overlay.noteVaultLocked'
  | 'overlay.noteAliasConfirmed'
  | 'overlay.noteNewAliasCreated'
  | 'overlay.noteCouldNotOpenLink'
  | 'overlay.noteNoExactAlias'
  | 'overlay.noteNoMailYet'
  | 'overlay.noteStillWaiting'
  | 'overlay.noteCodeReceived'
  | 'overlay.noteCheckingVault'
  | 'overlay.noteGeneratingPassword'
  | 'overlay.noteNoSavedCred'
  | 'overlay.noteNoPasswordField'
  | 'overlay.notePasswordFilled'
  | 'overlay.notePasswordGenerated'
  | 'overlay.noteUnlockFirst'
  | 'overlay.noteUnlockToSave'
  | 'overlay.noteNoOtpField'
  | 'overlay.noteCodeFilled'
  | 'approval.ariaLabel'
  | 'approval.badge'
  | 'approval.title'
  | 'approval.reviewApprove'
  | 'capture.ariaLabel'
  | 'capture.badge'
  | 'capture.title'
  | 'capture.sub'
  | 'capture.label'
  | 'capture.ownership'
  | 'capture.ownerShared'
  | 'capture.ownerHuman'
  | 'capture.ownerAgent'
  | 'capture.assignClient'
  | 'capture.anyAuthorizedAi'
  | 'capture.encrypting'
  | 'capture.save'
  | 'capture.savedOk';

export type ContentStringsMap = Partial<Record<ContentTranslationKey, string>>;

export type ContentTranslator = (key: ContentTranslationKey, params?: TranslationParams) => string;

/**
 * Compact (~1.5 KB) inline English fallback subset for `content.js` before
 * `GET_STATUS` delivers the full active-locale `contentStrings` map from
 * `background.ts`. Keeps `content.js` free of all 5 full locale catalogs.
 */
export const CONTENT_FALLBACK_EN: ContentStringsMap = {
  'common.cancel': 'Cancel',
  'common.dismiss': 'Dismiss',
  'common.openInbox': 'Open inbox',
  'common.tryAgain': 'Try again',
  'common.trustVerified': 'Sender verified',
  'common.trustDkimOnly': 'DKIM only',
  'common.trustUnverified': 'Not verified',
  'common.trustUntrusted': 'Untrusted headers',
  'common.genericError': 'Something went wrong.',
  'overlay.ready': 'Ready',
  'overlay.minimizeAria': 'Minimize Clavis',
  'overlay.expandAria': 'Expand Clavis',
  'overlay.closeAria': 'Close Clavis',
  'overlay.continueTitle': 'Continue with Clavis',
  'overlay.continueSubHost': 'A private alias for {{host}}, bound to this exact origin.',
  'overlay.continueSubGeneric': 'A private alias, bound to this exact origin.',
  'overlay.continueButton': 'Continue with Clavis',
  'overlay.onlyFillsOrigin': 'Only fills on this origin',
  'overlay.otpIdleTitle': 'Use your Clavis code',
  'overlay.findLatestCode': 'Find latest code',
  'overlay.useClavis': 'Use Clavis',
  'overlay.copilotBadge': 'Co-pilot',
  'overlay.warnMismatch':
    'Sender domain does not align with this alias. Verify the site before using this code.',
  'overlay.warnUnverified':
    'Sender is not fully verified. Confirm the site before using this code.',
  'overlay.errorTitle': 'Clavis could not continue',
};

export function resolveExtensionLocale(preference: LocalePreference = 'auto'): Locale {
  const uiLanguage =
    typeof chrome !== 'undefined' && typeof chrome.i18n?.getUILanguage === 'function'
      ? chrome.i18n.getUILanguage()
      : undefined;
  return resolveLocale(preference, getBrowserLocales([uiLanguage]));
}

export function translateContent(
  key: ContentTranslationKey,
  params?: TranslationParams,
  strings?: ContentStringsMap | null,
): string {
  const template = strings?.[key] ?? CONTENT_FALLBACK_EN[key] ?? key;
  return interpolate(template, params);
}

export function createContentTranslator(strings?: ContentStringsMap | null): ContentTranslator {
  return (key, params) => translateContent(key, params, strings);
}

export function trustLabelContent(t: ContentTranslator, trust: TrustLevel): string {
  switch (trust) {
    case 'verified':
      return t('common.trustVerified');
    case 'dkim_only':
      return t('common.trustDkimOnly');
    case 'unverified':
      return t('common.trustUnverified');
    case 'untrusted':
      return t('common.trustUntrusted');
  }
}
