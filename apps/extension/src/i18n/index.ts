import {
  DEFAULT_LOCALE,
  translateCatalog,
  type Locale,
  type TranslationParams,
} from '@clavis/shared/i18n';
import type { TrustLevel } from '@clavis/shared/types';
import {
  CONTENT_FALLBACK_EN,
  resolveExtensionLocale,
  type ContentStringsMap,
  type ContentTranslationKey,
  type ContentTranslator,
} from './content';
import { EXT_EN, type ExtensionTranslationKey } from './en';
import { EXT_ES } from './es';
import { EXT_JA } from './ja';
import { EXT_KO } from './ko';
import { EXT_ZH_CN } from './zh-CN';

export {
  CONTENT_FALLBACK_EN,
  resolveExtensionLocale,
  type ContentStringsMap,
  type ContentTranslationKey,
  type ContentTranslator,
  type ExtensionTranslationKey,
};

export const CONTENT_TRANSLATION_KEYS: readonly ContentTranslationKey[] = [
  'common.cancel',
  'common.dismiss',
  'common.copy',
  'common.copied',
  'common.open',
  'common.openInbox',
  'common.tryAgain',
  'common.later',
  'common.trustVerified',
  'common.trustDkimOnly',
  'common.trustUnverified',
  'common.trustUntrusted',
  'common.genericError',
  'overlay.ready',
  'overlay.minimizeAria',
  'overlay.expandAria',
  'overlay.closeAria',
  'overlay.useSavedPassword',
  'overlay.generateAndSave',
  'overlay.encryptedLocally',
  'overlay.linksNeverAuto',
  'overlay.continueTitle',
  'overlay.continueSubHost',
  'overlay.continueSubGeneric',
  'overlay.continueButton',
  'overlay.onlyFillsOrigin',
  'overlay.otpIdleTitle',
  'overlay.otpIdleSubHost',
  'overlay.otpIdleSubGeneric',
  'overlay.findLatestCode',
  'overlay.userConfirmedOnly',
  'overlay.loginIdleTitle',
  'overlay.loginIdleSub',
  'overlay.useClavis',
  'overlay.loadingTitle',
  'overlay.loadingSub',
  'overlay.pleaseWait',
  'overlay.confirmTitle',
  'overlay.confirmSub',
  'overlay.confirmDefaultReason',
  'overlay.useThisAlias',
  'overlay.aliasFilled',
  'overlay.newAlias',
  'overlay.exactOrigin',
  'overlay.listening',
  'overlay.copilotBadge',
  'overlay.copilotFine',
  'overlay.waitingTitle',
  'overlay.waitingSub',
  'overlay.otpReceivedTitle',
  'overlay.mailReceivedTitle',
  'overlay.warnMismatch',
  'overlay.warnUnverified',
  'overlay.oneTimeCode',
  'overlay.noOtpMagicLink',
  'overlay.noOtpOpenInbox',
  'overlay.fillCode',
  'overlay.errorTitle',
  'overlay.noteVaultLocked',
  'overlay.noteAliasConfirmed',
  'overlay.noteNewAliasCreated',
  'overlay.noteCouldNotOpenLink',
  'overlay.noteNoExactAlias',
  'overlay.noteNoMailYet',
  'overlay.noteStillWaiting',
  'overlay.noteCodeReceived',
  'overlay.noteCheckingVault',
  'overlay.noteGeneratingPassword',
  'overlay.noteNoSavedCred',
  'overlay.noteNoPasswordField',
  'overlay.notePasswordFilled',
  'overlay.notePasswordGenerated',
  'overlay.noteUnlockFirst',
  'overlay.noteUnlockToSave',
  'overlay.noteNoOtpField',
  'overlay.noteCodeFilled',
  'approval.ariaLabel',
  'approval.badge',
  'approval.title',
  'approval.reviewApprove',
  'capture.ariaLabel',
  'capture.badge',
  'capture.title',
  'capture.sub',
  'capture.label',
  'capture.ownership',
  'capture.ownerShared',
  'capture.ownerHuman',
  'capture.ownerAgent',
  'capture.assignClient',
  'capture.anyAuthorizedAi',
  'capture.encrypting',
  'capture.save',
  'capture.savedOk',
];

export const EXT_CATALOGS: Readonly<Record<Locale, Readonly<Record<ExtensionTranslationKey, string>>>> = {
  en: EXT_EN,
  'zh-CN': EXT_ZH_CN,
  ja: EXT_JA,
  ko: EXT_KO,
  es: EXT_ES,
};

/**
 * Extract only the content-script translation subset for the active locale so
 * `background.ts` can push localized strings to `content.js` without bundling
 * all 5 full catalogs into every webpage.
 */
export function buildContentStrings(locale: Locale): Record<ContentTranslationKey, string> {
  const catalog = EXT_CATALOGS[locale] ?? EXT_CATALOGS[DEFAULT_LOCALE];
  const out = {} as Record<ContentTranslationKey, string>;
  for (const key of CONTENT_TRANSLATION_KEYS) {
    out[key] = catalog[key];
  }
  return out;
}

export function translateExt(
  locale: Locale,
  key: ExtensionTranslationKey,
  params?: TranslationParams,
): string {
  return translateCatalog(EXT_CATALOGS, locale, key, params);
}

export function trustLabelExt(locale: Locale, trust: TrustLevel): string {
  switch (trust) {
    case 'verified':
      return translateExt(locale, 'common.trustVerified');
    case 'dkim_only':
      return translateExt(locale, 'common.trustDkimOnly');
    case 'unverified':
      return translateExt(locale, 'common.trustUnverified');
    case 'untrusted':
      return translateExt(locale, 'common.trustUntrusted');
  }
}

export function statusLabelExt(locale: Locale, status: string): string {
  if (status === 'active') return translateExt(locale, 'common.statusActive');
  if (status === 'paused') return translateExt(locale, 'common.statusPaused');
  if (status === 'revoked') return translateExt(locale, 'common.statusRevoked');
  return status;
}
