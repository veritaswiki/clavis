import {
  createTranslator,
  type Locale,
  type TranslationParams,
} from '@clavis/shared';
import { WEB_COMMON_EN, type WebCommonKey } from './locales/en/common';
import { WEB_GATEWAY_EN, type WebGatewayKey } from './locales/en/gateway';
import { WEB_VAULT_EN, type WebVaultKey } from './locales/en/vault';
import { WEB_WORKSPACE_EN, type WebWorkspaceKey } from './locales/en/workspace';
import { WEB_COMMON_ES } from './locales/es/common';
import { WEB_GATEWAY_ES } from './locales/es/gateway';
import { WEB_VAULT_ES } from './locales/es/vault';
import { WEB_WORKSPACE_ES } from './locales/es/workspace';
import { WEB_COMMON_JA } from './locales/ja/common';
import { WEB_GATEWAY_JA } from './locales/ja/gateway';
import { WEB_VAULT_JA } from './locales/ja/vault';
import { WEB_WORKSPACE_JA } from './locales/ja/workspace';
import { WEB_COMMON_KO } from './locales/ko/common';
import { WEB_GATEWAY_KO } from './locales/ko/gateway';
import { WEB_VAULT_KO } from './locales/ko/vault';
import { WEB_WORKSPACE_KO } from './locales/ko/workspace';
import { WEB_COMMON_ZH_CN } from './locales/zh-CN/common';
import { WEB_GATEWAY_ZH_CN } from './locales/zh-CN/gateway';
import { WEB_VAULT_ZH_CN } from './locales/zh-CN/vault';
import { WEB_WORKSPACE_ZH_CN } from './locales/zh-CN/workspace';

export type WebTranslationKey = WebCommonKey | WebWorkspaceKey | WebVaultKey | WebGatewayKey;

export const WEB_CATALOGS: Readonly<Record<Locale, Readonly<Record<WebTranslationKey, string>>>> = {
  en: {
    ...WEB_COMMON_EN,
    ...WEB_WORKSPACE_EN,
    ...WEB_VAULT_EN,
    ...WEB_GATEWAY_EN,
  },
  'zh-CN': {
    ...WEB_COMMON_ZH_CN,
    ...WEB_WORKSPACE_ZH_CN,
    ...WEB_VAULT_ZH_CN,
    ...WEB_GATEWAY_ZH_CN,
  },
  ja: {
    ...WEB_COMMON_JA,
    ...WEB_WORKSPACE_JA,
    ...WEB_VAULT_JA,
    ...WEB_GATEWAY_JA,
  },
  ko: {
    ...WEB_COMMON_KO,
    ...WEB_WORKSPACE_KO,
    ...WEB_VAULT_KO,
    ...WEB_GATEWAY_KO,
  },
  es: {
    ...WEB_COMMON_ES,
    ...WEB_WORKSPACE_ES,
    ...WEB_VAULT_ES,
    ...WEB_GATEWAY_ES,
  },
};

export function translateWeb(
  locale: Locale,
  key: WebTranslationKey,
  params?: TranslationParams,
): string {
  return createTranslator(WEB_CATALOGS, locale)(key, params);
}
