import {
  AUTH_INJECTION_MODES,
  type AuthInjectionMode,
  type HmacKeyEncoding,
  type HmacSignatureEncoding,
  type HmacTimestampFormat,
} from '@clavis/shared';
import {
  DEFAULT_HMAC_KEY_HEADER,
  DEFAULT_HMAC_SIGNATURE_HEADER,
  DEFAULT_HMAC_STRING_TO_SIGN,
  DEFAULT_HMAC_TIMESTAMP_HEADER,
  isHmacSigningMode,
  type CredentialPolicyFormState,
} from '../../lib/credential-policy';
import { useI18n } from '../../lib/i18n';
import { Field, Input, Select, Textarea } from '../ui';

const AUTH_MODE_LABEL_KEYS = {
  bearer: 'gwCred.authBearer',
  header: 'gwCred.authHeader',
  query: 'gwCred.authQuery',
  basic: 'gwCred.authBasic',
  'hmac-sha256': 'gwCred.authHmac256',
  'hmac-sha512': 'gwCred.authHmac512',
  'aws-sigv4': 'gwCred.authAwsSigV4',
} as const;

export function CredentialPolicyFields({
  value,
  onChange,
}: {
  value: CredentialPolicyFormState;
  onChange: (next: CredentialPolicyFormState) => void;
}) {
  const { t } = useI18n();
  const patch = (partial: Partial<CredentialPolicyFormState>) => onChange({ ...value, ...partial });

  return (
    <div className="space-y-3.5">
      <div className="grid gap-3 sm:grid-cols-2">
        <Field label={t('gwCred.authField')}>
          <Select
            aria-label={t('gwCred.authField')}
            value={value.mode}
            onChange={(e) => patch({ mode: e.target.value as AuthInjectionMode })}
          >
            {AUTH_INJECTION_MODES.map((mode) => (
              <option key={mode} value={mode}>
                {t(AUTH_MODE_LABEL_KEYS[mode])}
              </option>
            ))}
          </Select>
        </Field>
        <Field label={t('gwCred.envVarField')} hint={t('gwCred.envVarHint')}>
          <Input
            value={value.envVarName}
            onChange={(e) => patch({ envVarName: e.target.value })}
            placeholder="ANTHROPIC_API_KEY"
            className="font-mono"
          />
        </Field>
      </div>

      {value.mode === 'header' ? (
        <div className="grid gap-3 sm:grid-cols-2">
          <Field label={t('gwCred.headerNameField')}>
            <Input
              value={value.headerName}
              onChange={(e) => patch({ headerName: e.target.value })}
              placeholder="x-api-key"
              className="font-mono"
            />
          </Field>
          <Field label={t('gwCred.headerPrefixField')}>
            <Input
              value={value.prefix}
              onChange={(e) => patch({ prefix: e.target.value })}
              placeholder={t('gwCred.headerPrefixPlaceholder')}
              className="font-mono"
            />
          </Field>
        </div>
      ) : null}

      {value.mode === 'query' ? (
        <Field label={t('gwCred.queryParamField')}>
          <Input
            value={value.queryParam}
            onChange={(e) => patch({ queryParam: e.target.value })}
            placeholder={t('gwCred.queryParamPlaceholder')}
            className="font-mono"
          />
        </Field>
      ) : null}

      {value.mode === 'basic' ? (
        <p className="rounded-lg border border-white/[0.07] bg-ink-950/50 px-3 py-2 text-xs leading-relaxed text-mist-400">
          {t('gwCred.basicHint')}
        </p>
      ) : null}

      {isHmacSigningMode(value.mode) ? (
        <div className="space-y-3 rounded-xl border border-white/[0.07] bg-ink-950/45 p-3">
          <div className="text-[11px] font-semibold uppercase tracking-[0.14em] text-brass-300">
            {t('gwCred.hmacHeading')}
          </div>
          <div className="grid gap-3 sm:grid-cols-2">
            <Field label={t('gwCred.sigHeaderField')}>
              <Input
                value={value.signatureHeader}
                onChange={(e) => patch({ signatureHeader: e.target.value })}
                placeholder={DEFAULT_HMAC_SIGNATURE_HEADER}
                className="font-mono"
              />
            </Field>
            <Field label={t('gwCred.tsHeaderField')}>
              <Input
                value={value.timestampHeader}
                onChange={(e) => patch({ timestampHeader: e.target.value })}
                placeholder={DEFAULT_HMAC_TIMESTAMP_HEADER}
                className="font-mono"
              />
            </Field>
          </div>
          <div className="grid gap-3 sm:grid-cols-3">
            <Field label={t('gwCred.tsFormatField')}>
              <Select
                value={value.timestampFormat}
                onChange={(e) => patch({ timestampFormat: e.target.value as HmacTimestampFormat })}
              >
                <option value="unix-seconds">{t('gwCred.tsUnixSeconds')}</option>
                <option value="unix-millis">{t('gwCred.tsUnixMillis')}</option>
                <option value="rfc3339">{t('gwCred.tsRfc3339')}</option>
              </Select>
            </Field>
            <Field label={t('gwCred.sigEncodingField')}>
              <Select
                value={value.encoding}
                onChange={(e) => patch({ encoding: e.target.value as HmacSignatureEncoding })}
              >
                <option value="hex">hex</option>
                <option value="base64">base64</option>
              </Select>
            </Field>
            <Field label={t('gwCred.keyEncodingField')}>
              <Select
                value={value.keyEncoding}
                onChange={(e) => patch({ keyEncoding: e.target.value as HmacKeyEncoding })}
              >
                <option value="raw">{t('gwCred.keyEncodingRaw')}</option>
                <option value="base64">base64</option>
                <option value="hex">hex</option>
              </Select>
            </Field>
          </div>
          <div className="grid gap-3 sm:grid-cols-2">
            <Field label={t('gwCred.keyIdField')}>
              <Input
                value={value.keyId}
                onChange={(e) => patch({ keyId: e.target.value })}
                placeholder={t('gwCred.keyIdPlaceholder')}
                className="font-mono"
              />
            </Field>
            <Field label={t('gwCred.keyHeaderField')}>
              <Input
                value={value.keyHeader}
                onChange={(e) => patch({ keyHeader: e.target.value })}
                placeholder={DEFAULT_HMAC_KEY_HEADER}
                className="font-mono"
              />
            </Field>
          </div>
          <Field label={t('gwCred.stringToSignField')} hint={t('gwCred.stringToSignHint')}>
            <Textarea
              value={value.stringToSign}
              onChange={(e) => patch({ stringToSign: e.target.value })}
              placeholder={DEFAULT_HMAC_STRING_TO_SIGN}
              className="min-h-[76px] font-mono text-xs"
            />
          </Field>
        </div>
      ) : null}

      {value.mode === 'aws-sigv4' ? (
        <div className="space-y-3 rounded-xl border border-white/[0.07] bg-ink-950/45 p-3">
          <div className="text-[11px] font-semibold uppercase tracking-[0.14em] text-brass-300">
            {t('gwCred.sigv4Heading')}
          </div>
          <p className="text-xs leading-relaxed text-mist-400">{t('gwCred.sigv4SecretHint')}</p>
          <div className="grid gap-3 sm:grid-cols-3">
            <Field label={`${t('gwCred.accessKeyIdField')} *`}>
              <Input
                value={value.accessKeyId}
                onChange={(e) => patch({ accessKeyId: e.target.value })}
                placeholder={t('gwCred.accessKeyIdPlaceholder')}
                className="font-mono"
                aria-required="true"
              />
            </Field>
            <Field label={`${t('gwCred.awsRegionField')} *`}>
              <Input
                value={value.awsRegion}
                onChange={(e) => patch({ awsRegion: e.target.value })}
                placeholder={t('gwCred.awsRegionPlaceholder')}
                className="font-mono"
                aria-required="true"
              />
            </Field>
            <Field label={`${t('gwCred.awsServiceField')} *`}>
              <Input
                value={value.awsService}
                onChange={(e) => patch({ awsService: e.target.value })}
                placeholder={t('gwCred.awsServicePlaceholder')}
                className="font-mono"
                aria-required="true"
              />
            </Field>
          </div>
        </div>
      ) : null}

      <div className="space-y-2.5 rounded-xl border border-white/[0.07] bg-ink-950/45 p-3">
        <div>
          <div className="text-[11px] font-semibold uppercase tracking-[0.14em] text-mist-300">
            {t('gwCred.pathPolicyHeading')}
          </div>
          <p className="mt-0.5 text-xs leading-relaxed text-mist-500">{t('gwCred.pathPolicyNote')}</p>
        </div>
        <div className="grid gap-3 sm:grid-cols-2">
          <Field label={t('gwCred.allowedPathsField')}>
            <Textarea
              value={value.allowedPathsText}
              onChange={(e) => patch({ allowedPathsText: e.target.value })}
              placeholder={t('gwCred.allowedPathsPlaceholder')}
              className="min-h-[72px] font-mono text-xs"
            />
          </Field>
          <Field label={t('gwCred.deniedPathsField')}>
            <Textarea
              value={value.deniedPathsText}
              onChange={(e) => patch({ deniedPathsText: e.target.value })}
              placeholder={t('gwCred.deniedPathsPlaceholder')}
              className="min-h-[72px] font-mono text-xs"
            />
          </Field>
        </div>
      </div>
    </div>
  );
}
