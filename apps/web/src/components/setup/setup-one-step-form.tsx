import type { FormEvent } from 'react';
import { suggestCustomDomainFromEmail } from '@clavis/shared';
import { useI18n } from '../../lib/i18n';
import type { SetupFieldKey, SetupFormValues } from '../../lib/setup-validation';
import { ArrowRightIcon } from '../icons';
import { PasswordStrengthBar } from '../password-strength-bar';
import { Button, Checkbox, DisclosureSection, Field, Input, PasswordInput } from '../ui';

export interface SetupOneStepFormProps {
  defaultDomain: string;
  cleanedDomain: string;
  prefixMode: boolean;
  values: SetupFormValues;
  advancedOpen: boolean;
  fieldErrors: Partial<Record<SetupFieldKey, string>>;
  mailReadinessAdvisory: string | null;
  busy: boolean;
  onFieldChange: <K extends keyof SetupFormValues>(key: K, value: SetupFormValues[K]) => void;
  onToggleAdvanced: () => void;
  onSubmit: (event: FormEvent) => void;
}

export function SetupOneStepForm({
  defaultDomain,
  cleanedDomain,
  prefixMode,
  values,
  advancedOpen,
  fieldErrors,
  mailReadinessAdvisory,
  busy,
  onFieldChange,
  onToggleAdvanced,
  onSubmit,
}: SetupOneStepFormProps) {
  const { t } = useI18n();

  return (
    <form className="space-y-4" onSubmit={onSubmit} noValidate>
      {prefixMode ? (
        <Field
          label={t('setup.emailLabel')}
          htmlFor="setup-email-prefix"
          hint={t('setup.prefixEmailHint', { domain: cleanedDomain })}
          error={fieldErrors.emailPrefix}
        >
          <div className="flex items-stretch overflow-hidden rounded-lg border border-edge bg-surface-input focus-within:border-edge-accent focus-within:ring-2 focus-within:ring-brass-300/20">
            <input
              id="setup-email-prefix"
              name="emailPrefix"
              type="text"
              autoComplete="username"
              spellCheck={false}
              value={values.emailPrefix}
              onChange={(e) => onFieldChange('emailPrefix', e.target.value)}
              placeholder="admin"
              autoFocus
              aria-invalid={Boolean(fieldErrors.emailPrefix) || undefined}
              aria-describedby={
                fieldErrors.emailPrefix ? 'setup-email-prefix-error' : 'setup-email-prefix-hint'
              }
              required
              className="min-w-0 flex-1 bg-transparent px-3 py-2 font-mono text-base text-fg-primary placeholder:text-fg-subtle focus:outline-none sm:text-sm"
            />
            <span className="flex items-center border-l border-edge bg-surface-subtle px-3 font-mono text-xs text-fg-secondary">
              @{cleanedDomain}
            </span>
          </div>
        </Field>
      ) : (
        <>
          <Field
            label={t('setup.emailLabel')}
            htmlFor="setup-email"
            hint={t('setup.emailHint')}
            error={fieldErrors.email}
          >
            <Input
              id="setup-email"
              name="email"
              type="email"
              autoComplete="username"
              spellCheck={false}
              value={values.fullEmail}
              onChange={(e) => onFieldChange('fullEmail', e.target.value)}
              placeholder="admin@example.com"
              autoFocus
              aria-invalid={Boolean(fieldErrors.email) || undefined}
              aria-describedby={fieldErrors.email ? 'setup-email-error' : 'setup-email-hint'}
              required
            />
          </Field>
          <Field
            label={t('setup.domainLabel')}
            htmlFor="setup-domain"
            hint={t('setup.domainExampleHint')}
            error={fieldErrors.domain}
          >
            <Input
              id="setup-domain"
              name="domain"
              autoComplete="off"
              spellCheck={false}
              value={values.domainInput}
              onChange={(e) => onFieldChange('domainInput', e.target.value)}
              placeholder={suggestCustomDomainFromEmail(values.fullEmail) ?? 'example.com'}
              className="font-mono"
              aria-invalid={Boolean(fieldErrors.domain) || undefined}
              aria-describedby={fieldErrors.domain ? 'setup-domain-error' : 'setup-domain-hint'}
              required={!cleanedDomain}
            />
          </Field>
          {mailReadinessAdvisory ? (
            <p className="text-xs leading-relaxed text-fg-muted">{mailReadinessAdvisory}</p>
          ) : null}
        </>
      )}

      <Field
        label={t('setup.singlePassLabel')}
        htmlFor="setup-secret"
        hint={values.separateVaultPass ? t('setup.ownerPassHint') : t('setup.singlePassHint')}
        error={fieldErrors.secret}
      >
        <PasswordInput
          id="setup-secret"
          autoComplete="new-password"
          value={values.secret}
          onChange={(e) => onFieldChange('secret', e.target.value)}
          placeholder={t('setup.ownerPassPlaceholder')}
          aria-invalid={Boolean(fieldErrors.secret) || undefined}
          aria-describedby={fieldErrors.secret ? 'setup-secret-error' : 'setup-secret-hint'}
          required
        />
        <PasswordStrengthBar password={values.secret} confirmPassword={values.confirmSecret} />
      </Field>

      <Field
        label={t('setup.confirmOwnerPass')}
        htmlFor="setup-secret-confirm"
        error={fieldErrors.confirmSecret}
      >
        <PasswordInput
          id="setup-secret-confirm"
          autoComplete="new-password"
          value={values.confirmSecret}
          onChange={(e) => onFieldChange('confirmSecret', e.target.value)}
          placeholder={t('setup.repeatPlaceholder')}
          aria-invalid={Boolean(fieldErrors.confirmSecret) || undefined}
          aria-describedby={fieldErrors.confirmSecret ? 'setup-secret-confirm-error' : undefined}
          required
        />
      </Field>

      <DisclosureSection
        open={advancedOpen}
        onToggle={onToggleAdvanced}
        className="rounded-xl border border-edge-subtle bg-surface-subtle px-3.5 py-2.5"
        buttonClassName="min-h-[32px] text-xs font-medium text-fg-secondary hover:text-fg-primary"
        chevronClassName="text-fg-subtle"
        bodyClassName="space-y-4 pt-3.5"
        header={<span>{t('setup.advancedToggle')}</span>}
      >
        {defaultDomain ? (
          <div className="space-y-3">
            <Field
              label={t('setup.domainLabel')}
              htmlFor="setup-domain-adv"
              hint={t('setup.domainExampleHint')}
              error={fieldErrors.domain}
            >
              <Input
                id="setup-domain-adv"
                value={values.domainInput}
                onChange={(e) => onFieldChange('domainInput', e.target.value)}
                placeholder={defaultDomain}
                className="font-mono"
                aria-invalid={Boolean(fieldErrors.domain) || undefined}
                aria-describedby={
                  fieldErrors.domain ? 'setup-domain-adv-error' : 'setup-domain-adv-hint'
                }
              />
            </Field>
            <Checkbox
              checked={values.useCustomEmail}
              onChange={(next) => onFieldChange('useCustomEmail', next)}
              label={t('setup.useFullEmailOpt')}
            />
          </div>
        ) : null}

        <Checkbox
          checked={values.separateVaultPass}
          onChange={(next) => onFieldChange('separateVaultPass', next)}
          label={t('setup.separateVaultOpt')}
        />

        {values.separateVaultPass ? (
          <div className="space-y-3">
            <Field
              label={t('setup.masterPassLabel')}
              htmlFor="setup-master"
              hint={t('setup.masterPassHint')}
              error={fieldErrors.vaultMaster}
            >
              <PasswordInput
                id="setup-master"
                autoComplete="new-password"
                value={values.vaultMaster}
                onChange={(e) => onFieldChange('vaultMaster', e.target.value)}
                placeholder={t('setup.masterPassPlaceholder')}
                aria-invalid={Boolean(fieldErrors.vaultMaster) || undefined}
                aria-describedby={
                  fieldErrors.vaultMaster ? 'setup-master-error' : 'setup-master-hint'
                }
                required={values.separateVaultPass}
              />
              <PasswordStrengthBar
                password={values.vaultMaster}
                confirmPassword={values.confirmVaultMaster}
              />
            </Field>
            <Field
              label={t('setup.confirmMasterPass')}
              htmlFor="setup-master-confirm"
              error={fieldErrors.confirmVaultMaster}
            >
              <PasswordInput
                id="setup-master-confirm"
                autoComplete="new-password"
                value={values.confirmVaultMaster}
                onChange={(e) => onFieldChange('confirmVaultMaster', e.target.value)}
                placeholder={t('setup.repeatPlaceholder')}
                aria-invalid={Boolean(fieldErrors.confirmVaultMaster) || undefined}
                aria-describedby={
                  fieldErrors.confirmVaultMaster ? 'setup-master-confirm-error' : undefined
                }
                required={values.separateVaultPass}
              />
            </Field>
          </div>
        ) : null}
      </DisclosureSection>

      <Button type="submit" size="lg" className="w-full" loading={busy}>
        {t('setup.launchBtn')}
        <ArrowRightIcon className="h-4 w-4" />
      </Button>
      <p className="text-center text-xs text-fg-subtle">
        {t('setup.singleOwnerNote')} {t('setup.runsInCloudflare')}
      </p>
    </form>
  );
}
